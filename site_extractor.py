import requests
import re
import time
import os
import asyncio
import ipaddress
import base64
import logging
from datetime import datetime
from typing import List, Tuple, Optional
from urllib.parse import urlparse, unquote, parse_qs, urljoin

from bs4 import BeautifulSoup

from common import (
    BOT_TOKEN, CHANNEL_ID,
    STICKER_HTTP, STICKER_HTTPS, STICKER_SOCKS4, STICKER_SOCKS5,
    init_db, clean_old_proxies, get_sent_proxy_hashes,
    mark_as_sent_batch, get_proxy_hash,
    TelegramSender
)

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - [SITE] - %(levelname)s - %(message)s"
)
logger = logging.getLogger("site")

PROXY_SITES_RAW = os.environ.get("PROXY_SITES", "").strip()
PROXY_SITES = []

if PROXY_SITES_RAW:
    for line in PROXY_SITES_RAW.splitlines():
        line = line.strip()
        if not line:
            continue
        if "|" in line:
            url, ptype = line.rsplit("|", 1)
            PROXY_SITES.append((url.strip(), ptype.strip().lower()))
        else:
            PROXY_SITES.append((line, "table"))

IPV4 = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IPV4_FULL = rf"{IPV4}(?:\.{IPV4}){{3}}"

MAX_SITE_PROXIES_PER_TYPE = 100
MAX_SITE_PAGES = 5
REQUEST_TIMEOUT = 35
REQUEST_RETRIES = 2


class SiteProxyExtractor:
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })
        self.sent_hashes = get_sent_proxy_hashes()

    @staticmethod
    def normalize_header(value):
        value = (value or "").strip().lower()
        persian_aliases = {
            "آدرس آی پی": "ip address", "آدرس ip": "ip address",
            "آی پی": "ip", "پورت": "port",
            "پروتکل‌ها": "protocols", "پروتکل ها": "protocols",
            "پروتکل": "protocol", "کشور": "country",
            "موقعیت": "location", "میزان ناشناس بودن": "anonymity",
            "ناشناسی": "anonymity", "سرعت": "speed",
            "تأخیر": "latency", "تاخیر": "latency",
            "زمان فعال بودن": "uptime", "آخرین بررسی": "last checked"
        }
        for source, target in persian_aliases.items():
            value = value.replace(source, target)
        value = value.replace("&", " and ")
        value = re.sub(r"[\s_\-./\\:(){}\[\]]+", " ", value)
        value = re.sub(r"[^a-z0-9 ]", "", value)
        return re.sub(r"\s+", " ", value).strip()

    @staticmethod
    def is_iran(text):
        if not text:
            return False
        value = str(text).strip().lower()
        if "🇮🇷" in value or "ایران" in value:
            return True
        value = value.replace("ı", "i")
        value = re.sub(r"[^a-z0-9]+", " ", value)
        value = re.sub(r"\s+", " ", value).strip()
        if not value:
            return False
        compact = value.replace(" ", "")
        if compact in {"ir", "iran", "iraniran", "islamicrepublicofiran", "iranislamicrepublic"}:
            return True
        return bool(re.search(r"(?:^|\s)(?:ir|iran|islamic republic of iran|iran islamic republic)(?:\s|$)", value))

    @staticmethod
    def extract_valid_ip_port(ip_value, port_value):
        ip_value = (ip_value or "").strip()
        port_value = (port_value or "").strip()
        if not re.fullmatch(IPV4_FULL, ip_value):
            return None
        if not re.fullmatch(r"\d{1,5}", port_value):
            return None
        try:
            ip = ipaddress.IPv4Address(ip_value)
            port = int(port_value)
        except (ValueError, TypeError):
            return None
        if not ip.is_global:
            return None
        if not 1 <= port <= 65535:
            return None
        return f"{ip}:{port}"

    @staticmethod
    def extract_ip_candidate(value):
        if not value:
            return None

        matches = re.findall(
            rf"(?<![\d.])({IPV4_FULL})(?![\d.])",
            str(value)
        )

        for candidate in matches:
            try:
                ip = ipaddress.IPv4Address(candidate)
                if ip.is_global:
                    return str(ip)
            except ValueError:
                continue

        return None

    @staticmethod
    def extract_port_candidate(value):
        if not value:
            return None

        value = str(value).strip()

        exact_match = re.fullmatch(r"(\d{1,5})", value)
        if exact_match:
            port = int(exact_match.group(1))
            if 1 <= port <= 65535:
                return str(port)

        labeled_match = re.search(
            r"(?i)(?:port|پورت)\s*[:=]\s*(\d{1,5})\b",
            value
        )

        if labeled_match:
            port = int(labeled_match.group(1))
            if 1 <= port <= 65535:
                return str(port)

        return None

    @staticmethod
    def decode_data_p(value):
        if not value:
            return None
        try:
            decoded = base64.b64decode(value).decode("utf-8", errors="replace")
        except Exception:
            return None
        reversed_str = decoded[::-1]
        match = re.fullmatch(rf"({IPV4_FULL}):(\d{{1,5}})", reversed_str)
        if not match:
            return None
        return SiteProxyExtractor.extract_valid_ip_port(match.group(1), match.group(2))

    @staticmethod
    def extract_endpoint_from_cell(cell):
        if cell is None:
            return None
        pattern = re.compile(rf"(?<![\d.])({IPV4_FULL})\s*:\s*(\d{{1,5}})(?!\d)")
        values = [
            cell.get_text(" ", strip=True),
            cell.get("href", ""),
            cell.get("title", ""),
            cell.get("aria-label", ""),
            cell.get("data-proxy", ""),
            cell.get("data-endpoint", ""),
            cell.get("data-p", ""),
            cell.get("value", "")
        ]
        for value in values:
            if not value:
                continue
            decoded = unquote(str(value).replace("&amp;", "&")).strip()
            match = pattern.search(decoded)
            if match:
                proxy = SiteProxyExtractor.extract_valid_ip_port(match.group(1), match.group(2))
                if proxy:
                    return proxy
        elements = [cell] + cell.find_all(True)
        for element in elements:
            dp = element.get("data-p")
            if dp:
                proxy = SiteProxyExtractor.decode_data_p(str(dp))
                if proxy:
                    return proxy
        for element in elements:
            ipv = element.get("data-ip")
            pv = element.get("data-port")
            if ipv and pv:
                proxy = SiteProxyExtractor.extract_valid_ip_port(str(ipv).strip(), str(pv).strip())
                if proxy:
                    return proxy
        return None

    def is_proxy_already_sent(self, proxy, proxy_type):
        typed_hash = get_proxy_hash(proxy, proxy_type)
        if typed_hash in self.sent_hashes:
            return True
        legacy_hash = get_proxy_hash(proxy)
        return legacy_hash in self.sent_hashes

    def fetch_page(self, url):
        for attempt in range(REQUEST_RETRIES + 1):
            try:
                response = self.session.get(url, timeout=REQUEST_TIMEOUT)
                logger.debug(f"Fetch {url} -> status={response.status_code}, "
                             f"length={len(response.text) if response.text else 0}")
                if response.status_code == 200:
                    return response.text
                if response.status_code == 429 or response.status_code >= 500:
                    retry_after = response.headers.get("Retry-After")
                    try:
                        delay = min(max(int(retry_after), 1), 30)
                    except (TypeError, ValueError):
                        delay = min(3 * (attempt + 1), 15)
                    if attempt < REQUEST_RETRIES:
                        time.sleep(delay)
                        continue
                logger.warning(f"Site request failed: {url} [{response.status_code}]")
                return None
            except requests.RequestException as e:
                if attempt >= REQUEST_RETRIES:
                    logger.warning(f"Site request error: {url} - {e}")
                    return None
                time.sleep(1.5 * (attempt + 1))
        return None

    def parse_proxyscrape_api(self, html_text):
        proxies = []
        seen = set()
        valid_types = {"HTTP", "HTTPS", "SOCKS4", "SOCKS5"}
        lines = [l.strip().strip("\"' ,;") for l in html_text.lstrip("\ufeff").splitlines() if l.strip()]
        for line in lines:
            if not line:
                continue
            match = re.match(r"(?i)^(https?|socks4|socks5)://", line)
            if not match:
                continue
            try:
                parsed = urlparse(line)
                at = parsed.scheme.upper()
                if at not in valid_types:
                    continue
                ip = parsed.hostname
                port = parsed.port
                if not ip or port is None:
                    continue
                proxy = self.extract_valid_ip_port(ip, str(port))
                if not proxy:
                    continue
                key = (proxy, at)
                if key not in seen:
                    seen.add(key)
                    proxies.append(key)
            except (ValueError, TypeError):
                pass
        return proxies

    def parse_proxyspace_txt(self, text, proxy_type):
        proxies = []
        seen = set()
        if not text:
            return proxies
        proxy_type = (proxy_type or "").strip().upper()
        valid_types = {"HTTP", "HTTPS", "SOCKS4", "SOCKS5"}
        if proxy_type not in valid_types:
            return proxies
        pattern = re.compile(rf"^\s*({IPV4_FULL})\s*:\s*(\d{{1,5}})\s*$")
        for line in text.lstrip("\ufeff").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = pattern.fullmatch(line)
            if not match:
                continue
            proxy = self.extract_valid_ip_port(match.group(1), match.group(2))
            if not proxy:
                continue
            key = (proxy, proxy_type)
            if key in seen:
                continue
            seen.add(key)
            proxies.append(key)
        return proxies

    def parse_general_html(self, html_text, default_type="TABLE"):
        if not html_text:
            return []
        soup = BeautifulSoup(html_text, "html.parser")
        proxies = []
        seen = set()
        valid_types = {"HTTP", "HTTPS", "SOCKS4", "SOCKS5"}
        configured_type = (default_type or "").strip().upper()
        if configured_type not in valid_types:
            configured_type = None

        header_aliases = {
            "ip": {"ip", "proxy ip", "ip address", "ipaddress", "host", "hostname", "proxy host", "server ip", "server host"},
            "port": {"port", "proxy port", "server port"},
            "combined": {"proxy", "proxy server", "proxy list", "proxy address", "proxy endpoint",
                         "proxy ip port", "proxy ip address port", "ip port", "ipport", "ip address port",
                         "ip address and port", "address and port", "address port", "ip and port",
                         "ip port address", "endpoint", "server address", "address", "ipport proxy",
                         "endpoint protocol", "proxy endpoint protocol", "proxy ip port protocol"},
            "protocol": {"protocol", "protocols", "proxy protocol", "proxy protocols", "type",
                         "proxy type", "scheme", "endpoint protocol"},
            "country": {"country", "country code", "location", "country location", "region", "geo location"}
        }

        def empty_indexes():
            return {"ip": [], "port": [], "combined": [], "protocol": [], "country": []}

        def get_cells(row):
            return row.find_all(["td", "th"], recursive=False)

        def get_cell_values(cell):
            if cell is None:
                return []
            values = [cell.get_text(" ", strip=True)]
            attrs = ("title", "aria-label", "data-ip", "data-port", "data-proxy", "data-host",
                     "data-country", "data-endpoint", "data-protocol", "data-protocols",
                     "data-type", "data-scheme", "value")
            for attr in attrs:
                v = cell.get(attr)
                if v:
                    values.append(str(v))
            for tag in cell.find_all(True):
                for attr in ("href", "title", "alt", "aria-label", "data-ip", "data-port",
                             "data-proxy", "data-host", "data-country", "data-endpoint",
                             "data-protocol", "data-protocols", "data-type", "data-scheme", "value"):
                    v = tag.get(attr)
                    if v:
                        values.append(str(v))
            return [unquote(str(v)).strip() for v in values if v]

        def extract_protocols(values):
            found = []
            for value in values:
                matches = re.findall(
                    r"(?i)(?<![a-z0-9])(socks\s*4|socks\s*5|socks4|socks5|https|http)(?![a-z0-9])",
                    str(value or "")
                )
                for m in matches:
                    normalized = re.sub(r"\s+", "", m).upper()
                    if normalized in valid_types and normalized not in found:
                        found.append(normalized)
            return found

        def get_header_map(cells):
            indexes = empty_indexes()
            for index, cell in enumerate(cells):
                header = self.normalize_header(cell.get_text(" ", strip=True))
                if not header:
                    continue
                header = re.sub(r"[/_|-]+", " ", header)
                header = re.sub(r"\s+", " ", header).strip()
                for field, aliases in header_aliases.items():
                    if header in aliases:
                        indexes[field].append(index)
                if re.search(r"\bip\b", header) and re.search(r"\bport\b", header):
                    if index not in indexes["combined"]:
                        indexes["combined"].append(index)
                if any(w in header for w in ("endpoint", "proxy address")):
                    if index not in indexes["combined"]:
                        indexes["combined"].append(index)
                if any(w in header for w in ("protocol", "scheme", "proxy type")):
                    if index not in indexes["protocol"]:
                        indexes["protocol"].append(index)
                if any(w in header for w in ("country", "location", "region")):
                    if index not in indexes["country"]:
                        indexes["country"].append(index)
            return indexes

        def get_header_score(indexes):
            return (len(indexes["ip"]) * 3 + len(indexes["port"]) * 3
                    + len(indexes["combined"]) * 4 + len(indexes["protocol"]) * 2
                    + len(indexes["country"]))

        def get_row_protocols(cells, indexes):
            found = []
            for index in indexes["protocol"]:
                if index < len(cells):
                    for p in extract_protocols(get_cell_values(cells[index])):
                        if p not in found:
                            found.append(p)
            if found:
                return found
            for index in indexes["combined"]:
                if index < len(cells):
                    for p in extract_protocols(get_cell_values(cells[index])):
                        if p not in found:
                            found.append(p)
            if found:
                return found
            for cell in cells:
                for p in extract_protocols(get_cell_values(cell)):
                    if p not in found:
                        found.append(p)
            if found:
                return found
            return [configured_type] if configured_type else []

        def get_row_country_status(cells, indexes):
            if indexes["country"]:
                vals = [" ".join(get_cell_values(cells[i])) for i in indexes["country"] if i < len(cells)]
                meaningful = [v for v in vals if v.lower().strip() not in {"", "-", "--", "n/a", "na", "unknown", "null", "none"}]
                if any(self.is_iran(v) for v in meaningful):
                    return True, True
                if meaningful:
                    return False, True
                return True, False

            for cell in cells:
                for tag in [cell] + cell.find_all(True):
                    cv = tag.get("data-country")
                    if cv:
                        return self.is_iran(str(cv)), True
                    for attr in ("title", "aria-label", "alt"):
                        v = tag.get(attr)
                        if not v:
                            continue
                        v = str(v).strip()
                        if self.is_iran(v):
                            return True, True
                        if re.search(r"(?i)\b(?:country|location)\s*[:=]", v):
                            return False, True

            page_has_iran = (
                "🇮🇷" in html_text
                or "iran" in html_text.lower()
                or "ایران" in html_text
            )

            if page_has_iran:
                return True, True

            return True, False

        def get_scalar_value(cell, field):
            if cell is None:
                return None

            for value in get_cell_values(cell):
                if field == "ip":
                    result = self.extract_ip_candidate(value)
                elif field == "port":
                    result = self.extract_port_candidate(value)
                else:
                    return None

                if result:
                    return result

            return None

        def get_endpoint(cells, indexes):
            for index in indexes["combined"]:
                if index < len(cells):
                    proxy = self.extract_endpoint_from_cell(cells[index])
                    if proxy:
                        return proxy
            if indexes["ip"] and indexes["port"]:
                ip_values = []
                port_values = []
                for index in indexes["ip"]:
                    if index < len(cells):
                        v = get_scalar_value(cells[index], "ip")
                        if v and v not in ip_values:
                            ip_values.append(v)
                for index in indexes["port"]:
                    if index < len(cells):
                        v = get_scalar_value(cells[index], "port")
                        if v and v not in port_values:
                            port_values.append(v)
                if len(ip_values) == 1 and len(port_values) == 1:
                    return self.extract_valid_ip_port(ip_values[0], port_values[0])
                return None
            for cell in cells:
                proxy = self.extract_endpoint_from_cell(cell)
                if proxy:
                    return proxy
            return None

        def add_proxy(proxy, actual_types):
            if not proxy:
                return 0
            added = 0
            for at in actual_types:
                if at not in valid_types:
                    continue
                key = (proxy, at)
                if key in seen:
                    continue
                seen.add(key)
                proxies.append(key)
                added += 1
            return added

        tables = soup.find_all("table")
        logger.debug(f"parse_general_html -> tables_found={len(tables)}")
        country_column_detected = False

        for table_index, table in enumerate(tables):
            rows = [r for r in table.find_all("tr") if r.find_parent("table") is table]
            if not rows:
                continue
            header_row_index = None
            indexes = empty_indexes()
            best_score = 0
            for row_index, row in enumerate(rows[:15]):
                cells = get_cells(row)
                if not cells:
                    continue
                candidate = get_header_map(cells)
                has_endpoint = bool(candidate["combined"] or (candidate["ip"] and candidate["port"]))
                if not has_endpoint:
                    continue
                score = get_header_score(candidate)
                if score > best_score:
                    best_score = score
                    indexes = candidate
                    header_row_index = row_index
            if header_row_index is not None:
                if indexes["country"]:
                    country_column_detected = True
            start_index = (header_row_index + 1) if header_row_index is not None else 0
            logger.debug(
                f"Table #{table_index}: rows={len(rows)}, header={header_row_index}, "
                f"ip={indexes['ip']}, port={indexes['port']}, "
                f"combined={indexes['combined']}, protocol={indexes['protocol']}, "
                f"country={indexes['country']}"
            )
            table_count = 0
            for row in rows[start_index:]:
                cells = get_cells(row)
                if not cells:
                    continue
                cv, cd = get_row_country_status(cells, indexes)
                if cd and not cv:
                    continue
                proxy = get_endpoint(cells, indexes)
                if not proxy:
                    continue
                at = get_row_protocols(cells, indexes)
                table_count += add_proxy(proxy, at)
            logger.debug(f"Table #{table_index} -> extracted={table_count}")

        if not tables or (not proxies and not country_column_detected):
            text_content = soup.get_text("\n", strip=True)
            logger.debug(f"parse_general_html fallback -> text_len={len(text_content)}, tables={len(tables)}")
            url_pattern = re.compile(rf"(?i)\b(https?|socks4|socks5)://[^\s<>\"'()]*?({IPV4_FULL}):(\d{{1,5}})")
            for match in url_pattern.finditer(text_content):
                protocol, ip, port = match.groups()
                proxy = self.extract_valid_ip_port(ip, port)
                if proxy:
                    add_proxy(proxy, [protocol.upper()])
            structured_blocks = soup.find_all(["pre", "code"])
            if not tables:
                structured_text = text_content
            else:
                structured_text = "\n".join(b.get_text("\n", strip=True) for b in structured_blocks)
            if configured_type and structured_text:
                endpoint_pattern = re.compile(rf"^\s*({IPV4_FULL})\s*:\s*(\d{{1,5}})\s*$")
                for line in structured_text.splitlines():
                    match = endpoint_pattern.fullmatch(line.strip())
                    if not match:
                        continue
                    proxy = self.extract_valid_ip_port(match.group(1), match.group(2))
                    if proxy:
                        add_proxy(proxy, [configured_type])
        logger.info(f"parse_general_html completed -> {len(proxies)} unique proxies")
        return proxies

    def extract_from_site(self, url, default_type):
        all_proxies = []
        seen_proxies = set()
        visited_urls = set()
        current_url = url
        pages_processed = 0
        original_parsed = urlparse(url)
        original_domain = original_parsed.netloc.lower().removeprefix("www.")
        original_path = original_parsed.path or "/"
        original_path = re.sub(r"/+", "/", original_path)
        if not original_path.endswith("/"):
            original_path += "/"
        api_site = original_domain == "api.proxyscrape.com"

        plain_http_api = (
            original_domain == "thefreeproxylist.com"
            and original_path.startswith("/api/proxy-list")
        ) or (
            original_domain == "proxy-list.download"
            and original_path.startswith("/api/v1/get")
        )

        if "proxyspace.pro" in original_domain:
            parsed_url = urlparse(url)
            base_path = parsed_url.path.rstrip("/") + "/"
            base_url = parsed_url._replace(path=base_path, params="", query="", fragment="").geturl()
            protocol_files = {
                "http.txt": "HTTP", "https.txt": "HTTPS",
                "socks4.txt": "SOCKS4", "socks5.txt": "SOCKS5"
            }
            for filename, proxy_type in protocol_files.items():
                file_url = urljoin(base_url, filename)
                text = self.fetch_page(file_url)
                if not text:
                    logger.warning(f"ProxySpace file unavailable: {file_url}")
                    continue
                found = self.parse_proxyspace_txt(text, proxy_type)
                for proxy in found:
                    if proxy not in seen_proxies:
                        seen_proxies.add(proxy)
                        all_proxies.append(proxy)
                logger.info(f"ProxySpace {proxy_type} -> {len(found)} proxies")
            logger.info(f"ProxySpace completed: {url} -> {len(all_proxies)} proxies")
            return all_proxies

        def is_valid_pagination_path(candidate_path):
            candidate_path = re.sub(r"/+", "/", candidate_path or "/")
            if candidate_path == original_path:
                return True
            base_path = original_path.rstrip("/")
            if not base_path:
                return candidate_path.startswith("/")
            return candidate_path.startswith(base_path + "/")

        def pagination_score(anchor, parsed_link):
            lt = anchor.get_text(" ", strip=True).lower()
            al = (anchor.get("aria-label", "") or "").lower()
            title = (anchor.get("title", "") or "").lower()
            rel = anchor.get("rel", [])
            if isinstance(rel, str):
                rel = rel.split()
            rel = [str(r).lower() for r in rel]
            indicators = (lt, al, title)
            score = 0
            if "next" in rel:
                score += 10
            if any(m in v for v in indicators for m in ("next", "older", "load more", "next page", "بعدی", "صفحه بعد")):
                score += 8
            if lt.strip() in {"»", "›", "→", ">"}:
                score += 5
            q = parse_qs(parsed_link.query)
            for key in ("page", "p", "paged", "offset", "start"):
                if key in q:
                    score += 3
            if re.search(r"/(?:page|pages)/\d+/?$", parsed_link.path.lower()):
                score += 3
            return score

        while current_url and pages_processed < MAX_SITE_PAGES:
            current_url = current_url.strip()
            if current_url in visited_urls:
                logger.warning(f"Repeated pagination URL detected: {current_url}")
                break
            visited_urls.add(current_url)
            html_text = self.fetch_page(current_url)
            if not html_text:
                logger.info(f"Site fetch failed: {current_url} (page={pages_processed + 1})")
                break
            pages_processed += 1
            try:
                current_domain = urlparse(current_url).netloc.lower().removeprefix("www.")
                if api_site:
                    proxies = self.parse_proxyscrape_api(html_text)
                elif plain_http_api:
                    proxies = self.parse_proxyspace_txt(html_text, "HTTP")
                else:
                    proxies = self.parse_general_html(html_text, default_type)
                logger.debug(f"Parsed {current_url} -> raw={len(proxies)} proxies")
                for proxy in proxies:
                    if proxy not in seen_proxies:
                        seen_proxies.add(proxy)
                        all_proxies.append(proxy)
                if api_site or plain_http_api:
                    break
                soup = BeautifulSoup(html_text, "html.parser")
                current_parsed = urlparse(current_url)
                next_candidates = []
                for anchor in soup.find_all("a", href=True):
                    href_value = anchor.get("href", "").strip()
                    if not href_value:
                        continue
                    href = urljoin(current_url, href_value)
                    parsed_link = urlparse(href)
                    if parsed_link.scheme not in {"http", "https"}:
                        continue
                    link_domain = parsed_link.netloc.lower().removeprefix("www.")
                    if link_domain != original_domain:
                        continue
                    if not is_valid_pagination_path(parsed_link.path):
                        continue
                    normalized_url = parsed_link._replace(fragment="").geturl()
                    if normalized_url in visited_urls or normalized_url == current_url:
                        continue
                    score = pagination_score(anchor, parsed_link)
                    if score <= 0:
                        continue
                    if (parsed_link.path.rstrip("/") == current_parsed.path.rstrip("/")
                            and parsed_link.query == current_parsed.query):
                        continue
                    next_candidates.append((score, normalized_url))
                if not next_candidates:
                    break
                next_candidates.sort(key=lambda x: x[0], reverse=True)
                next_link = next_candidates[0][1]
                if next_link in visited_urls:
                    logger.warning(f"Pagination loop prevented: {next_link}")
                    break
                logger.debug(f"Pagination selected: {next_link}")
                current_url = next_link
                if pages_processed < MAX_SITE_PAGES:
                    time.sleep(0.5)
            except Exception as e:
                logger.exception(f"Site extraction failed for {current_url}: {e}")
                break

        if pages_processed > 0:
            logger.info(f"Site parsed: {url} -> {len(all_proxies)} proxies "
                        f"(pages={pages_processed}, visited={len(visited_urls)})")
        return all_proxies

    def collect_all_site_proxies(self):
        all_proxies = []
        seen = set()
        stats = {"HTTP": 0, "HTTPS": 0, "SOCKS4": 0, "SOCKS5": 0}
        valid_types = set(stats)

        logger.info(f"Starting collection from {len(PROXY_SITES)} sites")

        for site_index, (url, p_type) in enumerate(PROXY_SITES, start=1):
            configured_type = (p_type or "").strip().upper()
            logger.info(
                f"Processing site {site_index}/{len(PROXY_SITES)}: "
                f"{url} ({configured_type})"
            )

            found = self.extract_from_site(url, configured_type)
            site_new = 0

            rejected = {
                "invalid_type": 0,
                "invalid_format": 0,
                "invalid_ip_port": 0,
                "duplicate_site": 0,
                "already_sent": 0,
                "type_limit": 0
            }

            for ip_port, actual_type in found:
                actual_type = (actual_type or "").strip().upper()

                if actual_type not in valid_types:
                    rejected["invalid_type"] += 1
                    continue

                match = re.fullmatch(rf"({IPV4_FULL}):(\d{{1,5}})", ip_port)

                if not match:
                    rejected["invalid_format"] += 1
                    continue

                ip, port = match.groups()
                normalized = self.extract_valid_ip_port(ip, port)

                if not normalized:
                    rejected["invalid_ip_port"] += 1
                    continue

                key = (normalized, actual_type)

                if key in seen:
                    rejected["duplicate_site"] += 1
                    continue

                if self.is_proxy_already_sent(normalized, actual_type):
                    rejected["already_sent"] += 1
                    continue

                if stats[actual_type] >= MAX_SITE_PROXIES_PER_TYPE:
                    rejected["type_limit"] += 1
                    continue

                seen.add(key)
                stats[actual_type] += 1
                all_proxies.append((normalized, actual_type))
                site_new += 1

            logger.info(
                f"Site statistics: {url} | "
                f"Extracted: {len(found)} | "
                f"New: {site_new} | "
                f"Already sent: {rejected['already_sent']} | "
                f"Duplicate: {rejected['duplicate_site']} | "
                f"Invalid type: {rejected['invalid_type']} | "
                f"Invalid format: {rejected['invalid_format']} | "
                f"Invalid IP/Port: {rejected['invalid_ip_port']} | "
                f"Type limit: {rejected['type_limit']}"
            )

        logger.info(
            f"Total site proxies collected: {len(all_proxies)} | "
            f"HTTP: {stats['HTTP']} | HTTPS: {stats['HTTPS']} | "
            f"SOCKS4: {stats['SOCKS4']} | SOCKS5: {stats['SOCKS5']}"
        )

        return all_proxies


async def run():
    init_db()
    deleted = clean_old_proxies()
    if deleted:
        logger.info(f"Cleaned {deleted} old proxies.")

    ext = SiteProxyExtractor()
    sender = TelegramSender(BOT_TOKEN, CHANNEL_ID)

    proxies = ext.collect_all_site_proxies()

    if not proxies:
        logger.info("No new site proxies found.")
        return

    http_list = [p for p, t in proxies if t == "HTTP"]
    https_list = [p for p, t in proxies if t == "HTTPS"]
    socks4_list = [p for p, t in proxies if t == "SOCKS4"]
    socks5_list = [p for p, t in proxies if t == "SOCKS5"]

    text_groups = [
        (http_list, "🌐 🅷🆃🆃🅿️ 🅿️🆁🅾️🆇🆈", "HTTP", STICKER_HTTP),
        (https_list, "🔒 🅷🆃🆃🅿️🆂 🅿️🆁🅾️🆇🆈", "HTTPS", STICKER_HTTPS),
        (socks4_list, "🧦 🆂🅾️🅲🅺🆂4⃣ 🅿️🆁🅾️🆇🆈", "SOCKS4", STICKER_SOCKS4),
        (socks5_list, "🧦 🆂🅾️🅲🅺🆂5⃣ 🅿️🆁🅾️🆇🆈", "SOCKS5", STICKER_SOCKS5),
    ]

    sent_count = 0
    for proxy_list, title, proxy_type, sticker_id in text_groups:
        if not proxy_list:
            continue
        sender.send_sticker(sticker_id)
        await asyncio.sleep(0.5)
        successful = sender.send_proxies_text(proxy_list, title)
        if successful:
            mark_as_sent_batch([(p, proxy_type) for p in successful])
            for p in successful:
                h = get_proxy_hash(p, proxy_type)
                ext.sent_hashes.add(h)
            sent_count += len(successful)

    logger.info(f"Site run completed. Sent: {sent_count} proxies.")


if __name__ == "__main__":
    asyncio.run(run())
