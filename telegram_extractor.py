import requests
import re
import time
import os
import asyncio
import ipaddress
import logging
from datetime import datetime, timezone
from typing import List, Tuple, Optional
from urllib.parse import urlparse, urlencode, unquote, parse_qs

from bs4 import BeautifulSoup

from common import (
    BOT_TOKEN, CHANNEL_ID,
    STICKER_CHANNELS,
    init_db, clean_old_proxies, get_sent_proxy_hashes,
    mark_as_sent_batch, get_proxy_hash,
    TelegramSender
)

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - [TELEGRAM] - %(levelname)s - %(message)s"
)
logger = logging.getLogger("telegram")

CHANNELS_RAW = os.environ.get("TELEGRAM_CHANNELS", "").strip()
CHANNELS = list(dict.fromkeys([c.strip() for c in CHANNELS_RAW.splitlines() if c.strip()]))

IPV4 = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IPV4_FULL = rf"{IPV4}(?:\.{IPV4}){{3}}"
MT_SECRET = r"[A-Za-z0-9_+/=\-]{16,}"
SOCKS_CRED = r"[^:\s]+"

WEBPROXY_PATTERNS = [
    rf"(https?://(?:t|telegram)\.me/webproxy\?[^\s<>\"'()]+)",
    rf"(tg://webproxy\?[^\s<>\"'()]+)"
]

AD_KEYWORDS = [
    "join", "channel", "عضویت", "کانال", "ادمین", "خرید", "فروش", "تبلیغ",
    "instagram.com", "اینستاگرام", "آموزش", "tutorial", "support",
    "telegram.me/join", "t.me/join", "click", "لینک عضویت"
]

MAX_PROXIES_PER_POST = 20
MAX_MESSAGES_PER_CHANNEL = 50
MAX_PAGES_PER_CHANNEL = 5
REQUEST_TIMEOUT = 20
REQUEST_RETRIES = 2

WEBPROXY_PREFIXES = (
    "https://t.me/webproxy?",
    "http://t.me/webproxy?",
    "https://telegram.me/webproxy?",
    "http://telegram.me/webproxy?",
    "tg://webproxy?"
)


def get_scan_date():
    return datetime.now(timezone.utc).date()


def parse_telegram_message_date(message):
    time_tag = message.find("time", attrs={"datetime": True})
    if time_tag is None:
        return None
    date_value = time_tag.get("datetime", "").strip()
    if not date_value:
        return None
    try:
        dt = datetime.fromisoformat(date_value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).date()
    except (ValueError, TypeError):
        return None


def is_webproxy_string(value):
    if not value:
        return False
    return value.strip().lower().startswith(WEBPROXY_PREFIXES)


class MTProtoSocksExtractor:
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        })
        self.sent_hashes = get_sent_proxy_hashes()
        self.scan_date = get_scan_date()
        logger.info(f"Daily extraction boundary: {self.scan_date} UTC")

    def is_proxy_already_sent(self, proxy):
        proxy_type = self.classify_proxy(proxy)
        if proxy_type:
            typed_hash = get_proxy_hash(proxy, proxy_type)
            if typed_hash in self.sent_hashes:
                return True
        legacy_hash = get_proxy_hash(proxy)
        return legacy_hash in self.sent_hashes

    def has_ad_keywords(self, text):
        if not text:
            return False
        text_lower = text.lower()
        matches = sum(1 for k in AD_KEYWORDS if k.lower() in text_lower)
        return matches >= 2

    def extract_from_text(self, text):
        out = []
        if not text:
            return out
        text = text.replace("&amp;", "&").replace("&#x26;", "&")
        patterns = [
            rf"(mtproto://[^\s<>\"'()]+)",
            rf"(https?://(?:t|telegram)\.me/proxy\?[^\s<>\"'()]+)",
            rf"(https?://(?:t|telegram)\.me/socks\?[^\s<>\"'()]+)",
            rf"(tg://proxy\?[^\s<>\"'()]+)",
            rf"(tg://socks\?[^\s<>\"'()]+)",
            rf"(socks5://[^\s<>\"'()]+)",
            rf"({IPV4_FULL}:\d{{1,5}}:{MT_SECRET})",
            rf"({IPV4_FULL}:\d{{1,5}}:{SOCKS_CRED}:{SOCKS_CRED})"
        ]
        for pattern in patterns:
            try:
                matches = re.findall(pattern, text, re.IGNORECASE)
                if matches:
                    out.extend(matches)
            except re.error as e:
                logger.error(f"Regex error: {e}")
        cleaned = []
        for proxy in out:
            proxy = proxy.strip().rstrip(".,;)]}>\"'،؛")
            if proxy:
                cleaned.append(proxy)
        return list(dict.fromkeys(cleaned))

    def extract_webproxy_from_text(self, text):
        out = []
        if not text:
            return out
        text = text.replace("&amp;", "&").replace("&#x26;", "&")
        for pattern in WEBPROXY_PATTERNS:
            try:
                matches = re.findall(pattern, text, re.IGNORECASE)
                if matches:
                    out.extend(matches)
            except re.error as e:
                logger.error(f"WebProxy regex error: {e}")
        cleaned = []
        for proxy in out:
            proxy = proxy.strip().rstrip(".,;)]}>\"'،؛")
            if proxy:
                cleaned.append(proxy)
        return list(dict.fromkeys(cleaned))

    def is_webproxy(self, proxy):
        return is_webproxy_string(proxy)

    def normalize_webproxy(self, proxy):
        if not proxy:
            return proxy
        proxy = proxy.strip().rstrip(".,;)]}>\"'،؛")
        proxy = proxy.replace("&amp;", "&").replace("&#x26;", "&")
        return proxy

    def validate_ipv4(self, value):
        try:
            ipaddress.IPv4Address(value)
            return True
        except ValueError:
            return False

    def validate_port(self, value):
        try:
            port = int(value)
            return 1 <= port <= 65535
        except (TypeError, ValueError):
            return False

    def normalize_proxy(self, proxy):
        if not proxy:
            return ""
        proxy = proxy.strip().rstrip(".,;)]}>\"'،؛")
        proxy = proxy.replace("&amp;", "&").replace("&#x26;", "&")
        if self.is_webproxy(proxy):
            return self.normalize_webproxy(proxy)
        lower = proxy.lower()
        if lower.startswith((
            "http://t.me/proxy?", "https://t.me/proxy?",
            "http://t.me/socks?", "https://t.me/socks?",
            "http://telegram.me/proxy?", "https://telegram.me/proxy?",
            "http://telegram.me/socks?", "https://telegram.me/socks?",
            "tg://proxy?", "tg://socks?", "mtproto://"
        )):
            return proxy
        if lower.startswith("socks5://"):
            try:
                parsed = urlparse(proxy)
                if not parsed.hostname or parsed.port is None:
                    return ""
                server = parsed.hostname
                if not self.validate_ipv4(server):
                    return ""
                if not self.validate_port(str(parsed.port)):
                    return ""
                params = [("server", server), ("port", str(parsed.port))]
                if parsed.username is not None:
                    params.append(("user", unquote(parsed.username)))
                if parsed.password is not None:
                    params.append(("pass", unquote(parsed.password)))
                return "tg://socks?" + urlencode(params)
            except (ValueError, TypeError):
                return ""
        match = re.fullmatch(rf"({IPV4_FULL}):(\d{{1,5}}):([^:\s]+):([^:\s]+)", proxy)
        if match:
            ip, port, user, password = match.groups()
            if (self.validate_ipv4(ip) and self.validate_port(port)
                    and len(user) <= 64 and len(password) <= 128):
                return "tg://socks?" + urlencode({
                    "server": ip, "port": port, "user": user, "pass": password
                })
            return ""
        match = re.fullmatch(rf"({IPV4_FULL}):(\d{{1,5}}):([A-Za-z0-9_+/=\-]{{16,}})", proxy)
        if match:
            ip, port, secret = match.groups()
            if self.validate_ipv4(ip) and self.validate_port(port):
                return f"tg://proxy?server={ip}&port={port}&secret={secret}"
            return ""
        return proxy

    def fetch_page(self, url, before=None):
        telegram_url = url
        if before is not None:
            parsed = urlparse(telegram_url)
            query = parse_qs(parsed.query)
            query["before"] = [str(before)]
            telegram_url = parsed._replace(query=urlencode(query, doseq=True), fragment="").geturl()
        for attempt in range(REQUEST_RETRIES + 1):
            try:
                response = self.session.get(telegram_url, timeout=REQUEST_TIMEOUT)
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
                logger.warning(f"Channel request failed: {url} [{response.status_code}]")
                return None
            except requests.RequestException as e:
                if attempt >= REQUEST_RETRIES:
                    logger.warning(f"Channel request error: {url} - {e}")
                    return None
                time.sleep(1.5 * (attempt + 1))
        return None

    def extract_proxies_from_channel(self, url):
        result = []
        seen = set()
        total_messages = 0
        scanned_messages = 0
        text_proxies = 0
        button_proxies = 0
        duplicate_proxies = 0
        already_sent = 0
        ad_messages = 0
        pages_loaded = 0
        before = None
        previous_oldest_id = None
        stop_scanning = False

        for page_number in range(1, MAX_PAGES_PER_CHANNEL + 1):
            if stop_scanning:
                break
            html = self.fetch_page(url, before=before)
            if not html:
                if page_number == 1:
                    return []
                break
            pages_loaded += 1
            try:
                soup = BeautifulSoup(html, "html.parser")
                messages = soup.find_all("div", class_="tgme_widget_message")
                if not messages:
                    messages = soup.find_all("div", class_="tgme_widget_message_wrap")
                if not messages:
                    logger.warning(f"{url} -> no Telegram messages found on page {page_number}")
                    if page_number == 1:
                        return []
                    break
                total_messages += len(messages)
                page_oldest_id = None
                for message in messages:
                    if MAX_MESSAGES_PER_CHANNEL > 0 and scanned_messages >= MAX_MESSAGES_PER_CHANNEL:
                        stop_scanning = True
                        break
                    message_id = message.get("data-post", "")
                    if message_id:
                        try:
                            mn = int(message_id.rsplit("/", 1)[-1])
                            if page_oldest_id is None or mn < page_oldest_id:
                                page_oldest_id = mn
                        except (ValueError, AttributeError):
                            pass
                    message_date = parse_telegram_message_date(message)
                    if message_date is None:
                        continue
                    if message_date < self.scan_date:
                        logger.info(f"Daily boundary reached: {url} | message_date={message_date} | scan_date={self.scan_date}")
                        stop_scanning = True
                        break
                    if message_date > self.scan_date:
                        continue
                    text_nodes = message.find_all("div", class_="tgme_widget_message_text")
                    message_text = " ".join(n.get_text(" ", strip=True) for n in text_nodes).strip()
                    scanned_messages += 1
                    found_wp = self.extract_webproxy_from_text(message_text)
                    sanitized = message_text
                    for wp in found_wp:
                        sanitized = sanitized.replace(wp, " ")
                    found_text = self.extract_from_text(sanitized)
                    text_proxies += len(found_text) + len(found_wp)
                    bp_before = len(result)
                    for p in found_wp:
                        n = self.normalize_webproxy(p)
                        if not n or not self.is_webproxy(n):
                            continue
                        if n in seen:
                            duplicate_proxies += 1
                            continue
                        if self.is_proxy_already_sent(n):
                            already_sent += 1
                            continue
                        seen.add(n)
                        result.append(n)
                    for p in found_text:
                        if self.is_webproxy(p):
                            continue
                        n = self.normalize_proxy(p)
                        if not n or self.is_webproxy(n):
                            continue
                        if n in seen:
                            duplicate_proxies += 1
                            continue
                        if self.is_proxy_already_sent(n):
                            already_sent += 1
                            continue
                        seen.add(n)
                        result.append(n)
                    buttons = message.find_all("a", href=True)
                    for btn in buttons:
                        href = btn.get("href", "").strip()
                        if not href:
                            continue
                        href = href.replace("&amp;", "&").replace("&#x26;", "&")
                        hl = href.lower()
                        if "joinchat" in hl or "/+" in href:
                            continue
                        if is_webproxy_string(href):
                            n = self.normalize_webproxy(href)
                            if not n or not self.is_webproxy(n):
                                continue
                            button_proxies += 1
                            if n in seen:
                                duplicate_proxies += 1
                                continue
                            if self.is_proxy_already_sent(n):
                                already_sent += 1
                                continue
                            seen.add(n)
                            result.append(n)
                            continue
                        valid = (
                            hl.startswith("tg://proxy?") or hl.startswith("tg://socks?")
                            or hl.startswith("https://t.me/proxy?") or hl.startswith("http://t.me/proxy?")
                            or hl.startswith("https://t.me/socks?") or hl.startswith("http://t.me/socks?")
                            or hl.startswith("https://telegram.me/proxy?") or hl.startswith("http://telegram.me/proxy?")
                            or hl.startswith("https://telegram.me/socks?") or hl.startswith("http://telegram.me/socks?")
                            or hl.startswith("mtproto://") or hl.startswith("socks5://")
                        )
                        if not valid:
                            continue
                        n = self.normalize_proxy(href)
                        if not n or self.is_webproxy(n):
                            continue
                        button_proxies += 1
                        if n in seen:
                            duplicate_proxies += 1
                            continue
                        if self.is_proxy_already_sent(n):
                            already_sent += 1
                            continue
                        seen.add(n)
                        result.append(n)
                    if (not found_text and not found_wp
                            and len(result) == bp_before
                            and self.has_ad_keywords(message_text)):
                        ad_messages += 1
                if stop_scanning:
                    break
                if page_oldest_id is None:
                    break
                if previous_oldest_id is not None and page_oldest_id >= previous_oldest_id:
                    break
                previous_oldest_id = page_oldest_id
                if len(result) >= MAX_MESSAGES_PER_CHANNEL * MAX_PROXIES_PER_POST:
                    break
                before = page_oldest_id
                time.sleep(0.3)
            except Exception as e:
                logger.error(f"Extraction failed for {url} on page {page_number}: {e}")
                break
        if pages_loaded == 0:
            return []
        logger.info(
            f"{url} -> pages={pages_loaded}, messages={total_messages}, "
            f"scanned={scanned_messages}, text={text_proxies}, buttons={button_proxies}, "
            f"duplicates={duplicate_proxies}, already_sent={already_sent}, "
            f"ads={ad_messages}, new={len(result)}"
        )
        return result

    def classify_proxy(self, proxy):
        if self.is_webproxy(proxy):
            return "WEB Proxy"
        pl = proxy.lower()
        if (pl.startswith("tg://proxy?") or pl.startswith("https://t.me/proxy?")
                or pl.startswith("http://t.me/proxy?")
                or pl.startswith("https://telegram.me/proxy?")
                or pl.startswith("http://telegram.me/proxy?")
                or pl.startswith("mtproto://")):
            return "MTProto"
        if (pl.startswith("tg://socks?") or pl.startswith("https://t.me/socks?")
                or pl.startswith("http://t.me/socks?")
                or pl.startswith("https://telegram.me/socks?")
                or pl.startswith("http://telegram.me/socks?")
                or pl.startswith("socks5://")):
            return "SOCKS5"
        return None

    def collect_all_proxies(self):
        all_proxies = []
        seen = set()
        unknown_rejected = 0
        logger.info(f"Starting collection from {len(CHANNELS)} channels")
        for idx, channel in enumerate(CHANNELS, start=1):
            logger.info(f"Processing channel {idx}/{len(CHANNELS)}: {channel}")
            proxies = self.extract_proxies_from_channel(channel)
            channel_new = 0
            for proxy in proxies:
                if proxy in seen:
                    continue
                pt = self.classify_proxy(proxy)
                if pt is None:
                    unknown_rejected += 1
                    logger.warning(f"Rejected unknown proxy type: {proxy[:80]}")
                    continue
                seen.add(proxy)
                all_proxies.append((proxy, pt))
                channel_new += 1
            logger.info(f"Channel completed: {channel} -> {channel_new} new unique proxies")
        mtproto = sum(1 for _, t in all_proxies if t == "MTProto")
        socks5 = sum(1 for _, t in all_proxies if t == "SOCKS5")
        webproxy = sum(1 for _, t in all_proxies if t == "WEB Proxy")
        logger.info(
            f"Total new proxies collected: {len(all_proxies)} | "
            f"MTProto: {mtproto} | SOCKS5: {socks5} | "
            f"WEB Proxy: {webproxy} | Rejected unknown: {unknown_rejected}"
        )
        return all_proxies


async def run():
    init_db()
    deleted = clean_old_proxies()
    if deleted:
        logger.info(f"Cleaned {deleted} old proxies.")

    ext = MTProtoSocksExtractor()
    sender = TelegramSender(BOT_TOKEN, CHANNEL_ID)

    proxies = ext.collect_all_proxies()

    if not proxies:
        logger.info("No new Telegram proxies found.")
        return

    seen = set()
    unique = []
    for p, t in proxies:
        key = (p, t)
        if key not in seen:
            seen.add(key)
            unique.append((p, t))

    total_batches = (len(unique) + MAX_PROXIES_PER_POST - 1) // MAX_PROXIES_PER_POST
    logger.info(f"Sending {len(unique)} Telegram inline proxies in {total_batches} batches.")

    sender.send_sticker(STICKER_CHANNELS)
    await asyncio.sleep(0.5)

    sent_count = 0
    for index in range(0, len(unique), MAX_PROXIES_PER_POST):
        batch = unique[index:index + MAX_PROXIES_PER_POST]
        batch_num = (index // MAX_PROXIES_PER_POST) + 1
        msg_id = sender.send_proxies_batch(batch)
        if msg_id:
            mark_as_sent_batch(batch)
            for p, t in batch:
                h = get_proxy_hash(p, t)
                ext.sent_hashes.add(h)
            sent_count += len(batch)
            logger.info(f"Batch {batch_num} sent successfully: {msg_id}")
        else:
            logger.error(f"Batch {batch_num} failed.")
        await asyncio.sleep(1)

    logger.info(f"Telegram run completed. Sent: {sent_count} proxies.")


if __name__ == "__main__":
    asyncio.run(run())
