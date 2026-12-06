import requests
import re
import json
import hashlib
import time
import os
import base64
import asyncio
import sqlite3
import logging
import ipaddress

from datetime import datetime, timedelta, timezone
from typing import List, Tuple, Optional
from urllib.parse import urlparse, urlencode, unquote, parse_qs, urljoin

from bs4 import BeautifulSoup

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger(__name__)

BOT_TOKEN = os.environ.get("BOT_TOKEN")
CHANNEL_ID = int(os.environ.get("CHANNEL_ID", "-1002325683219"))

if not BOT_TOKEN:
    raise ValueError("BOT_TOKEN environment variable is required")

CHANNELS_RAW = os.environ.get("TELEGRAM_CHANNELS", "").strip()
CHANNELS = list(dict.fromkeys([c.strip() for c in CHANNELS_RAW.splitlines() if c.strip()]))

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
MT_SECRET = r"[A-Za-z0-9_+/=\-]{16,}"
SOCKS_CRED = r"[^:\s]+"

PROXY_PATTERNS = [
    rf"(mtproto://[^\s<>\"'()]+)",
    rf"(https?://(?:t|telegram)\.me/proxy\?[^\s<>\"'()]+)",
    rf"(https?://(?:t|telegram)\.me/socks\?[^\s<>\"'()]+)",
    rf"(tg://proxy\?[^\s<>\"'()]+)",
    rf"(tg://socks\?[^\s<>\"'()]+)",
    rf"(socks5://[^\s<>\"'()]+)",
    rf"({IPV4_FULL}:\d{{1,5}}:{MT_SECRET})",
    rf"({IPV4_FULL}:\d{{1,5}}:{SOCKS_CRED}:{SOCKS_CRED})"
]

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
MAX_SITE_PROXIES_PER_TYPE = 100
MAX_MESSAGES_PER_CHANNEL = 50
MAX_PAGES_PER_CHANNEL = 5
MAX_SITE_PAGES = 5

KEEP_HOURS = 24

REQUEST_TIMEOUT = 20
TELEGRAM_TIMEOUT = 30
REQUEST_RETRIES = 2
SEND_RETRIES = 3

DB_PATH = "sent_proxies.db"

STICKER_CHANNELS = "CAACAgQAAxkBAAFYxoVrEveobLeQ1CgUHpWgns7nT4VYGAACZiMAAk1DmFB58LWJltcngj0E"
STICKER_HTTP = "CAACAgQAAxkBAAFYxqFrEvlYUBEFsJNxedqxq2xRsWb8LgAC5yIAAksTmFAzuOLbrZRcPz0E"
STICKER_HTTPS = "CAACAgQAAxkBAAFYxqVrEvnysI0v77pmiUEtcWzhCITtygACKSIAAqeumVBio6FfxYbxtz0E"
STICKER_SOCKS4 = "CAACAgQAAxkBAAFYxqlrEvo2zJZ6qaX0ycD-5hkSEtxT6wAClx4AAg_CmVB2WARXLKwH9T0E"
STICKER_SOCKS5 = "CAACAgQAAxkBAAFYxqtrEvp53F2qfpWT8dW2C7pEFlxxXwACVDsAAp3CmVBUMsJ_tYZj_D0E"

WEBPROXY_PREFIXES = (
    "https://t.me/webproxy?",
    "http://t.me/webproxy?",
    "https://telegram.me/webproxy?",
    "http://telegram.me/webproxy?",
    "tg://webproxy?"
)

TEXT_FOOTER = (
    "\n\n⚠️<b>برای تست و بررسی پروکسی‌های HTTP, HTTPS, SOCKS4 و SOCKS5 "
    "از ابزارهای پین‌شده در کانال استفاده کنید.</b>"
    "\n\n➖➖➖➖➖➖➖➖"
    "\n<blockquote>@AristaProxy</blockquote>"
    "\n➖➖➖➖➖➖➖➖"
    "\n#Arista #پروکسی #proxy #HTTP #HTTPS #SOCKS4 #SOCKS5"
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
        message_datetime = datetime.fromisoformat(
            date_value.replace("Z", "+00:00")
        )

        if message_datetime.tzinfo is None:
            message_datetime = message_datetime.replace(
                tzinfo=timezone.utc
            )

        return message_datetime.astimezone(timezone.utc).date()

    except (ValueError, TypeError):
        return None


def is_webproxy_string(value: str) -> bool:
    if not value:
        return False

    return value.strip().lower().startswith(WEBPROXY_PREFIXES)


def get_proxy_hash(proxy: str, proxy_type: str = "") -> str:
    value = f"{proxy_type.upper()}|{proxy}" if proxy_type else proxy
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db():
    conn = get_db()

    try:
        c = conn.cursor()

        c.execute("""
            CREATE TABLE IF NOT EXISTS sent_proxies (
                proxy_hash TEXT PRIMARY KEY,
                proxy TEXT NOT NULL,
                sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.commit()

    finally:
        conn.close()

    logger.info(f"Database initialized at {DB_PATH}")


def clean_old_proxies():
    conn = get_db()
    deleted = 0

    try:
        c = conn.cursor()
        cutoff = datetime.now() - timedelta(hours=KEEP_HOURS)

        c.execute(
            "DELETE FROM sent_proxies WHERE sent_at < ?",
            (cutoff,)
        )

        deleted = c.rowcount
        conn.commit()

    finally:
        conn.close()

    if deleted:
        logger.info(f"Cleaned {deleted} old proxies.")


def get_sent_proxy_hashes():
    conn = get_db()

    try:
        c = conn.cursor()
        c.execute("SELECT proxy_hash FROM sent_proxies")
        rows = c.fetchall()

    finally:
        conn.close()

    logger.info(
        f"Loaded {len(rows)} previously sent proxies from database"
    )

    return {row[0] for row in rows}


def mark_as_sent_batch(proxies):
    if not proxies:
        return

    conn = get_db()

    try:
        c = conn.cursor()
        now = datetime.now()
        data = []

        for item in proxies:
            if isinstance(item, (tuple, list)) and len(item) == 2:
                proxy, proxy_type = item
                proxy_hash = get_proxy_hash(proxy, proxy_type)
            else:
                proxy = item
                proxy_hash = get_proxy_hash(proxy)

            data.append((proxy_hash, proxy, now))

        c.executemany(
            """
            INSERT OR IGNORE INTO sent_proxies
            (proxy_hash, proxy, sent_at)
            VALUES (?, ?, ?)
            """,
            data
        )

        conn.commit()

    finally:
        conn.close()

    logger.info(f"Marked {len(data)} proxies as sent.")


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

        logger.info(
            f"Daily extraction boundary: {self.scan_date} UTC"
        )

    def is_proxy_already_sent(self, proxy: str) -> bool:
        proxy_type = self.classify_proxy(proxy)

        if proxy_type:
            typed_hash = get_proxy_hash(proxy, proxy_type)

            if typed_hash in self.sent_hashes:
                return True

        legacy_hash = get_proxy_hash(proxy)

        return legacy_hash in self.sent_hashes

    def has_ad_keywords(self, text: str) -> bool:
        if not text:
            return False

        text_lower = text.lower()

        matches = sum(
            1
            for keyword in AD_KEYWORDS
            if keyword.lower() in text_lower
        )

        return matches >= 2

    def extract_from_text(self, text: str) -> List[str]:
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
                matches = re.findall(
                    pattern,
                    text,
                    re.IGNORECASE
                )

                if matches:
                    out.extend(matches)

            except re.error as e:
                logger.error(f"Regex error: {e}")

        cleaned = []

        for proxy in out:
            proxy = proxy.strip().rstrip(
                ".,;)]}>\"'،؛"
            )

            if proxy:
                cleaned.append(proxy)

        return list(dict.fromkeys(cleaned))

    def extract_webproxy_from_text(self, text: str) -> List[str]:
        out = []

        if not text:
            return out

        text = text.replace("&amp;", "&").replace("&#x26;", "&")

        for pattern in WEBPROXY_PATTERNS:
            try:
                matches = re.findall(
                    pattern,
                    text,
                    re.IGNORECASE
                )

                if matches:
                    out.extend(matches)

            except re.error as e:
                logger.error(f"WebProxy regex error: {e}")

        cleaned = []

        for proxy in out:
            proxy = proxy.strip().rstrip(
                ".,;)]}>\"'،؛"
            )

            if proxy:
                cleaned.append(proxy)

        return list(dict.fromkeys(cleaned))

    def is_webproxy_url(self, url: str) -> bool:
        return is_webproxy_string(url)

    def is_webproxy(self, proxy: str) -> bool:
        return is_webproxy_string(proxy)

    def normalize_webproxy(self, proxy: str) -> str:
        if not proxy:
            return proxy

        proxy = proxy.strip().rstrip(
            ".,;)]}>\"'،؛"
        )

        proxy = proxy.replace("&amp;", "&").replace("&#x26;", "&")

        if self.is_webproxy(proxy):
            return proxy

        return proxy

    def validate_ipv4(self, value: str) -> bool:
        try:
            ipaddress.IPv4Address(value)
            return True

        except ValueError:
            return False

    def validate_port(self, value: str) -> bool:
        try:
            port = int(value)
            return 1 <= port <= 65535

        except (TypeError, ValueError):
            return False

    def normalize_proxy(self, proxy: str) -> str:
        if not proxy:
            return ""

        proxy = proxy.strip().rstrip(
            ".,;)]}>\"'،؛"
        )

        proxy = proxy.replace("&amp;", "&").replace("&#x26;", "&")

        if self.is_webproxy(proxy):
            return self.normalize_webproxy(proxy)

        lower = proxy.lower()

        if lower.startswith((
            "http://t.me/proxy?",
            "https://t.me/proxy?",
            "http://t.me/socks?",
            "https://t.me/socks?",
            "http://telegram.me/proxy?",
            "https://telegram.me/proxy?",
            "http://telegram.me/socks?",
            "https://telegram.me/socks?",
            "tg://proxy?",
            "tg://socks?",
            "mtproto://"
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

                params = [
                    ("server", server),
                    ("port", str(parsed.port))
                ]

                if parsed.username is not None:
                    params.append(
                        ("user", unquote(parsed.username))
                    )

                if parsed.password is not None:
                    params.append(
                        ("pass", unquote(parsed.password))
                    )

                return "tg://socks?" + urlencode(params)

            except (ValueError, TypeError):
                return ""

        match = re.fullmatch(
            rf"({IPV4_FULL}):(\d{{1,5}}):([^:\s]+):([^:\s]+)",
            proxy
        )

        if match:
            ip, port, user, password = match.groups()

            if (
                self.validate_ipv4(ip)
                and self.validate_port(port)
                and len(user) <= 64
                and len(password) <= 128
            ):
                return "tg://socks?" + urlencode({
                    "server": ip,
                    "port": port,
                    "user": user,
                    "pass": password
                })

            return ""

        match = re.fullmatch(
            rf"({IPV4_FULL}):(\d{{1,5}}):([A-Za-z0-9_+/=\-]{{16,}})",
            proxy
        )

        if match:
            ip, port, secret = match.groups()

            if (
                self.validate_ipv4(ip)
                and self.validate_port(port)
            ):
                return (
                    f"tg://proxy?server={ip}"
                    f"&port={port}&secret={secret}"
                )

            return ""

        return proxy

    def fetch_page(
        self,
        url: str,
        before: Optional[int] = None
    ) -> Optional[str]:

        telegram_url = url

        if before is not None:
            parsed = urlparse(telegram_url)
            query = parse_qs(parsed.query)

            query["before"] = [str(before)]

            telegram_url = parsed._replace(
                query=urlencode(query, doseq=True),
                fragment=""
            ).geturl()

        for attempt in range(REQUEST_RETRIES + 1):
            try:
                response = self.session.get(
                    telegram_url,
                    timeout=REQUEST_TIMEOUT
                )

                if response.status_code == 200:
                    return response.text

                if (
                    response.status_code == 429
                    or response.status_code >= 500
                ):
                    retry_after = response.headers.get("Retry-After")

                    try:
                        delay = min(
                            max(int(retry_after), 1),
                            30
                        )

                    except (TypeError, ValueError):
                        delay = min(
                            3 * (attempt + 1),
                            15
                        )

                    if attempt < REQUEST_RETRIES:
                        time.sleep(delay)
                        continue

                logger.warning(
                    f"Channel request failed: {url} "
                    f"[{response.status_code}]"
                )

                return None

            except requests.RequestException as e:
                if attempt >= REQUEST_RETRIES:
                    logger.warning(
                        f"Channel request error: {url} - {e}"
                    )
                    return None

                time.sleep(1.5 * (attempt + 1))

        return None

    def extract_proxies_from_channel(self, url: str) -> List[str]:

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

            html = self.fetch_page(
                url,
                before=before
            )

            if not html:
                if page_number == 1:
                    return []

                break

            pages_loaded += 1

            try:
                soup = BeautifulSoup(
                    html,
                    "html.parser"
                )

                messages = soup.find_all(
                    "div",
                    class_="tgme_widget_message"
                )

                if not messages:
                    messages = soup.find_all(
                        "div",
                        class_="tgme_widget_message_wrap"
                    )

                if not messages:
                    logger.warning(
                        f"{url} -> no Telegram messages found "
                        f"on page {page_number}"
                    )

                    if page_number == 1:
                        return []

                    break

                total_messages += len(messages)
                page_oldest_id = None

                for message in messages:

                    if (
                        MAX_MESSAGES_PER_CHANNEL > 0
                        and scanned_messages >= MAX_MESSAGES_PER_CHANNEL
                    ):
                        stop_scanning = True
                        break

                    message_id = message.get(
                        "data-post",
                        ""
                    )

                    if message_id:
                        try:
                            message_number = int(
                                message_id.rsplit("/", 1)[-1]
                            )

                            if (
                                page_oldest_id is None
                                or message_number < page_oldest_id
                            ):
                                page_oldest_id = message_number

                        except (ValueError, AttributeError):
                            pass

                    message_date = parse_telegram_message_date(
                        message
                    )

                    if message_date is None:
                        logger.debug(
                            f"Skipping message without valid date: {url}"
                        )
                        continue

                    if message_date < self.scan_date:
                        logger.info(
                            f"Daily boundary reached: {url} | "
                            f"message_date={message_date} | "
                            f"scan_date={self.scan_date}"
                        )

                        stop_scanning = True
                        break

                    if message_date > self.scan_date:
                        continue

                    text_nodes = message.find_all(
                        "div",
                        class_="tgme_widget_message_text"
                    )

                    message_text = " ".join(
                        node.get_text(" ", strip=True)
                        for node in text_nodes
                    ).strip()

                    scanned_messages += 1

                    found_webproxy_from_text = (
                        self.extract_webproxy_from_text(
                            message_text
                        )
                    )

                    sanitized_text = message_text

                    for wp in found_webproxy_from_text:
                        sanitized_text = sanitized_text.replace(
                            wp,
                            " "
                        )

                    found_from_text = self.extract_from_text(
                        sanitized_text
                    )

                    text_proxies += len(found_from_text)
                    text_proxies += len(found_webproxy_from_text)

                    button_proxies_before = len(result)

                    for found_proxy in found_webproxy_from_text:

                        normalized = self.normalize_webproxy(
                            found_proxy
                        )

                        if (
                            not normalized
                            or not self.is_webproxy(normalized)
                        ):
                            continue

                        if normalized in seen:
                            duplicate_proxies += 1
                            continue

                        if self.is_proxy_already_sent(normalized):
                            already_sent += 1
                            continue

                        seen.add(normalized)
                        result.append(normalized)

                    for found_proxy in found_from_text:

                        if self.is_webproxy(found_proxy):
                            continue

                        normalized = self.normalize_proxy(
                            found_proxy
                        )

                        if (
                            not normalized
                            or self.is_webproxy(normalized)
                        ):
                            continue

                        if normalized in seen:
                            duplicate_proxies += 1
                            continue

                        if self.is_proxy_already_sent(normalized):
                            already_sent += 1
                            continue

                        seen.add(normalized)
                        result.append(normalized)

                    buttons = message.find_all(
                        "a",
                        href=True
                    )

                    for btn in buttons:

                        href = btn.get("href", "").strip()

                        if not href:
                            continue

                        href = href.replace(
                            "&amp;",
                            "&"
                        ).replace(
                            "&#x26;",
                            "&"
                        )

                        href_lower = href.lower()

                        if (
                            "joinchat" in href_lower
                            or "/+" in href
                        ):
                            continue

                        if self.is_webproxy_url(href):

                            normalized = self.normalize_webproxy(
                                href
                            )

                            if (
                                not normalized
                                or not self.is_webproxy(normalized)
                            ):
                                continue

                            button_proxies += 1

                            if normalized in seen:
                                duplicate_proxies += 1
                                continue

                            if self.is_proxy_already_sent(normalized):
                                already_sent += 1
                                continue

                            seen.add(normalized)
                            result.append(normalized)
                            continue

                        valid = (
                            href_lower.startswith("tg://proxy?")
                            or href_lower.startswith("tg://socks?")
                            or href_lower.startswith("https://t.me/proxy?")
                            or href_lower.startswith("http://t.me/proxy?")
                            or href_lower.startswith("https://t.me/socks?")
                            or href_lower.startswith("http://t.me/socks?")
                            or href_lower.startswith("https://telegram.me/proxy?")
                            or href_lower.startswith("http://telegram.me/proxy?")
                            or href_lower.startswith("https://telegram.me/socks?")
                            or href_lower.startswith("http://telegram.me/socks?")
                            or href_lower.startswith("mtproto://")
                            or href_lower.startswith("socks5://")
                        )

                        if not valid:
                            continue

                        normalized = self.normalize_proxy(href)

                        if (
                            not normalized
                            or self.is_webproxy(normalized)
                        ):
                            continue

                        button_proxies += 1

                        if normalized in seen:
                            duplicate_proxies += 1
                            continue

                        if self.is_proxy_already_sent(normalized):
                            already_sent += 1
                            continue

                        seen.add(normalized)
                        result.append(normalized)

                    if (
                        not found_from_text
                        and not found_webproxy_from_text
                        and len(result) == button_proxies_before
                        and self.has_ad_keywords(message_text)
                    ):
                        ad_messages += 1

                if stop_scanning:
                    break

                if page_oldest_id is None:
                    break

                if (
                    previous_oldest_id is not None
                    and page_oldest_id >= previous_oldest_id
                ):
                    break

                previous_oldest_id = page_oldest_id

                if len(result) >= (
                    MAX_MESSAGES_PER_CHANNEL
                    * MAX_PROXIES_PER_POST
                ):
                    break

                before = page_oldest_id

                time.sleep(0.3)

            except Exception as e:
                logger.error(
                    f"Extraction failed for {url} "
                    f"on page {page_number}: {e}"
                )
                break

        if pages_loaded == 0:
            return []

        logger.info(
            f"{url} -> pages={pages_loaded}, "
            f"messages={total_messages}, "
            f"scanned={scanned_messages}, "
            f"text={text_proxies}, "
            f"buttons={button_proxies}, "
            f"duplicates={duplicate_proxies}, "
            f"already_sent={already_sent}, "
            f"ads={ad_messages}, "
            f"new={len(result)}"
        )

        return result

    def classify_proxy(self, proxy: str) -> Optional[str]:

        if self.is_webproxy(proxy):
            return "WEB Proxy"

        proxy_lower = proxy.lower()

        if (
            proxy_lower.startswith("tg://proxy?")
            or proxy_lower.startswith("https://t.me/proxy?")
            or proxy_lower.startswith("http://t.me/proxy?")
            or proxy_lower.startswith("https://telegram.me/proxy?")
            or proxy_lower.startswith("http://telegram.me/proxy?")
            or proxy_lower.startswith("mtproto://")
        ):
            return "MTProto"

        if (
            proxy_lower.startswith("tg://socks?")
            or proxy_lower.startswith("https://t.me/socks?")
            or proxy_lower.startswith("http://t.me/socks?")
            or proxy_lower.startswith("https://telegram.me/socks?")
            or proxy_lower.startswith("http://telegram.me/socks?")
            or proxy_lower.startswith("socks5://")
        ):
            return "SOCKS5"

        return None

    def collect_all_proxies(self) -> List[Tuple[str, str]]:

        all_proxies = []
        seen = set()
        unknown_rejected = 0

        logger.info(
            f"Starting collection from {len(CHANNELS)} channels"
        )

        for channel_index, channel in enumerate(
            CHANNELS,
            start=1
        ):

            logger.info(
                f"Processing channel {channel_index}/{len(CHANNELS)}: "
                f"{channel}"
            )

            proxies = self.extract_proxies_from_channel(
                channel
            )

            channel_new = 0

            for proxy in proxies:

                if proxy in seen:
                    continue

                proxy_type = self.classify_proxy(proxy)

                if proxy_type is None:
                    unknown_rejected += 1

                    logger.warning(
                        f"Rejected unknown proxy type: {proxy[:80]}"
                    )

                    continue

                seen.add(proxy)

                all_proxies.append(
                    (proxy, proxy_type)
                )

                channel_new += 1

            logger.info(
                f"Channel completed: {channel} -> "
                f"{channel_new} new unique proxies"
            )

        mtproto_count = sum(
            1 for _, t in all_proxies
            if t == "MTProto"
        )

        socks_count = sum(
            1 for _, t in all_proxies
            if t == "SOCKS5"
        )

        webproxy_count = sum(
            1 for _, t in all_proxies
            if t == "WEB Proxy"
        )

        logger.info(
            f"Total new proxies collected: {len(all_proxies)} | "
            f"MTProto: {mtproto_count} | "
            f"SOCKS5: {socks_count} | "
            f"WEB Proxy: {webproxy_count} | "
            f"Rejected unknown: {unknown_rejected}"
        )

        return all_proxies


class SiteProxyExtractor:

    def __init__(self):
        self.session = requests.Session()

        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })

        self.sent_hashes = get_sent_proxy_hashes()

    @staticmethod
    def normalize_header(value: str) -> str:
        value = (value or "").strip().lower()

        persian_aliases = {
            "آدرس آی پی": "ip address",
            "آدرس ip": "ip address",
            "آی پی": "ip",
            "پورت": "port",
            "پروتکل‌ها": "protocols",
            "پروتکل ها": "protocols",
            "پروتکل": "protocol",
            "کشور": "country",
            "موقعیت": "location",
            "میزان ناشناس بودن": "anonymity",
            "ناشناسی": "anonymity",
            "سرعت": "speed",
            "تأخیر": "latency",
            "تاخیر": "latency",
            "زمان فعال بودن": "uptime",
            "آخرین بررسی": "last checked"
        }

        for source, target in persian_aliases.items():
            value = value.replace(source, target)

        value = value.replace("&", " and ")
        value = re.sub(r"[\s_\-./\\:(){}\[\]]+", " ", value)
        value = re.sub(r"[^a-z0-9 ]", "", value)

        return re.sub(r"\s+", " ", value).strip()

    @staticmethod
    def detect_protocols(cell) -> List[str]:
        if cell is None:
            return []

        values = [
            cell.get_text(" ", strip=True),
            cell.get("title", ""),
            cell.get("aria-label", ""),
            cell.get("data-protocol", ""),
            cell.get("data-protocols", ""),
            cell.get("data-type", ""),
            cell.get("data-scheme", "")
        ]

        for tag in cell.find_all(True):
            for attr in (
                "title",
                "aria-label",
                "data-protocol",
                "data-protocols",
                "data-type",
                "data-scheme",
                "href"
            ):
                value = tag.get(attr)

                if value:
                    values.append(str(value))

        text = " ".join(
            str(value)
            for value in values
            if value
        )

        text = unquote(
            re.sub(r"\s+", " ", text)
        ).strip().lower()

        if not text:
            return []

        patterns = (
            (r"\bsocks\s*5\b|\bsocks5\b", "SOCKS5"),
            (r"\bsocks\s*4\b|\bsocks4\b", "SOCKS4"),
            (r"\bhttps\b", "HTTPS"),
            (r"\bhttp\b", "HTTP")
        )

        found = []

        for pattern, proxy_type in patterns:
            if re.search(pattern, text) and proxy_type not in found:
                found.append(proxy_type)

        return found

    @staticmethod
    def detect_protocol(cell) -> Optional[str]:
        protocols = SiteProxyExtractor.detect_protocols(cell)
        return protocols[0] if protocols else None

    @staticmethod
    def is_iran(text: str) -> bool:
        if not text:
            return False

        value = str(text).strip().lower()

        if "🇮🇷" in value:
            return True

        if "ایران" in value:
            return True

        value = value.replace("ı", "i")
        value = re.sub(r"[^a-z0-9]+", " ", value)
        value = re.sub(r"\s+", " ", value).strip()

        if not value:
            return False

        compact = value.replace(" ", "")

        if compact in {
            "ir",
            "iran",
            "iraniran",
            "islamicrepublicofiran",
            "iranislamicrepublic"
        }:
            return True

        return bool(
            re.search(
                r"(?:^|\s)(?:ir|iran|islamic republic of iran|iran islamic republic)(?:\s|$)",
                value
            )
        )

    @staticmethod
    def extract_valid_ip_port(
        ip_value: str,
        port_value: str
    ) -> Optional[str]:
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
    def decode_data_p(value: str) -> Optional[str]:
        if not value:
            return None

        try:
            decoded = base64.b64decode(value).decode(
                "utf-8",
                errors="replace"
            )
        except Exception:
            return None

        reversed_str = decoded[::-1]

        match = re.fullmatch(
            rf"({IPV4_FULL}):(\d{{1,5}})",
            reversed_str
        )

        if not match:
            return None

        ip, port = match.groups()

        return SiteProxyExtractor.extract_valid_ip_port(
            ip,
            port
        )

    @staticmethod
    def extract_endpoint_from_cell(cell) -> Optional[str]:
        if cell is None:
            return None

        pattern = re.compile(
            rf"(?<![\d.])({IPV4_FULL})\s*:\s*(\d{{1,5}})(?!\d)"
        )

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

            decoded = unquote(
                str(value).replace("&amp;", "&")
            ).strip()

            match = pattern.search(decoded)

            if not match:
                continue

            proxy = SiteProxyExtractor.extract_valid_ip_port(
                match.group(1),
                match.group(2)
            )

            if proxy:
                return proxy

        elements = [cell] + cell.find_all(True)

        for element in elements:
            data_p_value = element.get("data-p")

            if data_p_value:
                proxy = SiteProxyExtractor.decode_data_p(
                    str(data_p_value)
                )

                if proxy:
                    return proxy

        for element in elements:
            ip_value = element.get("data-ip")
            port_value = element.get("data-port")

            if ip_value and port_value:
                proxy = SiteProxyExtractor.extract_valid_ip_port(
                    str(ip_value).strip(),
                    str(port_value).strip()
                )

                if proxy:
                    return proxy

        return None

    @staticmethod
    def extract_protocol_from_url(value: str) -> Optional[str]:
        if not value:
            return None

        match = re.match(
            r"^\s*(https?|socks4|socks5)://",
            str(value),
            re.IGNORECASE
        )

        if not match:
            return None

        return match.group(1).upper()

    def is_proxy_already_sent(
        self,
        proxy: str,
        proxy_type: str
    ) -> bool:
        typed_hash = get_proxy_hash(
            proxy,
            proxy_type
        )

        if typed_hash in self.sent_hashes:
            return True

        legacy_hash = get_proxy_hash(proxy)

        return legacy_hash in self.sent_hashes

    def fetch_page(self, url: str) -> Optional[str]:
        for attempt in range(REQUEST_RETRIES + 1):
            try:
                response = self.session.get(
                    url,
                    timeout=REQUEST_TIMEOUT
                )

                logger.debug(
                    f"Fetch {url} -> "
                    f"status={response.status_code}, "
                    f"length={len(response.text) if response.text else 0}, "
                    f"ctype={response.headers.get('Content-Type', 'unknown')}"
                )

                if response.status_code == 200:
                    return response.text

                if (
                    response.status_code == 429
                    or response.status_code >= 500
                ):
                    retry_after = response.headers.get(
                        "Retry-After"
                    )

                    try:
                        delay = min(
                            max(int(retry_after), 1),
                            30
                        )

                    except (TypeError, ValueError):
                        delay = min(
                            3 * (attempt + 1),
                            15
                        )

                    if attempt < REQUEST_RETRIES:
                        time.sleep(delay)
                        continue

                logger.warning(
                    f"Site request failed: {url} "
                    f"[{response.status_code}]"
                )

                return None

            except requests.RequestException as e:
                if attempt >= REQUEST_RETRIES:
                    logger.warning(
                        f"Site request error: {url} - {e}"
                    )

                    return None

                time.sleep(
                    1.5 * (attempt + 1)
                )

        return None

    def parse_spys_one(
        self,
        html_text: str
    ) -> List[Tuple[str, str]]:
        proxies = []
        seen = set()

        soup = BeautifulSoup(
            html_text,
            "html.parser"
        )

        rows = soup.find_all(
            "tr",
            onmouseover=True
        )

        for row in rows:
            tds = row.find_all("td")

            if len(tds) < 2:
                continue

            ip_port = tds[0].get_text(
                " ",
                strip=True
            )

            p_type = tds[1].get_text(
                " ",
                strip=True
            ).upper()

            match = re.fullmatch(
                rf"({IPV4_FULL}):(\d{{1,5}})",
                ip_port
            )

            if not match:
                continue

            ip, port = match.groups()

            proxy = self.extract_valid_ip_port(
                ip,
                port
            )

            if not proxy:
                continue

            actual_type = None

            if "SOCKS5" in p_type:
                actual_type = "SOCKS5"

            elif "SOCKS4" in p_type:
                actual_type = "SOCKS4"

            elif "HTTPS" in p_type:
                actual_type = "HTTPS"

            elif "HTTP" in p_type:
                actual_type = "HTTP"

            if not actual_type:
                continue

            key = (
                proxy,
                actual_type
            )

            if key not in seen:
                seen.add(key)
                proxies.append(key)

        return proxies

    def parse_proxyscrape_api(
        self,
        html_text: str
    ) -> List[Tuple[str, str]]:
        proxies = []
        seen = set()

        valid_types = {
            "HTTP",
            "HTTPS",
            "SOCKS4",
            "SOCKS5"
        }

        lines = [
            line.strip().strip("\"' ,;")
            for line in html_text.lstrip("\ufeff").splitlines()
            if line.strip()
        ]

        logger.debug(
            f"proxyscrape response -> "
            f"length={len(html_text)}, "
            f"lines={len(lines)}, "
            f"sample={lines[0][:120] if lines else 'EMPTY'}"
        )

        for line in lines:
            if not line:
                continue

            match = re.match(
                r"(?i)^(https?|socks4|socks5)://",
                line
            )

            if not match:
                endpoint_match = re.fullmatch(
                    rf"({IPV4_FULL}):(\d{{1,5}})",
                    line
                )

                if endpoint_match:
                    logger.warning(
                        f"ProxyScrape endpoint without protocol: {line}"
                    )

                continue

            try:
                parsed = urlparse(line)

                actual_type = parsed.scheme.upper()

                if actual_type not in valid_types:
                    continue

                ip = parsed.hostname
                port = parsed.port

                if not ip or port is None:
                    continue

                proxy = self.extract_valid_ip_port(
                    ip,
                    str(port)
                )

                if not proxy:
                    continue

                key = (
                    proxy,
                    actual_type
                )

                if key not in seen:
                    seen.add(key)
                    proxies.append(key)

            except (ValueError, TypeError):
                logger.debug(
                    f"Invalid ProxyScrape entry: {line}"
                )

        logger.info(
            f"ProxyScrape parsed -> {len(proxies)} valid proxies"
        )

        return proxies

    def parse_proxyspace_txt(
        self,
        text: str,
        proxy_type: str
    ) -> List[Tuple[str, str]]:
        proxies = []
        seen = set()

        if not text:
            return proxies

        proxy_type = (
            proxy_type or ""
        ).strip().upper()

        valid_types = {
            "HTTP",
            "HTTPS",
            "SOCKS4",
            "SOCKS5"
        }

        if proxy_type not in valid_types:
            return proxies

        pattern = re.compile(
            rf"^\s*({IPV4_FULL})\s*:\s*(\d{{1,5}})\s*$"
        )

        for line in text.lstrip("\ufeff").splitlines():
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            match = pattern.fullmatch(line)

            if not match:
                continue

            proxy = self.extract_valid_ip_port(
                match.group(1),
                match.group(2)
            )

            if not proxy:
                continue

            key = (
                proxy,
                proxy_type
            )

            if key in seen:
                continue

            seen.add(key)
            proxies.append(key)

        logger.debug(
            f"ProxySpace {proxy_type} -> "
            f"{len(proxies)} valid proxies"
        )

        return proxies

    def parse_general_html(
        self,
        html_text: str,
        default_type: str = "TABLE"
    ) -> List[Tuple[str, str]]:
        if not html_text:
            return []

        soup = BeautifulSoup(
            html_text,
            "html.parser"
        )

        proxies = []
        seen = set()

        valid_types = {
            "HTTP",
            "HTTPS",
            "SOCKS4",
            "SOCKS5"
        }

        configured_type = (
            default_type or ""
        ).strip().upper()

        if configured_type not in valid_types:
            configured_type = None

        header_aliases = {
            "ip": {
                "ip",
                "proxy ip",
                "ip address",
                "ipaddress",
                "host",
                "hostname",
                "proxy host",
                "server ip",
                "server host"
            },
            "port": {
                "port",
                "proxy port",
                "server port"
            },
            "combined": {
                "proxy",
                "proxy server",
                "proxy list",
                "proxy address",
                "proxy endpoint",
                "proxy ip port",
                "proxy ip address port",
                "ip port",
                "ipport",
                "ip address port",
                "ip address and port",
                "address and port",
                "address port",
                "ip and port",
                "ip port address",
                "endpoint",
                "server address",
                "address",
                "ipport proxy",
                "endpoint protocol",
                "proxy endpoint protocol",
                "proxy ip port protocol"
            },
            "protocol": {
                "protocol",
                "protocols",
                "proxy protocol",
                "proxy protocols",
                "type",
                "proxy type",
                "scheme",
                "endpoint protocol"
            },
            "country": {
                "country",
                "country code",
                "location",
                "country location",
                "region",
                "geo location"
            }
        }

        def empty_indexes():
            return {
                "ip": [],
                "port": [],
                "combined": [],
                "protocol": [],
                "country": []
            }

        def get_cells(row):
            return row.find_all(
                ["td", "th"],
                recursive=False
            )

        def get_cell_values(cell):
            if cell is None:
                return []

            values = [
                cell.get_text(" ", strip=True)
            ]

            attributes = (
                "title",
                "aria-label",
                "data-ip",
                "data-port",
                "data-proxy",
                "data-host",
                "data-country",
                "data-endpoint",
                "data-protocol",
                "data-protocols",
                "data-type",
                "data-scheme",
                "value"
            )

            for attr in attributes:
                value = cell.get(attr)

                if value:
                    values.append(str(value))

            for tag in cell.find_all(True):
                for attr in (
                    "href",
                    "title",
                    "alt",
                    "aria-label",
                    "data-ip",
                    "data-port",
                    "data-proxy",
                    "data-host",
                    "data-country",
                    "data-endpoint",
                    "data-protocol",
                    "data-protocols",
                    "data-type",
                    "data-scheme",
                    "value"
                ):
                    value = tag.get(attr)

                    if value:
                        values.append(str(value))

            return [
                unquote(str(value)).strip()
                for value in values
                if value
            ]

        def normalize_protocol_text(value):
            value = str(value or "")

            value = re.sub(
                r"(?i)\bhttps?\s+(?:passed|failed|success|successful|"
                r"response|check|checked|test|tested|status)\b",
                " ",
                value
            )

            value = re.sub(
                r"(?i)\b(?:exit|observed success|last checked|"
                r"latency|uptime|anonymous|anonymity)\b",
                " ",
                value
            )

            return value

        def extract_protocols(values):
            found = []

            for value in values:
                value = normalize_protocol_text(value)

                matches = re.findall(
                    r"(?i)(?<![a-z0-9])"
                    r"(socks\s*4|socks\s*5|socks4|socks5|https|http)"
                    r"(?![a-z0-9])",
                    value
                )

                for match in matches:
                    normalized = re.sub(
                        r"\s+",
                        "",
                        match
                    ).upper()

                    if normalized in valid_types and normalized not in found:
                        found.append(normalized)

            return found

        def get_header_map(cells):
            indexes = empty_indexes()

            for index, cell in enumerate(cells):
                header = self.normalize_header(
                    cell.get_text(" ", strip=True)
                )

                if not header:
                    continue

                header = re.sub(
                    r"[/_|-]+",
                    " ",
                    header
                )

                header = re.sub(
                    r"\s+",
                    " ",
                    header
                ).strip()

                for field, aliases in header_aliases.items():
                    if header in aliases:
                        indexes[field].append(index)

                if (
                    re.search(r"\bip\b", header)
                    and re.search(r"\bport\b", header)
                    and index not in indexes["combined"]
                ):
                    indexes["combined"].append(index)

                if (
                    any(word in header for word in ("endpoint", "proxy address"))
                    and index not in indexes["combined"]
                ):
                    indexes["combined"].append(index)

                if (
                    any(word in header for word in ("protocol", "scheme", "proxy type"))
                    and index not in indexes["protocol"]
                ):
                    indexes["protocol"].append(index)

                if (
                    "country" in header
                    or "location" in header
                    or "region" in header
                ):
                    if index not in indexes["country"]:
                        indexes["country"].append(index)

            return indexes

        def get_header_score(indexes):
            return (
                len(indexes["ip"]) * 3
                + len(indexes["port"]) * 3
                + len(indexes["combined"]) * 4
                + len(indexes["protocol"]) * 2
                + len(indexes["country"])
            )

        def get_row_protocols(cells, indexes):
            found = []

            for index in indexes["protocol"]:
                if index >= len(cells):
                    continue

                protocols = extract_protocols(
                    get_cell_values(cells[index])
                )

                for protocol in protocols:
                    if protocol not in found:
                        found.append(protocol)

            if found:
                return found

            for index in indexes["combined"]:
                if index >= len(cells):
                    continue

                protocols = extract_protocols(
                    get_cell_values(cells[index])
                )

                for protocol in protocols:
                    if protocol not in found:
                        found.append(protocol)

            if found:
                return found

            for cell in cells:
                protocols = extract_protocols(
                    get_cell_values(cell)
                )

                for protocol in protocols:
                    if protocol not in found:
                        found.append(protocol)

            if found:
                return found

            return [configured_type] if configured_type else []

        def get_row_country_status(cells, indexes):
            country_indexes = indexes["country"]

            if country_indexes:
                country_values = [
                    " ".join(get_cell_values(cells[index]))
                    for index in country_indexes
                    if index < len(cells)
                ]

                meaningful_values = [
                    value
                    for value in country_values
                    if value.lower().strip() not in {
                        "", "-", "--", "n/a", "na",
                        "unknown", "null", "none"
                    }
                ]

                if any(
                    self.is_iran(value)
                    for value in meaningful_values
                ):
                    return True, True

                if meaningful_values:
                    return False, True

                return True, False

            for cell in cells:
                for tag in [cell] + cell.find_all(True):
                    country_value = tag.get("data-country")

                    if country_value:
                        return self.is_iran(
                            str(country_value)
                        ), True

                    for attr in (
                        "title",
                        "aria-label",
                        "alt"
                    ):
                        value = tag.get(attr)

                        if not value:
                            continue

                        value = str(value).strip()

                        if self.is_iran(value):
                            return True, True

                        if re.search(
                            r"(?i)\b(?:country|location)\s*[:=]",
                            value
                        ):
                            return False, True

            return True, False

        def get_scalar_value(cell, field):
            if cell is None:
                return None

            for value in get_cell_values(cell):
                value = str(value).strip()

                if field == "ip":
                    match = re.search(
                        rf"(?<![\d.])({IPV4_FULL})(?![\d.])",
                        value
                    )

                    if match:
                        return match.group(1)

                elif field == "port":
                    numbers = re.findall(
                        r"\b(\d{1,5})\b",
                        value
                    )

                    if numbers:
                        valid_ports = [
                            num
                            for num in numbers
                            if 1 <= int(num) <= 65535
                        ]

                        if valid_ports:
                            return max(
                                valid_ports,
                                key=int
                            )

            return None

        def get_endpoint(cells, indexes):
            for index in indexes["combined"]:
                if index >= len(cells):
                    continue

                proxy = self.extract_endpoint_from_cell(
                    cells[index]
                )

                if proxy:
                    return proxy

            if indexes["ip"] and indexes["port"]:
                ip_values = []
                port_values = []

                for index in indexes["ip"]:
                    if index >= len(cells):
                        continue

                    value = get_scalar_value(
                        cells[index],
                        "ip"
                    )

                    if value and value not in ip_values:
                        ip_values.append(value)

                for index in indexes["port"]:
                    if index >= len(cells):
                        continue

                    value = get_scalar_value(
                        cells[index],
                        "port"
                    )

                    if value and value not in port_values:
                        port_values.append(value)

                if len(ip_values) == 1 and len(port_values) == 1:
                    return self.extract_valid_ip_port(
                        ip_values[0],
                        port_values[0]
                    )

                return None

            for cell in cells:
                proxy = self.extract_endpoint_from_cell(
                    cell
                )

                if proxy:
                    return proxy

            return None

        def add_proxy(proxy, actual_types):
            if not proxy:
                return 0

            added = 0

            for actual_type in actual_types:
                if actual_type not in valid_types:
                    continue

                key = (
                    proxy,
                    actual_type
                )

                if key in seen:
                    continue

                seen.add(key)
                proxies.append(key)
                added += 1

            return added

        tables = soup.find_all("table")

        logger.debug(
            f"parse_general_html -> tables_found={len(tables)}"
        )

        country_column_detected = False

        for table_index, table in enumerate(tables):
            rows = [
                row
                for row in table.find_all("tr")
                if row.find_parent("table") is table
            ]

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

                has_endpoint_header = bool(
                    candidate["combined"]
                    or (
                        candidate["ip"]
                        and candidate["port"]
                    )
                )

                if not has_endpoint_header:
                    continue

                score = get_header_score(candidate)

                if score > best_score:
                    best_score = score
                    indexes = candidate
                    header_row_index = row_index

            if header_row_index is not None:
                if indexes["country"]:
                    country_column_detected = True

            start_index = (
                header_row_index + 1
                if header_row_index is not None
                else 0
            )

            logger.debug(
                f"Table #{table_index}: "
                f"rows={len(rows)}, "
                f"header={header_row_index}, "
                f"ip={indexes['ip']}, "
                f"port={indexes['port']}, "
                f"combined={indexes['combined']}, "
                f"protocol={indexes['protocol']}, "
                f"country={indexes['country']}"
            )

            table_count = 0

            for row in rows[start_index:]:
                cells = get_cells(row)

                if not cells:
                    continue

                country_valid, country_detected = (
                    get_row_country_status(
                        cells,
                        indexes
                    )
                )

                if country_detected and not country_valid:
                    continue

                proxy = get_endpoint(
                    cells,
                    indexes
                )

                if not proxy:
                    continue

                actual_types = get_row_protocols(
                    cells,
                    indexes
                )

                table_count += add_proxy(
                    proxy,
                    actual_types
                )

            logger.debug(
                f"Table #{table_index} -> "
                f"extracted={table_count}"
            )

        if not tables or (
            not proxies
            and not country_column_detected
        ):
            text_content = soup.get_text(
                "\n",
                strip=True
            )

            logger.debug(
                f"parse_general_html fallback -> "
                f"text_len={len(text_content)}, "
                f"tables={len(tables)}, "
                f"country_column={country_column_detected}"
            )

            url_pattern = re.compile(
                rf"(?i)\b(https?|socks4|socks5)://"
                rf"[^\s<>\"'()]*?({IPV4_FULL}):(\d{{1,5}})"
            )

            for match in url_pattern.finditer(text_content):
                protocol, ip, port = match.groups()

                proxy = self.extract_valid_ip_port(
                    ip,
                    port
                )

                if proxy:
                    add_proxy(
                        proxy,
                        [protocol.upper()]
                    )

            structured_blocks = soup.find_all(
                ["pre", "code"]
            )

            if not tables:
                structured_text = text_content
            else:
                structured_text = "\n".join(
                    block.get_text("\n", strip=True)
                    for block in structured_blocks
                )

            if configured_type and structured_text:
                endpoint_pattern = re.compile(
                    rf"^\s*({IPV4_FULL})\s*:\s*(\d{{1,5}})\s*$"
                )

                for line in structured_text.splitlines():
                    match = endpoint_pattern.fullmatch(
                        line.strip()
                    )

                    if not match:
                        continue

                    proxy = self.extract_valid_ip_port(
                        match.group(1),
                        match.group(2)
                    )

                    if proxy:
                        add_proxy(
                            proxy,
                            [configured_type]
                        )

        logger.info(
            f"parse_general_html completed -> "
            f"{len(proxies)} unique proxies"
        )

        return proxies

    def extract_from_site(
        self,
        url: str,
        default_type: str
    ) -> List[Tuple[str, str]]:
        all_proxies = []
        seen_proxies = set()
        visited_urls = set()

        current_url = url
        pages_processed = 0

        original_parsed = urlparse(url)

        original_domain = (
            original_parsed.netloc.lower().removeprefix("www.")
        )

        original_path = original_parsed.path or "/"
        original_path = re.sub(
            r"/+",
            "/",
            original_path
        )

        if not original_path.endswith("/"):
            original_path += "/"

        api_site = original_domain == "api.proxyscrape.com"

        if "proxyspace.pro" in original_domain:
            parsed_url = urlparse(url)

            base_path = parsed_url.path.rstrip("/") + "/"

            base_url = parsed_url._replace(
                path=base_path,
                params="",
                query="",
                fragment=""
            ).geturl()

            protocol_files = {
                "http.txt": "HTTP",
                "https.txt": "HTTPS",
                "socks4.txt": "SOCKS4",
                "socks5.txt": "SOCKS5"
            }

            for filename, proxy_type in protocol_files.items():
                file_url = urljoin(
                    base_url,
                    filename
                )

                text = self.fetch_page(file_url)

                if not text:
                    logger.warning(
                        f"ProxySpace file unavailable: {file_url}"
                    )
                    continue

                found = self.parse_proxyspace_txt(
                    text,
                    proxy_type
                )

                for proxy in found:
                    if proxy not in seen_proxies:
                        seen_proxies.add(proxy)
                        all_proxies.append(proxy)

                logger.info(
                    f"ProxySpace {proxy_type} -> "
                    f"{len(found)} proxies"
                )

            logger.info(
                f"ProxySpace completed: {url} -> "
                f"{len(all_proxies)} proxies"
            )

            return all_proxies

        def is_valid_pagination_path(candidate_path):
            candidate_path = re.sub(
                r"/+",
                "/",
                candidate_path or "/"
            )

            if candidate_path == original_path:
                return True

            base_path = original_path.rstrip("/")

            if not base_path:
                return candidate_path.startswith("/")

            return candidate_path.startswith(
                base_path + "/"
            )

        def pagination_score(anchor, parsed_link):
            link_text = anchor.get_text(
                " ",
                strip=True
            ).lower()

            aria_label = (
                anchor.get("aria-label", "") or ""
            ).lower()

            title = (
                anchor.get("title", "") or ""
            ).lower()

            rel = anchor.get("rel", [])

            if isinstance(rel, str):
                rel = rel.split()

            rel = [
                str(item).lower()
                for item in rel
            ]

            indicators = (
                link_text,
                aria_label,
                title
            )

            score = 0

            if "next" in rel:
                score += 10

            if any(
                marker in value
                for value in indicators
                for marker in (
                    "next",
                    "older",
                    "load more",
                    "next page",
                    "بعدی",
                    "صفحه بعد"
                )
            ):
                score += 8

            if link_text.strip() in {
                "»",
                "›",
                "→",
                ">"
            }:
                score += 5

            query = parse_qs(parsed_link.query)

            for key in (
                "page",
                "p",
                "paged",
                "offset",
                "start"
            ):
                if key in query:
                    score += 3

            path = parsed_link.path.lower()

            if re.search(
                r"/(?:page|pages)/\d+/?$",
                path
            ):
                score += 3

            return score

        while (
            current_url
            and pages_processed < MAX_SITE_PAGES
        ):
            current_url = current_url.strip()

            if current_url in visited_urls:
                logger.warning(
                    f"Repeated pagination URL detected: {current_url}"
                )
                break

            visited_urls.add(current_url)

            html_text = self.fetch_page(current_url)

            if not html_text:
                logger.info(
                    f"Site fetch failed: {current_url} "
                    f"(page={pages_processed + 1})"
                )
                break

            pages_processed += 1

            try:
                current_domain = (
                    urlparse(current_url)
                    .netloc.lower()
                    .removeprefix("www.")
                )

                if "spys.one" in current_domain:
                    proxies = self.parse_spys_one(
                        html_text
                    )

                elif api_site:
                    proxies = self.parse_proxyscrape_api(
                        html_text
                    )

                else:
                    proxies = self.parse_general_html(
                        html_text,
                        default_type
                    )

                logger.debug(
                    f"Parsed {current_url} -> "
                    f"raw={len(proxies)} proxies"
                )

                for proxy in proxies:
                    if proxy not in seen_proxies:
                        seen_proxies.add(proxy)
                        all_proxies.append(proxy)

                if api_site:
                    break

                soup = BeautifulSoup(
                    html_text,
                    "html.parser"
                )

                current_parsed = urlparse(current_url)
                next_candidates = []

                for anchor in soup.find_all(
                    "a",
                    href=True
                ):
                    href_value = anchor.get(
                        "href",
                        ""
                    ).strip()

                    if not href_value:
                        continue

                    href = urljoin(
                        current_url,
                        href_value
                    )

                    parsed_link = urlparse(href)

                    if parsed_link.scheme not in {
                        "http",
                        "https"
                    }:
                        continue

                    link_domain = (
                        parsed_link.netloc.lower()
                        .removeprefix("www.")
                    )

                    if link_domain != original_domain:
                        continue

                    if not is_valid_pagination_path(
                        parsed_link.path
                    ):
                        continue

                    normalized_url = parsed_link._replace(
                        fragment=""
                    ).geturl()

                    if (
                        normalized_url in visited_urls
                        or normalized_url == current_url
                    ):
                        continue

                    score = pagination_score(
                        anchor,
                        parsed_link
                    )

                    if score <= 0:
                        continue

                    if (
                        parsed_link.path.rstrip("/")
                        == current_parsed.path.rstrip("/")
                        and parsed_link.query
                        == current_parsed.query
                    ):
                        continue

                    next_candidates.append(
                        (
                            score,
                            normalized_url
                        )
                    )

                if not next_candidates:
                    break

                next_candidates.sort(
                    key=lambda item: item[0],
                    reverse=True
                )

                next_link = next_candidates[0][1]

                if next_link in visited_urls:
                    logger.warning(
                        f"Pagination loop prevented: {next_link}"
                    )
                    break

                logger.debug(
                    f"Pagination selected: {next_link}"
                )

                current_url = next_link

                if pages_processed < MAX_SITE_PAGES:
                    time.sleep(0.5)

            except Exception as e:
                logger.exception(
                    f"Site extraction failed for {current_url}: {e}"
                )
                break

        if pages_processed > 0:
            logger.info(
                f"Site parsed: {url} -> "
                f"{len(all_proxies)} proxies "
                f"(pages={pages_processed}, "
                f"visited={len(visited_urls)})"
            )

        return all_proxies

    def collect_all_site_proxies(self) -> List[Tuple[str, str]]:
        all_proxies = []
        seen = set()

        stats = {
            "HTTP": 0,
            "HTTPS": 0,
            "SOCKS4": 0,
            "SOCKS5": 0
        }

        valid_types = set(stats)

        logger.info(
            f"Starting collection from {len(PROXY_SITES)} sites"
        )

        for site_index, (url, p_type) in enumerate(
            PROXY_SITES,
            start=1
        ):
            configured_type = (
                p_type or ""
            ).strip().upper()

            logger.info(
                f"Processing site {site_index}/{len(PROXY_SITES)}: "
                f"{url} ({configured_type})"
            )

            found = self.extract_from_site(
                url,
                configured_type
            )

            site_new = 0

            for ip_port, actual_type in found:
                actual_type = (
                    actual_type or ""
                ).strip().upper()

                if actual_type not in valid_types:
                    continue

                match = re.fullmatch(
                    rf"({IPV4_FULL}):(\d{{1,5}})",
                    ip_port
                )

                if not match:
                    continue

                ip, port = match.groups()

                normalized = self.extract_valid_ip_port(
                    ip,
                    port
                )

                if not normalized:
                    continue

                key = (
                    normalized,
                    actual_type
                )

                if key in seen:
                    continue

                if self.is_proxy_already_sent(
                    normalized,
                    actual_type
                ):
                    continue

                if stats[actual_type] >= MAX_SITE_PROXIES_PER_TYPE:
                    continue

                seen.add(key)

                stats[actual_type] += 1

                all_proxies.append(
                    (normalized, actual_type)
                )

                site_new += 1

            logger.info(
                f"Site completed: {url} -> "
                f"{site_new} new unique proxies"
            )

        logger.info(
            f"Total site proxies collected: {len(all_proxies)} | "
            f"HTTP: {stats['HTTP']} | "
            f"HTTPS: {stats['HTTPS']} | "
            f"SOCKS4: {stats['SOCKS4']} | "
            f"SOCKS5: {stats['SOCKS5']}"
        )

        return all_proxies


class TelegramSender:

    def __init__(
        self,
        token: str,
        chat_id: int
    ):
        self.token = token
        self.chat_id = chat_id

        self.api = (
            f"https://api.telegram.org/bot{token}"
        )

    def _request(
        self,
        method: str,
        data: dict
    ) -> Optional[dict]:
        try:
            response = requests.post(
                f"{self.api}/{method}",
                data=data,
                timeout=TELEGRAM_TIMEOUT
            )

            try:
                result = response.json()

            except ValueError:
                result = {
                    "ok": False,
                    "description": response.text
                }

            if not response.ok or not result.get("ok"):
                logger.error(
                    f"Telegram {method} failed: "
                    f"HTTP {response.status_code} - "
                    f"{result.get('description', 'Unknown error')}"
                )

                return result

            return result

        except requests.RequestException as e:
            logger.error(
                f"Telegram {method} request error: {e}"
            )

            return None

    def send_sticker(self, sticker_id: str) -> Optional[int]:
        data = {
            "chat_id": self.chat_id,
            "sticker": sticker_id
        }

        for attempt in range(SEND_RETRIES + 1):
            result = self._request(
                "sendSticker",
                data
            )

            if result and result.get("ok"):
                message_id = result["result"]["message_id"]

                logger.info(
                    f"Sticker sent successfully: {message_id}"
                )

                return message_id

            if attempt < SEND_RETRIES:
                delay = 2 * (attempt + 1)

                logger.warning(
                    f"sendSticker attempt {attempt + 1}/"
                    f"{SEND_RETRIES + 1} failed, "
                    f"retrying in {delay}s..."
                )

                time.sleep(delay)

        logger.warning(
            f"Failed to send sticker after "
            f"{SEND_RETRIES + 1} attempts: {sticker_id}"
        )

        return None

    def send_message(
        self,
        text: str,
        reply_markup=None
    ) -> Optional[int]:
        data = {
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True
        }

        if reply_markup:
            data["reply_markup"] = json.dumps(
                reply_markup,
                ensure_ascii=False
            )

        for attempt in range(SEND_RETRIES + 1):
            result = self._request(
                "sendMessage",
                data
            )

            if result and result.get("ok"):
                return result["result"]["message_id"]

            if attempt < SEND_RETRIES:
                delay = 2 * (attempt + 1)

                logger.warning(
                    f"sendMessage attempt {attempt + 1}/"
                    f"{SEND_RETRIES + 1} failed, "
                    f"retrying in {delay}s..."
                )

                time.sleep(delay)

        logger.error(
            f"sendMessage failed after {SEND_RETRIES + 1} attempts."
        )

        return None

    def create_proxy_keyboard(
        self,
        proxies: List[Tuple[str, str]]
    ) -> Optional[dict]:
        styles = {
            "MTProto": "success",
            "SOCKS5": "primary",
            "WEB Proxy": "danger"
        }

        keyboard = []

        for proxy_type, style in styles.items():
            buttons = [
                {
                    "text": proxy_type,
                    "url": proxy,
                    "style": style
                }
                for proxy, p_type in proxies
                if p_type == proxy_type
            ]

            for i in range(0, len(buttons), 4):
                keyboard.append(
                    buttons[i:i + 4]
                )

        if not keyboard:
            return None

        return {
            "inline_keyboard": keyboard
        }

    def create_caption(
        self,
        proxies: List[Tuple[str, str]]
    ) -> str:
        return (
            "🅿🆁🅾🆇🆈\n\n"
            "🛜 پروکسی‌های جدید.\n"
            "✅ برای اتصال به پروکسی‌های تلگرامی MTProto، SOCKS5 و WEB Proxy از دکمه‌های زیر استفاده کنید.\n\n"
            "➖➖➖➖➖➖➖➖\n"
            "<blockquote>@AristaProxy</blockquote>\n"
            "➖➖➖➖➖➖➖➖\n"
            "#Arista #پروکسی #proxy #MTProto #SOCKS5 #WebProxy\n"
            "<blockquote>مرگ بر جمهوری اسهالی</blockquote>"
        )

    def send_proxies_batch(
        self,
        proxies: List[Tuple[str, str]]
    ) -> Optional[int]:
        if not proxies:
            return None

        text = self.create_caption(
            proxies
        )

        keyboard = self.create_proxy_keyboard(
            proxies
        )

        return self.send_message(
            text,
            keyboard
        )

    def send_proxies_text(
        self,
        proxies: List[str],
        title: str
    ) -> List[str]:
        if not proxies:
            return []

        chunks = [
            proxies[i:i + 100]
            for i in range(0, len(proxies), 100)
        ]

        successful = []

        for idx, chunk in enumerate(chunks):
            part = (
                f" ({idx + 1}/{len(chunks)})"
                if len(chunks) > 1
                else ""
            )

            ips_text = "\n".join(chunk)

            msg = (
                f"<b>{title}{part}</b>\n\n"
                f"<blockquote expandable><code>{ips_text}</code></blockquote>"
                f"{TEXT_FOOTER}"
            )

            message_id = self.send_message(
                msg
            )

            if message_id:
                successful.extend(chunk)

                logger.info(
                    f"Text proxy chunk {idx + 1}/{len(chunks)} "
                    f"sent successfully: {message_id}"
                )

            else:
                logger.error(
                    f"Text proxy chunk {idx + 1}/{len(chunks)} failed."
                )

            time.sleep(1)

        return successful


class ProxyScheduler:

    def __init__(self):
        init_db()
        clean_old_proxies()

        self.tg_ext = MTProtoSocksExtractor()
        self.site_ext = SiteProxyExtractor()

        self.sender = TelegramSender(
            BOT_TOKEN,
            CHANNEL_ID
        )

    async def run_once(self):
        tg_proxies = self.tg_ext.collect_all_proxies()

        site_proxies = self.site_ext.collect_all_site_proxies()

        all_inline_proxies = []
        inline_seen = set()

        for proxy, proxy_type in tg_proxies:
            key = (
                proxy,
                proxy_type
            )

            if key in inline_seen:
                continue

            inline_seen.add(key)

            all_inline_proxies.append(
                (proxy, proxy_type)
            )

        http_list = [
            proxy
            for proxy, proxy_type in site_proxies
            if proxy_type == "HTTP"
        ]

        https_list = [
            proxy
            for proxy, proxy_type in site_proxies
            if proxy_type == "HTTPS"
        ]

        socks4_list = [
            proxy
            for proxy, proxy_type in site_proxies
            if proxy_type == "SOCKS4"
        ]

        socks5_list = [
            proxy
            for proxy, proxy_type in site_proxies
            if proxy_type == "SOCKS5"
        ]

        if not all_inline_proxies and not site_proxies:
            logger.info(
                "No new proxies found."
            )

            return

        sent_count = 0

        if all_inline_proxies:
            total_batches = (
                len(all_inline_proxies)
                + MAX_PROXIES_PER_POST
                - 1
            ) // MAX_PROXIES_PER_POST

            logger.info(
                f"Sending {len(all_inline_proxies)} Telegram inline proxies "
                f"in {total_batches} batches."
            )

            self.sender.send_sticker(STICKER_CHANNELS)
            await asyncio.sleep(0.5)

            for index in range(
                0,
                len(all_inline_proxies),
                MAX_PROXIES_PER_POST
            ):
                batch = all_inline_proxies[
                    index:index + MAX_PROXIES_PER_POST
                ]

                batch_number = (
                    index // MAX_PROXIES_PER_POST
                ) + 1

                message_id = self.sender.send_proxies_batch(
                    batch
                )

                if message_id:
                    sent_records = [
                        (proxy, proxy_type)
                        for proxy, proxy_type in batch
                    ]

                    mark_as_sent_batch(
                        sent_records
                    )

                    for proxy, proxy_type in sent_records:
                        proxy_hash = get_proxy_hash(
                            proxy,
                            proxy_type
                        )

                        self.tg_ext.sent_hashes.add(
                            proxy_hash
                        )

                        self.site_ext.sent_hashes.add(
                            proxy_hash
                        )

                    sent_count += len(batch)

                    logger.info(
                        f"Telegram inline batch {batch_number} "
                        f"sent successfully: {message_id}"
                    )

                else:
                    logger.error(
                        f"Telegram inline batch {batch_number} failed."
                    )

                await asyncio.sleep(1)

        text_groups = [
            (
                http_list,
                "🌐 🅷🆃🆃🅿️ 🅿️🆁🅾️🆇🆈",
                "HTTP",
                STICKER_HTTP
            ),
            (
                https_list,
                "🔒 🅷🆃🆃🅿️🆂 🅿️🆁🅾️🆇🆈",
                "HTTPS",
                STICKER_HTTPS
            ),
            (
                socks4_list,
                "🧦 🆂🅾️🅲🅺🆂4⃣ 🅿️🆁🅾️🆇🆈",
                "SOCKS4",
                STICKER_SOCKS4
            ),
            (
                socks5_list,
                "🧦 🆂🅾️🅲🅺🆂5⃣ 🅿️🆁🅾️🆇🆈",
                "SOCKS5",
                STICKER_SOCKS5
            )
        ]

        for proxy_list, title, proxy_type, sticker_id in text_groups:
            if not proxy_list:
                continue

            self.sender.send_sticker(sticker_id)
            await asyncio.sleep(0.5)

            successful = self.sender.send_proxies_text(
                proxy_list,
                title
            )

            if successful:
                sent_records = [
                    (proxy, proxy_type)
                    for proxy in successful
                ]

                mark_as_sent_batch(
                    sent_records
                )

                for proxy, actual_type in sent_records:
                    proxy_hash = get_proxy_hash(
                        proxy,
                        actual_type
                    )

                    self.site_ext.sent_hashes.add(
                        proxy_hash
                    )

                    self.tg_ext.sent_hashes.add(
                        proxy_hash
                    )

                sent_count += len(successful)

        if sent_count > 0:
            logger.info(
                f"Run completed successfully. "
                f"Sent: {sent_count} proxies."
            )

        else:
            logger.warning(
                "No proxy batch was sent successfully."
            )


def main():
    asyncio.run(
        ProxyScheduler().run_once()
    )


if __name__ == "__main__":
    main()
