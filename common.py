import requests
import json
import hashlib
import time
import os
import sqlite3
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Tuple

BOT_TOKEN = os.environ.get("BOT_TOKEN")
CHANNEL_ID = int(os.environ.get("CHANNEL_ID", "-1002325683219"))

if not BOT_TOKEN:
    raise ValueError("BOT_TOKEN environment variable is required")

DB_PATH = "sent_proxies.db"
KEEP_HOURS = 24
TELEGRAM_TIMEOUT = 30
SEND_RETRIES = 3

STICKER_CHANNELS = "CAACAgQAAxkBAAFYxoVrEveobLeQ1CgUHpWgns7nT4VYGAACZiMAAk1DmFB58LWJltcngj0E"
STICKER_HTTP = "CAACAgQAAxkBAAFYxqFrEvlYUBEFsJNxedqxq2xRsWb8LgAC5yIAAksTmFAzuOLbrZRcPz0E"
STICKER_HTTPS = "CAACAgQAAxkBAAFYxqVrEvnysI0v77pmiUEtcWzhCITtygACKSIAAqeumVBio6FfxYbxtz0E"
STICKER_SOCKS4 = "CAACAgQAAxkBAAFYxqlrEvo2zJZ6qaX0ycD-5hkSEtxT6wAClx4AAg_CmVB2WARXLKwH9T0E"
STICKER_SOCKS5 = "CAACAgQAAxkBAAFYxqtrEvp53F2qfpWT8dW2C7pEFlxxXwACVDsAAp3CmVBUMsJ_tYZj_D0E"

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

def clean_old_proxies():
    conn = get_db()
    try:
        c = conn.cursor()
        cutoff = datetime.now() - timedelta(hours=KEEP_HOURS)
        c.execute("DELETE FROM sent_proxies WHERE sent_at < ?", (cutoff,))
        deleted = c.rowcount
        conn.commit()
    finally:
        conn.close()
    return deleted

def get_sent_proxy_hashes():
    conn = get_db()
    try:
        c = conn.cursor()
        c.execute("SELECT proxy_hash FROM sent_proxies")
        rows = c.fetchall()
    finally:
        conn.close()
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
            "INSERT OR IGNORE INTO sent_proxies (proxy_hash, proxy, sent_at) VALUES (?, ?, ?)",
            data
        )
        conn.commit()
    finally:
        conn.close()


class TelegramSender:
    def __init__(self, token, chat_id):
        self.token = token
        self.chat_id = chat_id
        self.api = f"https://api.telegram.org/bot{token}"

    def _request(self, method, data):
        try:
            response = requests.post(f"{self.api}/{method}", data=data, timeout=TELEGRAM_TIMEOUT)
            try:
                result = response.json()
            except ValueError:
                result = {"ok": False, "description": response.text}
            if not response.ok or not result.get("ok"):
                return result
            return result
        except requests.RequestException:
            return None

    def send_sticker(self, sticker_id):
        data = {"chat_id": self.chat_id, "sticker": sticker_id}
        for attempt in range(SEND_RETRIES + 1):
            result = self._request("sendSticker", data)
            if result and result.get("ok"):
                return result["result"]["message_id"]
            if attempt < SEND_RETRIES:
                time.sleep(2 * (attempt + 1))
        return None

    def send_message(self, text, reply_markup=None):
        data = {
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True
        }
        if reply_markup:
            data["reply_markup"] = json.dumps(reply_markup, ensure_ascii=False)
        for attempt in range(SEND_RETRIES + 1):
            result = self._request("sendMessage", data)
            if result and result.get("ok"):
                return result["result"]["message_id"]
            if attempt < SEND_RETRIES:
                time.sleep(2 * (attempt + 1))
        return None

    def send_proxies_batch(self, proxies):
        if not proxies:
            return None
        styles = {"MTProto": "success", "SOCKS5": "primary", "WEB Proxy": "danger"}
        keyboard = []
        for proxy_type, style in styles.items():
            buttons = [
                {"text": proxy_type, "url": proxy, "style": style}
                for proxy, p_type in proxies
                if p_type == proxy_type
            ]
            for i in range(0, len(buttons), 4):
                keyboard.append(buttons[i:i + 4])
        text = (
            "🅿🆁🅾🆇🆈\n\n"
            "🛜 پروکسی‌های جدید.\n"
            "✅ برای اتصال به پروکسی‌های تلگرامی MTProto، SOCKS5 و WEB Proxy از دکمه‌های زیر استفاده کنید.\n\n"
            "➖➖➖➖➖➖➖➖\n"
            "<blockquote>@AristaProxy</blockquote>\n"
            "➖➖➖➖➖➖➖➖\n"
            "#Arista #پروکسی #proxy #MTProto #SOCKS5 #WebProxy\n"
            "<blockquote>مرگ بر جمهوری اسهالی</blockquote>"
        )
        return self.send_message(text, {"inline_keyboard": keyboard} if keyboard else None)

    def send_proxies_text(self, proxies, title):
        if not proxies:
            return []
        chunks = [proxies[i:i + 100] for i in range(0, len(proxies), 100)]
        successful = []
        for idx, chunk in enumerate(chunks):
            part = f" ({idx + 1}/{len(chunks)})" if len(chunks) > 1 else ""
            ips_text = "\n".join(chunk)
            msg = (
                f"<b>{title}{part}</b>\n\n"
                f"<blockquote expandable><code>{ips_text}</code></blockquote>"
                f"\n\n⚠️<b>برای تست و بررسی پروکسی‌های HTTP, HTTPS, SOCKS4 و SOCKS5 "
                f"از ابزارهای پین‌شده در کانال استفاده کنید.</b>"
                f"\n\n➖➖➖➖➖➖➖➖"
                f"\n<blockquote>@AristaProxy</blockquote>"
                f"\n➖➖➖➖➖➖➖➖"
                f"\n#Arista #پروکسی #proxy #HTTP #HTTPS #SOCKS4 #SOCKS5"
            )
            message_id = self.send_message(msg)
            if message_id:
                successful.extend(chunk)
            time.sleep(1)
        return successful
