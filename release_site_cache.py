import os
import sqlite3
import logging
from urllib.parse import urlparse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

DB_PATH = "sent_proxies.db"

TELEGRAM_HOSTS = {"t.me", "telegram.me", "www.t.me", "www.telegram.me"}


def is_channel(url: str) -> bool:
    try:
        host = urlparse(url).netloc.lower()
    except ValueError:
        return False
    return host in TELEGRAM_HOSTS


def main():
    if not os.path.exists(DB_PATH):
        logging.error(f"Database not found: {DB_PATH}")
        return

    conn = sqlite3.connect(DB_PATH, timeout=30)

    try:
        exists = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name='dead_cache'"
        ).fetchone()

        if not exists:
            logging.warning("Table 'dead_cache' not found. Nothing to do.")
            return

        rows = conn.execute("SELECT url FROM dead_cache").fetchall()
        site_urls = [r[0] for r in rows if not is_channel(r[0])]

        logging.info(
            f"Total entries: {len(rows)} | "
            f"Sites: {len(site_urls)} | "
            f"Channels: {len(rows) - len(site_urls)}"
        )

        if not site_urls:
            logging.info("No site entries to delete.")
            return

        placeholders = ",".join("?" for _ in site_urls)
        conn.execute(
            f"DELETE FROM dead_cache WHERE url IN ({placeholders})",
            site_urls
        )
        conn.commit()

        logging.info(f"Deleted {len(site_urls)} site entries.")

    finally:
        conn.close()


if __name__ == "__main__":
    main()
