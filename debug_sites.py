import base64
import logging

import main

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DEBUG_SITES = [
    "https://proxyverity.com/free-proxy-list/ir/",
    "https://privasto.com/free-proxy-list/iran",
    "https://proxy5.net/fa/free-proxy/iran",
]


def try_decode_data_p(value):
    if not value:
        return None

    try:
        decoded = base64.b64decode(value).decode("utf-8", errors="replace")
    except Exception:
        return None

    reversed_str = decoded[::-1]

    return {
        "raw": value,
        "decoded": decoded,
        "reversed": reversed_str,
    }


def debug_site(ext, url):
    print("\n" + "=" * 80)
    print(f"SITE: {url}")
    print("=" * 80)

    html = ext.fetch_page(url)

    if not html:
        print("  FETCH FAILED")
        return

    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "html.parser")
    tables = soup.find_all("table")
    print(f"  tables_found={len(tables)}")

    for table_index, table in enumerate(tables):
        rows = [
            row for row in table.find_all("tr")
            if row.find_parent("table") is table
        ]
        print(f"\n  TABLE #{table_index}: rows={len(rows)}")

        for row_index, row in enumerate(rows[:3]):
            cells = row.find_all(["td", "th"], recursive=False)
            print(f"\n  ROW #{row_index}: cells={len(cells)}")

            for cell_index, cell in enumerate(cells):
                text = cell.get_text(" ", strip=True)
                print(f"    [cell {cell_index}] text={text!r}")

                for span in cell.find_all("span"):
                    data_p = span.get("data-p")
                    if data_p:
                        decoded = try_decode_data_p(data_p)
                        if decoded:
                            print(f"        data-p raw={decoded['raw']}")
                            print(f"        data-p decoded={decoded['decoded']!r}")
                            print(f"        data-p reversed={decoded['reversed']!r}")

                for tag in cell.find_all(True):
                    for attr in ("data-ip", "data-port", "data-proxy",
                                 "data-endpoint", "data-host", "href"):
                        v = tag.get(attr)
                        if v:
                            print(f"        {tag.name}.{attr}={v!r}")

        proxies = ext.parse_general_html(html, "TABLE")
        print(f"\n  parse_general_html -> {len(proxies)} proxies")

        break


def main_debug():
    main.init_db()
    ext = main.SiteProxyExtractor()

    for url in DEBUG_SITES:
        try:
            debug_site(ext, url)
        except Exception as e:
            logger.exception(f"FAILED for {url}: {e}")


if __name__ == "__main__":
    main_debug()
