import logging

import main

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DEBUG_SITES = [
    "https://proxyverity.com/free-proxy-list/ir/",
    "https://privasto.com/free-proxy-list/iran",
    "https://proxy5.net/fa/free-proxy/iran",
]


def dump_cell(cell, index):
    if cell is None:
        print(f"    [cell {index}] None")
        return

    text = cell.get_text(" ", strip=True)

    attrs = {
        k: v
        for k, v in cell.attrs.items()
        if k not in ("class", "style")
    }

    print(f"    [cell {index}] tag={cell.name} text={text!r}")
    print(f"        attrs={attrs}")

    for tag in cell.find_all(True):
        tag_attrs = {
            k: v
            for k, v in tag.attrs.items()
            if k not in ("class", "style")
        }

        tag_text = tag.get_text(" ", strip=True)

        print(
            f"        <{tag.name}> text={tag_text!r} "
            f"attrs={tag_attrs}"
        )


def debug_site(ext, url, default_type):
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
            row
            for row in table.find_all("tr")
            if row.find_parent("table") is table
        ]

        print(f"\n  TABLE #{table_index}: rows={len(rows)}")

        if not rows:
            continue

        for row_index, row in enumerate(rows[:4]):
            cells = row.find_all(["td", "th"], recursive=False)

            print(f"\n  ROW #{row_index}: cells={len(cells)}")

            for cell_index, cell in enumerate(cells):
                dump_cell(cell, cell_index)

        proxies = ext.parse_general_html(html, default_type)
        print(f"\n  parse_general_html -> {len(proxies)} proxies")

        if proxies:
            for p in proxies[:10]:
                print(f"    {p}")

        break


def main_debug():
    main.init_db()

    ext = main.SiteProxyExtractor()

    for url in DEBUG_SITES:
        configured = "TABLE"

        try:
            debug_site(ext, url, configured)

        except Exception as e:
            logger.exception(f"FAILED for {url}: {e}")


if __name__ == "__main__":
    main_debug()
