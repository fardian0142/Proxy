
import ast
import re
import json
import time
import hashlib
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlparse, urljoin

ROOT = Path(__file__).resolve().parent
MAIN_FILE = ROOT / "main.py"
OUTPUT_DIR = ROOT / "debug_reports"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Accept": "text/html,application/json,*/*",
    "Accept-Language": "en-US,en;q=0.9"
}

PROXY_PATTERN = re.compile(
    r"(?i)\b(?:https?|socks4a?|socks5h?)://[^\s\"'<>]+"
)

IP_PORT_PATTERN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}\s*[:：]\s*\d{1,5}(?!\d)"
)

IP_PATTERN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
)

URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.I)


def clean(value, limit=500):
    return re.sub(r"\s+", " ", str(value or "")).strip()[:limit]


def get_sites():
    if not MAIN_FILE.exists():
        print("ERROR: main.py not found!")
        return []

    source = MAIN_FILE.read_text(encoding="utf-8", errors="ignore")
    urls = set()

    try:
        tree = ast.parse(source)

        names = {
            "PROXY_SITES",
            "PROXY_SOURCES",
            "PROXY_URLS",
            "SITES",
            "SITE_SOURCES",
            "SOURCES"
        }

        for node in ast.walk(tree):
            value = None

            if isinstance(node, ast.Assign):
                targets = {
                    x.id for x in node.targets
                    if isinstance(x, ast.Name)
                }

                if targets & names:
                    value = node.value

            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name):
                    if node.target.id in names:
                        value = node.value

            if value is not None:
                try:
                    data = ast.literal_eval(value)
                    find_urls(data, urls)
                except Exception:
                    segment = ast.get_source_segment(source, value) or ""
                    urls.update(URL_PATTERN.findall(segment))

    except Exception as error:
        print("Source parsing error:", error)

    excluded = (
        "t.me",
        "telegram.org",
        "api.telegram.org",
        "github.com",
        "raw.githubusercontent.com"
    )

    return sorted(
        url for url in urls
        if not any(x in urlparse(url).netloc.lower() for x in excluded)
    )


def find_urls(data, urls):
    if isinstance(data, str):
        urls.update(URL_PATTERN.findall(data))

    elif isinstance(data, dict):
        for key, value in data.items():
            find_urls(key, urls)
            find_urls(value, urls)

    elif isinstance(data, (list, tuple, set)):
        for value in data:
            find_urls(value, urls)


class PageParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.tables = []
        self.current_table = None
        self.current_row = None
        self.current_cell = None
        self.scripts = []
        self.links = []
        self.elements = []
        self.title = ""
        self.in_title = False
        self.in_script = False
        self.script_data = ""
        self.text_parts = []
        self.meta = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "title":
            self.in_title = True

        if tag == "table":
            self.current_table = {
                "attributes": attrs,
                "rows": []
            }
            self.tables.append(self.current_table)

        if tag == "tr" and self.current_table is not None:
            self.current_row = []
            self.current_table["rows"].append(self.current_row)

        if tag in ("td", "th") and self.current_row is not None:
            self.current_cell = ""

        if tag == "script":
            self.in_script = True
            self.script_data = ""
            self.scripts.append({
                "src": attrs.get("src"),
                "type": attrs.get("type"),
                "id": attrs.get("id"),
                "content": ""
            })

        if tag == "meta":
            self.meta.append(attrs)

        if tag == "a" and attrs.get("href"):
            self.links.append({
                "text": "",
                "href": attrs.get("href")
            })

        identity = " ".join([
            str(attrs.get("id", "")),
            str(attrs.get("class", "")),
            str(attrs.get("role", "")),
            str(attrs.get("data-testid", ""))
        ])

        if any(x in identity.lower() for x in (
            "proxy", "ip", "port", "server", "country", "table"
        )):
            self.elements.append({
                "tag": tag,
                "attributes": attrs
            })

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

        if tag in ("td", "th") and self.current_cell is not None:
            self.current_row[-1] = clean(self.current_cell, 300) if self.current_row else clean(self.current_cell, 300)
            self.current_cell = None

        if tag == "tr":
            self.current_row = None

        if tag == "table":
            self.current_table = None

        if tag == "script":
            self.in_script = False
            if self.scripts:
                self.scripts[-1]["content"] = self.script_data[:3000]

    def handle_data(self, data):
        if self.in_title:
            self.title += data

        if self.in_script:
            self.script_data += data

        if self.current_cell is not None:
            self.current_cell += data

        text = clean(data, 1000)
        if text:
            self.text_parts.append(text)

        if self.links and text:
            self.links[-1]["text"] += " " + text


def inspect_json(text):
    result = {
        "valid_json": False,
        "error": None,
        "root_type": None,
        "keys": [],
        "sample": None
    }

    try:
        data = json.loads(text)
        result["valid_json"] = True
        result["root_type"] = type(data).__name__

        if isinstance(data, dict):
            result["keys"] = list(data.keys())[:100]
            result["sample"] = dict(list(data.items())[:10])

        elif isinstance(data, list):
            result["sample"] = data[:5]

        else:
            result["sample"] = data

    except Exception as error:
        result["error"] = str(error)

    return result


def inspect_site(url):
    print("\n" + "=" * 90)
    print("SITE:", url)

    result = {
        "url": url,
        "time": datetime.now(timezone.utc).isoformat()
    }

    request = urllib.request.Request(url, headers=HEADERS)
    started = time.time()

    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            raw = response.read()
            elapsed = round(time.time() - started, 2)

            charset = response.headers.get_content_charset() or "utf-8"

            try:
                body = raw.decode(charset, errors="replace")
            except Exception:
                body = raw.decode("utf-8", errors="replace")

            headers = dict(response.headers.items())

            result.update({
                "status": response.status,
                "final_url": response.geturl(),
                "headers": headers,
                "content_type": headers.get("Content-Type"),
                "encoding": charset,
                "size_bytes": len(raw),
                "response_time": elapsed,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "body_preview": body[:5000]
            })

            print("STATUS:", response.status)
            print("FINAL URL:", response.geturl())
            print("CONTENT TYPE:", headers.get("Content-Type"))
            print("SIZE:", len(raw), "bytes")
            print("TIME:", elapsed, "seconds")

            is_json = (
                "json" in (headers.get("Content-Type") or "").lower()
                or body.lstrip().startswith(("{", "["))
            )

            if is_json:
                result["json"] = inspect_json(body)
                print("JSON:", result["json"]["valid_json"])
                print("JSON KEYS:", result["json"]["keys"])

            parser = PageParser()

            try:
                parser.feed(body)

                result["html"] = {
                    "title": clean(parser.title),
                    "tables": parser.tables,
                    "table_count": len(parser.tables),
                    "scripts": parser.scripts,
                    "meta": parser.meta,
                    "links": parser.links[:150],
                    "interesting_elements": parser.elements[:150],
                    "visible_text": "\n".join(parser.text_parts)[:20000]
                }

                print("TITLE:", clean(parser.title))
                print("TABLES:", len(parser.tables))

                for index, table in enumerate(parser.tables):
                    print(
                        "TABLE", index,
                        "| ROWS:", len(table["rows"]),
                        "| SAMPLE:", table["rows"][:3]
                    )

                print("SCRIPTS:", len(parser.scripts))
                print("LINKS:", len(parser.links))
                print("INTERESTING ELEMENTS:", len(parser.elements))

            except Exception as error:
                result["html_error"] = str(error)

            result["patterns"] = {
                "proxy_urls": PROXY_PATTERN.findall(body)[:100],
                "proxy_url_count": len(PROXY_PATTERN.findall(body)),
                "ip_port": IP_PORT_PATTERN.findall(body)[:150],
                "ip_port_count": len(IP_PORT_PATTERN.findall(body)),
                "ipv4": list(dict.fromkeys(IP_PATTERN.findall(body)))[:150],
                "ipv4_count": len(IP_PATTERN.findall(body))
            }

            print("PROXY URLS:", result["patterns"]["proxy_url_count"])
            print("IP:PORT:", result["patterns"]["ip_port_count"])
            print("IP COUNT:", result["patterns"]["ipv4_count"])

            print("SAMPLE IP:PORT:", result["patterns"]["ip_port"][:15])

    except urllib.error.HTTPError as error:
        result.update({
            "error": str(error),
            "status": error.code
        })
        print("HTTP ERROR:", error)

        try:
            result["error_body"] = error.read().decode(
                "utf-8", errors="replace"
            )[:5000]
        except Exception:
            pass

    except Exception as error:
        result["error"] = repr(error)
        print("REQUEST ERROR:", repr(error))

    return result


def main():
    OUTPUT_DIR.mkdir(exist_ok=True)

    sites = get_sites()

    if not sites:
        print("\nNo URLs found in main.py")
        print("Check the name of your site list.")
        return

    print("\nFOUND SITES:", len(sites))
    print("STARTING DEEP INSPECTION...")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_sites": len(sites),
        "sites": []
    }

    for index, url in enumerate(sites, 1):
        print(f"\n[{index}/{len(sites)}]")
        report["sites"].append(inspect_site(url))
        time.sleep(1)

    filename = (
        "debug_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".json"
    )

    output_file = OUTPUT_DIR / filename

    output_file.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    print("\n" + "=" * 90)
    print("DEBUG COMPLETED")
    print("TOTAL SITES:", len(sites))
    print("REPORT:", output_file)
    print("SEND THIS JSON FILE FOR ANALYSIS")


if __name__ == "__main__":
    main()
