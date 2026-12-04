
import os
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
OUTPUT_DIR = ROOT / "debug_reports"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Accept": "text/html,application/json,application/xhtml+xml,*/*",
    "Accept-Language": "en-US,en;q=0.9"
}

URL_PATTERN = re.compile(
    r"https?://[^\s\"'<>]+",
    re.I
)

PROXY_PATTERN = re.compile(
    r"(?i)\b(?:https?|socks4a?|socks5h?)://[^\s\"'<>]+"
)

IP_PORT_PATTERN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}\s*[:：]\s*\d{1,5}(?!\d)"
)

IP_PATTERN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
)

URL_TRAILING = ".,;:!?)]}"


def clean(value, limit=500):
    return re.sub(
        r"\s+",
        " ",
        str(value or "")
    ).strip()[:limit]


def normalize_url(url):
    url = str(url).strip().strip("\"'<>")
    url = url.rstrip(URL_TRAILING)

    if not url.startswith(("http://", "https://")):
        return None

    try:
        parsed = urlparse(url)

        if not parsed.netloc:
            return None

        return url

    except Exception:
        return None


def find_urls(data, urls):
    if isinstance(data, str):
        for match in URL_PATTERN.findall(data):
            url = normalize_url(match)

            if url:
                urls.add(url)

    elif isinstance(data, dict):
        for key, value in data.items():
            find_urls(key, urls)
            find_urls(value, urls)

    elif isinstance(data, (list, tuple, set)):
        for value in data:
            find_urls(value, urls)


def get_sites():
    raw = os.environ.get("PROXY_SITES", "").strip()

    if not raw:
        print("ERROR: PROXY_SITES secret is empty or unavailable!")
        return []

    urls = set()

    try:
        data = json.loads(raw)
        find_urls(data, urls)

    except Exception:
        find_urls(raw, urls)

    return sorted(urls)


class PageParser(HTMLParser):

    def __init__(self):
        super().__init__(convert_charrefs=True)

        self.tables = []
        self.current_table = None
        self.current_row = None
        self.current_cell = None

        self.scripts = []
        self.current_script = None

        self.links = []
        self.current_link = None

        self.elements = []
        self.meta = []

        self.title = ""
        self.in_title = False

        self.text_parts = []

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
            self.current_cell = {
                "tag": tag,
                "text": ""
            }

        if tag == "script":
            self.current_script = {
                "src": attrs.get("src"),
                "type": attrs.get("type"),
                "id": attrs.get("id"),
                "content": ""
            }

            self.scripts.append(self.current_script)

        if tag == "meta":
            self.meta.append(attrs)

        if tag == "a" and attrs.get("href"):
            self.current_link = {
                "text": "",
                "href": attrs.get("href")
            }

            self.links.append(self.current_link)

        identity = " ".join([
            str(attrs.get("id", "")),
            str(attrs.get("class", "")),
            str(attrs.get("role", "")),
            str(attrs.get("data-testid", ""))
        ])

        if any(word in identity.lower() for word in (
            "proxy",
            "ip",
            "port",
            "server",
            "country",
            "table"
        )):
            self.elements.append({
                "tag": tag,
                "attributes": attrs
            })

    def handle_endtag(self, tag):

        if tag == "title":
            self.in_title = False

        if tag in ("td", "th") and self.current_cell is not None:
            if self.current_row is not None:
                self.current_row.append({
                    "type": self.current_cell["tag"],
                    "text": clean(self.current_cell["text"], 500)
                })

            self.current_cell = None

        if tag == "tr":
            self.current_row = None

        if tag == "table":
            self.current_table = None

        if tag == "script":
            self.current_script = None

        if tag == "a":
            self.current_link = None

    def handle_data(self, data):

        if self.in_title:
            self.title += data

        if self.current_script is not None:
            self.current_script["content"] += data

        if self.current_cell is not None:
            self.current_cell["text"] += data

        if self.current_link is not None:
            self.current_link["text"] += data

        text = clean(data, 1000)

        if text:
            self.text_parts.append(text)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)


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
            result["sample"] = dict(list(data.items())[:15])

        elif isinstance(data, list):
            result["sample"] = data[:10]

        else:
            result["sample"] = data

    except Exception as error:
        result["error"] = str(error)

    return result


def inspect_embedded_json(scripts):
    results = []

    for index, script in enumerate(scripts):

        content = script.get("content", "")
        script_type = (script.get("type") or "").lower()

        if not content.strip():
            continue

        if (
            "json" not in script_type
            and not any(word in content[:1000].lower() for word in (
                "proxy",
                "server",
                "initialstate",
                "props",
                "endpoint"
            ))
        ):
            continue

        try:
            data = json.loads(content.strip())

            results.append({
                "script_index": index,
                "script_id": script.get("id"),
                "script_type": script_type,
                "valid_json": True,
                "root_type": type(data).__name__,
                "keys": list(data.keys())[:100] if isinstance(data, dict) else [],
                "sample": (
                    dict(list(data.items())[:15])
                    if isinstance(data, dict)
                    else data[:10] if isinstance(data, list)
                    else data
                )
            })

        except Exception as error:
            results.append({
                "script_index": index,
                "script_id": script.get("id"),
                "script_type": script_type,
                "valid_json": False,
                "error": str(error)[:200],
                "preview": content[:1500]
            })

    return results


def inspect_site(url):

    print("\n" + "=" * 90)
    print("SITE:", url)

    result = {
        "url": url,
        "checked_at": datetime.now(timezone.utc).isoformat()
    }

    request = urllib.request.Request(
        url,
        headers=HEADERS
    )

    started = time.time()

    try:
        with urllib.request.urlopen(request, timeout=30) as response:

            raw = response.read()
            elapsed = round(time.time() - started, 2)

            charset = (
                response.headers.get_content_charset()
                or "utf-8"
            )

            body = raw.decode(
                charset,
                errors="replace"
            )

            headers = dict(response.headers.items())

            safe_headers = {
                key: value
                for key, value in headers.items()
                if key.lower() not in (
                    "set-cookie",
                    "authorization",
                    "proxy-authorization",
                    "cookie"
                )
            }

            result.update({
                "request_ok": True,
                "status": response.status,
                "reason": response.reason,
                "final_url": response.geturl(),
                "headers": safe_headers,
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

                print(
                    "JSON:",
                    result["json"]["valid_json"]
                )

                print(
                    "JSON KEYS:",
                    result["json"]["keys"]
                )

            parser = PageParser()

            try:
                parser.feed(body)
                parser.close()

                result["html"] = {
                    "title": clean(parser.title),
                    "tables": parser.tables,
                    "table_count": len(parser.tables),
                    "scripts": parser.scripts,
                    "meta": parser.meta[:150],
                    "links": parser.links[:200],
                    "interesting_elements": parser.elements[:200],
                    "visible_text": "\n".join(
                        parser.text_parts
                    )[:25000]
                }

                result["embedded_json"] = inspect_embedded_json(
                    parser.scripts
                )

                print("TITLE:", clean(parser.title))
                print("TABLES:", len(parser.tables))

                for index, table in enumerate(parser.tables):

                    sample = table["rows"][:5]

                    print(
                        "TABLE", index,
                        "| ROWS:", len(table["rows"]),
                        "| SAMPLE:", sample
                    )

                print("SCRIPTS:", len(parser.scripts))
                print("LINKS:", len(parser.links))
                print("INTERESTING ELEMENTS:", len(parser.elements))
                print(
                    "EMBEDDED JSON:",
                    len(result["embedded_json"])
                )

            except Exception as error:
                result["html_error"] = repr(error)

            proxy_urls = PROXY_PATTERN.findall(body)
            ip_ports = IP_PORT_PATTERN.findall(body)
            ipv4 = list(dict.fromkeys(IP_PATTERN.findall(body)))

            discovered_urls = {
                normalize_url(item)
                for item in URL_PATTERN.findall(body)
            }

            discovered_urls.discard(None)

            result["patterns"] = {
                "proxy_urls": proxy_urls[:150],
                "proxy_url_count": len(proxy_urls),
                "ip_port": ip_ports[:200],
                "ip_port_count": len(ip_ports),
                "ipv4": ipv4[:200],
                "ipv4_count": len(ipv4),
                "discovered_urls": sorted(discovered_urls)[:200],
                "discovered_url_count": len(discovered_urls)
            }

            print("PROXY URLS:", len(proxy_urls))
            print("IP:PORT:", len(ip_ports))
            print("IP COUNT:", len(ipv4))
            print("DISCOVERED URLS:", len(discovered_urls))
            print("SAMPLE IP:PORT:", ip_ports[:15])

    except urllib.error.HTTPError as error:

        result.update({
            "request_ok": False,
            "status": error.code,
            "error": str(error)
        })

        print("HTTP ERROR:", error)

        try:
            result["error_body"] = error.read().decode(
                "utf-8",
                errors="replace"
            )[:10000]

        except Exception:
            pass

    except Exception as error:

        result.update({
            "request_ok": False,
            "error": repr(error)
        })

        print("REQUEST ERROR:", repr(error))

    return result


def main():

    OUTPUT_DIR.mkdir(exist_ok=True)

    sites = get_sites()

    if not sites:
        print("\nNo URLs found in PROXY_SITES secret.")
        print("Check GitHub Actions environment variable.")
        return

    print("\nFOUND SITES:", len(sites))
    print("STARTING DEEP INSPECTION...")

    report = {
        "tool": "AristaProxy Website Deep Debug",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_sites": len(sites),
        "sites": []
    }

    for index, url in enumerate(sites, 1):

        print(f"\n[{index}/{len(sites)}]")

        report["sites"].append(
            inspect_site(url)
        )

        time.sleep(1)

    filename = (
        "debug_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".json"
    )

    output_file = OUTPUT_DIR / filename

    output_file.write_text(
        json.dumps(
            report,
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )

    print("\n" + "=" * 90)
    print("DEBUG COMPLETED")
    print("TOTAL SITES:", len(sites))
    print("REPORT:", output_file)
    print("SEND THIS JSON FILE FOR ANALYSIS")


if __name__ == "__main__":
    main()
