#!/usr/bin/env python3
"""CrawlingKitty — one tool, two interfaces: CLI and local web GUI.

Usage:
    python3 crawl.py cli https://example.com [options]
    python3 crawl.py gui [--port 8765]
    python3 crawl.py fetch https://example.com
    python3 crawl.py parse https://example.com --extract title=h1
    python3 crawl.py content https://example.com
    python3 crawl.py feeds https://example.com
    python3 crawl.py robots https://example.com
    python3 crawl.py check https://example.com
    python3 crawl.py normalize https://example.com/a/../b
    python3 crawl.py diff old.jsonl new.jsonl
    python3 crawl.py report results.jsonl -o report.html
    python3 crawl.py proxies --proxy-file proxies.txt
    python3 crawl.py doctor

Both interfaces support automatic mode (seed URL(s) only; sitemaps, scope and
politeness are discovered/adapted automatically), manual mode (full control
over depth, scope, filters, concurrency, delay, retries and output) and ID
Scrape mode (random IDs against a URL template with success/fail rules).
"""

from __future__ import annotations

import argparse
import sys

from crawler import __version__
from crawler.cli import add_cli_arguments, run_cli


def _add_fetch_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--impersonate", default=None, help="curl_cffi browser fingerprint (e.g. chrome)")
    parser.add_argument("--proxy", action="append", default=[], metavar="URL", help="proxy URL (repeatable)")
    parser.add_argument("--timeout", type=float, default=15.0, help="request timeout in seconds")
    parser.add_argument("--max-body", type=int, default=2 * 1024 * 1024, help="maximum response body size in bytes")
    parser.add_argument("--header", "-H", action="append", default=[], metavar="'Name: Value'", help="custom request header (repeatable)")
    parser.add_argument("--cookie", default=None, help="Cookie header value")
    parser.add_argument("--stealth-randomize", choices=("version", "accept_language", "all"), default=None, help="rotate browser profile fields")
    parser.add_argument("--json", action="store_true", help="print JSON")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crawl.py",
        description="CrawlingKitty — fast, polite, single-machine web crawler with CLI and local GUI.",
        epilog="Examples:\n"
        "  python3 crawl.py cli https://example.com\n"
        "  python3 crawl.py cli https://example.com --mode manual --depth 1 --max-pages 50 --delay 0.2\n"
        "  python3 crawl.py cli --mode ids --url-template 'https://example.com/item/{id}' --id-count 500\n"
        "  python3 crawl.py gui --port 8765\n"
        "  python3 crawl.py fetch https://example.com --json\n"
        "  python3 crawl.py parse https://example.com --extract title=h1 --extract 'links=a@href'\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(
        dest="command",
        metavar="{cli,gui,fetch,parse,extract,content,feeds,robots,normalize,check,diff,report,proxies,doctor}",
    )

    cli_parser = sub.add_parser("cli", help="run a crawl from the terminal")
    add_cli_arguments(cli_parser)

    gui_parser = sub.add_parser("gui", help="serve the local web GUI")
    gui_parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    gui_parser.add_argument("--port", type=int, default=8765, help="port (default: 8765)")
    gui_parser.add_argument("--open", action="store_true", help="open the GUI in the default browser")

    fetch_parser = sub.add_parser("fetch", help="fetch one URL and print status/headers/body")
    fetch_parser.add_argument("url")
    fetch_parser.add_argument("--body-limit", type=int, default=4000, help="max body characters to print")
    _add_fetch_options(fetch_parser)

    parse_parser = sub.add_parser("parse", help="fetch one URL and print parsed fields/links (no crawl)")
    parse_parser.add_argument("url")
    parse_parser.add_argument("--extract", action="append", default=[], metavar="NAME=SELECTOR[@attr]", help="extract a field (repeatable)")
    parse_parser.add_argument("--extract-file", default=None, metavar="FILE", help="JSON file with extraction rules")
    parse_parser.add_argument("--links-limit", type=int, default=50, help="max links to print")
    parse_parser.add_argument("--main-content", action="store_true", help="also print readability-style main content")
    parse_parser.add_argument("--markdown", action="store_true", help="also print main content as Markdown")
    parse_parser.add_argument("--feeds", action="store_true", help="also print discovered feed links")
    _add_fetch_options(parse_parser)

    extract_parser = sub.add_parser("extract", help="test extraction rules against one URL")
    extract_parser.add_argument("url")
    extract_parser.add_argument("--extract", action="append", default=[], metavar="NAME=SELECTOR[@attr]", help="extract a field (repeatable)")
    extract_parser.add_argument("--extract-file", default=None, metavar="FILE", help="JSON file with extraction rules")
    extract_parser.add_argument("--links-limit", type=int, default=0, help="max links to print")
    extract_parser.add_argument("--main-content", action="store_true", help="also print readability-style main content")
    extract_parser.add_argument("--markdown", action="store_true", help="also print main content as Markdown")
    extract_parser.add_argument("--feeds", action="store_true", help="also print discovered feed links")
    _add_fetch_options(extract_parser)

    content_parser = sub.add_parser("content", help="extract main content and Markdown from one URL")
    content_parser.add_argument("url")
    content_parser.add_argument("--limit", type=int, default=4000, help="max characters to print")
    content_parser.add_argument("--no-markdown", action="store_true", help="print only plain text")
    _add_fetch_options(content_parser)

    feeds_parser = sub.add_parser("feeds", help="discover feeds on a page or parse a feed URL")
    feeds_parser.add_argument("url")
    feeds_parser.add_argument("--follow", action="store_true", help="fetch discovered feeds and list their entries")
    feeds_parser.add_argument("--limit", type=int, default=30, help="max entries to print")
    _add_fetch_options(feeds_parser)

    diff_parser = sub.add_parser("diff", help="compare two result files (JSONL/JSON)")
    diff_parser.add_argument("old")
    diff_parser.add_argument("new")
    diff_parser.add_argument("--json", action="store_true", help="print JSON")
    diff_parser.add_argument("--fail-on-diff", action="store_true", help="exit 1 when anything changed")

    report_parser = sub.add_parser("report", help="build a self-contained HTML report from a result file")
    report_parser.add_argument("input")
    report_parser.add_argument("-o", "--output", default="report.html", help="output HTML path (default: report.html)")
    report_parser.add_argument("--stats", default=None, metavar="FILE", help="optional JSON stats file")
    report_parser.add_argument("--title", default=None, help="report title")

    proxies_parser = sub.add_parser("proxies", help="test a proxy list against a target URL")
    proxies_parser.add_argument("--proxy", action="append", default=[], metavar="URL", help="proxy URL (repeatable)")
    proxies_parser.add_argument("--proxy-file", default=None, metavar="FILE", help="file with one proxy per line")
    proxies_parser.add_argument("--url", default="https://example.com/", help="target URL to fetch through each proxy")
    proxies_parser.add_argument("--timeout", type=float, default=15.0, help="request timeout in seconds")
    proxies_parser.add_argument("--json", action="store_true", help="print JSON")

    robots_parser = sub.add_parser("robots", help="fetch and explain robots.txt for a URL")
    robots_parser.add_argument("url")
    robots_parser.add_argument("--user-agent", default=None, help="User-Agent to evaluate rules for")
    _add_fetch_options(robots_parser)

    norm_parser = sub.add_parser("normalize", help="normalize a URL")
    norm_parser.add_argument("url")
    norm_parser.add_argument("--json", action="store_true", help="print JSON")

    check_parser = sub.add_parser("check", help="single-URL diagnostics: robots + fetch + parse")
    check_parser.add_argument("url")
    check_parser.add_argument("--extract", action="append", default=[], metavar="NAME=SELECTOR[@attr]", help="extract a field (repeatable)")
    check_parser.add_argument("--extract-file", default=None, metavar="FILE", help="JSON file with extraction rules")
    check_parser.add_argument("--links", action="store_true", help="print discovered links")
    check_parser.add_argument("--links-limit", type=int, default=50, help="max links to print")
    _add_fetch_options(check_parser)

    doctor_parser = sub.add_parser("doctor", help="check Python, dependencies, Chrome and sqlite availability")
    doctor_parser.add_argument("--chrome-path", default=None, help="path to a Chrome/Chromium binary")
    doctor_parser.add_argument("--json", action="store_true", help="print JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "cli":
        return run_cli(args)
    if args.command == "gui":
        from crawler.server import serve

        serve(args.host, args.port, args.open)
        return 0
    if args.command in (
        "fetch", "parse", "extract", "content", "feeds", "robots", "normalize",
        "check", "diff", "report", "proxies", "doctor",
    ):
        from crawler import devtools

        handlers = {
            "fetch": devtools.cmd_fetch,
            "parse": devtools.cmd_parse,
            "extract": devtools.cmd_extract,
            "content": devtools.cmd_content,
            "feeds": devtools.cmd_feeds,
            "robots": devtools.cmd_robots,
            "normalize": devtools.cmd_normalize,
            "check": devtools.cmd_check,
            "diff": devtools.cmd_diff,
            "report": devtools.cmd_report,
            "proxies": devtools.cmd_proxies,
            "doctor": devtools.cmd_doctor,
        }
        return handlers[args.command](args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
