"""Single-URL developer commands: fetch, parse, extract, robots, normalize, check, doctor."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import sys
from typing import Any
from urllib.parse import urlsplit

from .config import CrawlConfig, _redact_proxy
from .diff import diff_records, format_diff, load_records
from .extract import parse_extract_specs
from .feeds import is_feed, parse_feed
from .fetcher import Fetcher
from .parser import decode_body, parse_html
from .render import find_chrome
from .report_html import write_html_report
from .robots import parse_robots
from .urls import normalize_url, url_origin


def _base_config(args: Any, url: str, *, respect_robots: bool = False) -> CrawlConfig:
    data: dict[str, Any] = {
        "seeds": [url],
        "mode": "manual",
        "max_pages": 1,
        "max_depth": 0,
        "max_retries": 0,
        "respect_robots": respect_robots,
        "discover_sitemaps": False,
        "timeout": getattr(args, "timeout", None) or 15.0,
        "max_body_bytes": getattr(args, "max_body", None) or 2 * 1024 * 1024,
        "impersonate": getattr(args, "impersonate", None),
        "proxies": list(getattr(args, "proxy", None) or []),
        "headers": list(getattr(args, "header", None) or []),
        "cookie": getattr(args, "cookie", None) or "",
        "stealth_randomize": getattr(args, "stealth_randomize", None),
    }
    return CrawlConfig.from_dict(data)


async def _fetch_one(args: Any, url: str, *, respect_robots: bool = False) -> tuple[Any, Any]:
    cfg = _base_config(args, url, respect_robots=respect_robots)
    fetcher = Fetcher(cfg)
    try:
        result = await fetcher.fetch(url, gate=False)
    finally:
        await fetcher.close()
    return cfg, result


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


def cmd_fetch(args: Any) -> int:
    url = normalize_url(args.url)
    if not url:
        print(f"error: invalid URL: {args.url!r}", file=sys.stderr)
        return 2
    _, result = asyncio.run(_fetch_one(args, url))
    body_text = decode_body(result.body, result.content_type) if result.body else ""
    if args.json:
        _print_json(
            {
                "url": result.url,
                "final_url": result.final_url,
                "status": result.status,
                "error": result.error,
                "content_type": result.content_type,
                "elapsed_ms": round(result.elapsed_ms, 1),
                "size_bytes": len(result.body),
                "truncated": result.truncated,
                "redirect_chain": result.redirect_chain,
                "headers": result.headers,
                "body_excerpt": body_text[: args.body_limit],
            }
        )
        return 0 if result.error is None else 1
    print(f"URL: {result.url}")
    print(f"Final URL: {result.final_url}")
    print(f"Status: {result.status}  Error: {result.error or '-'}")
    print(f"Content-Type: {result.content_type or '-'}")
    print(f"Elapsed: {result.elapsed_ms:.1f} ms  Size: {len(result.body)} bytes")
    if result.redirect_chain:
        print(f"Redirects: {' -> '.join(result.redirect_chain)}")
    print("Headers:")
    for name in sorted(result.headers):
        print(f"  {name}: {result.headers[name]}")
    print()
    print(body_text[: args.body_limit])
    return 0 if result.error is None else 1


def _parse_args_rules(args: Any) -> list[dict[str, Any]]:
    return parse_extract_specs(getattr(args, "extract", None) or [], getattr(args, "extract_file", None))


def cmd_parse(args: Any) -> int:
    url = normalize_url(args.url)
    if not url:
        print(f"error: invalid URL: {args.url!r}", file=sys.stderr)
        return 2
    try:
        rules = _parse_args_rules(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    _, result = asyncio.run(_fetch_one(args, url))
    if result.error is not None or result.status is None:
        print(f"error: fetch failed: {result.error or result.status}", file=sys.stderr)
        return 1
    page = parse_html(
        result.body,
        result.content_type,
        result.final_url,
        extract_rules=rules or None,
        jsonld=True,
        js_crawl=True,
        assets=True,
        main_content=bool(getattr(args, "main_content", False) or getattr(args, "markdown", False)),
        markdown=bool(getattr(args, "markdown", False)),
        feeds=bool(getattr(args, "feeds", False)),
    )
    if args.json:
        _print_json(
            {
                "url": result.url,
                "final_url": result.final_url,
                "status": result.status,
                "title": page.title,
                "meta_description": page.meta_description,
                "lang": page.lang,
                "canonical": page.canonical,
                "word_count": page.word_count,
                "links": page.links,
                "links_count": len(page.links),
                "js_endpoints": page.js_endpoints,
                "script_urls": page.script_urls,
                "assets": page.assets,
                "jsonld": page.jsonld,
                "extracted": page.extracted,
                "js_required": page.js_required,
                "dom": page.dom,
                "text_excerpt": page.text_excerpt,
                "content_text": page.content_text,
                "content_markdown": page.content_markdown,
                "feed_links": page.feed_links,
            }
        )
        return 0
    print(f"URL: {result.final_url}  Status: {result.status}")
    print(f"Title: {page.title or '-'}")
    print(f"Description: {page.meta_description or '-'}")
    print(f"Lang: {page.lang or '-'}  Canonical: {page.canonical or '-'}")
    print(f"Words: {page.word_count}  Links: {len(page.links)}  JS required: {page.js_required}")
    if page.content_text:
        print("Main content:")
        print(page.content_text[:2000])
    if page.content_markdown:
        print("Markdown:")
        print(page.content_markdown[:4000])
    if page.feed_links:
        print(f"Feeds ({len(page.feed_links)}):")
        for feed in page.feed_links:
            print(f"  {feed}")
    if rules:
        print("Extracted fields:")
        for rule in rules:
            name = rule["name"]
            value = page.extracted.get(name)
            print(f"  {name}: {json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value}")
    if page.jsonld:
        print(f"JSON-LD blocks: {len(page.jsonld)}")
    if page.js_endpoints:
        print(f"JS endpoints ({len(page.js_endpoints)}):")
        for ep in page.js_endpoints[:20]:
            print(f"  {ep}")
    print("Links:")
    for link in page.links[: args.links_limit]:
        print(f"  {link}")
    if len(page.links) > args.links_limit:
        print(f"  ... {len(page.links) - args.links_limit} more")
    print("Text excerpt:")
    print(page.text_excerpt or "-")
    return 0


def cmd_extract(args: Any) -> int:
    args.json = getattr(args, "json", False)
    return cmd_parse(args)


def cmd_robots(args: Any) -> int:
    url = normalize_url(args.url)
    if not url:
        print(f"error: invalid URL: {args.url!r}", file=sys.stderr)
        return 2
    robots_url = url_origin(url).rstrip("/") + "/robots.txt"
    _, result = asyncio.run(_fetch_one(args, robots_url))
    if result.error is not None or result.status is None:
        print(f"error: fetch failed: {result.error or result.status}", file=sys.stderr)
        return 1
    text = decode_body(result.body, result.content_type)
    rules = parse_robots(text, args.user_agent or "CrawlingKitty/1.0")
    if args.json:
        _print_json(
            {
                "robots_url": robots_url,
                "status": result.status,
                "crawl_delay": rules.crawl_delay,
                "sitemaps": rules.sitemaps,
                "rules": [{"allow": r.allow, "pattern": r.pattern} for r in rules.rules],
                "can_fetch": rules.can_fetch(url),
            }
        )
        return 0
    print(f"robots.txt: {robots_url}  Status: {result.status}")
    print(f"Crawl-delay: {rules.crawl_delay if rules.crawl_delay is not None else '-'}")
    print(f"Sitemaps: {', '.join(rules.sitemaps) or '-'}")
    print(f"Allowed for {url}: {rules.can_fetch(url)}")
    print("Rules:")
    for rule in rules.rules:
        print(f"  {'Allow' if rule.allow else 'Disallow'}: {rule.pattern}")
    if not rules.rules:
        print("  (none)")
    return 0


def cmd_normalize(args: Any) -> int:
    norm = normalize_url(args.url)
    if args.json:
        _print_json({"input": args.url, "normalized": norm})
    else:
        print(norm or "invalid URL")
    return 0 if norm else 2


def cmd_check(args: Any) -> int:
    url = normalize_url(args.url)
    if not url:
        print(f"error: invalid URL: {args.url!r}", file=sys.stderr)
        return 2
    try:
        rules = _parse_args_rules(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    async def run() -> dict[str, Any]:
        cfg = _base_config(args, url, respect_robots=True)
        fetcher = Fetcher(cfg)
        try:
            robots_url = url_origin(url).rstrip("/") + "/robots.txt"
            rres = await fetcher.fetch(robots_url, gate=False)
            rtext = decode_body(rres.body, rres.content_type) if rres.body else ""
            robots_rules = parse_robots(rtext, cfg.user_agent)
            allowed = robots_rules.can_fetch(url)
            if not allowed:
                return {"url": url, "robots_allowed": False, "crawl_delay": robots_rules.crawl_delay, "sitemaps": robots_rules.sitemaps}
            res = await fetcher.fetch(url, gate=False)
            page = parse_html(
                res.body,
                res.content_type,
                res.final_url,
                extract_rules=rules or None,
                jsonld=True,
                js_crawl=True,
                assets=True,
            )
            return {
                "url": url,
                "final_url": res.final_url,
                "status": res.status,
                "error": res.error,
                "content_type": res.content_type,
                "elapsed_ms": round(res.elapsed_ms, 1),
                "size_bytes": len(res.body),
                "robots_allowed": True,
                "crawl_delay": robots_rules.crawl_delay,
                "sitemaps": robots_rules.sitemaps,
                "title": page.title,
                "meta_description": page.meta_description,
                "lang": page.lang,
                "canonical": page.canonical,
                "word_count": page.word_count,
                "links_count": len(page.links),
                "links": page.links,
                "js_endpoints": page.js_endpoints,
                "jsonld_count": len(page.jsonld),
                "extracted": page.extracted,
                "js_required": page.js_required,
                "noindex": page.noindex,
                "nofollow": page.nofollow,
                "text_excerpt": page.text_excerpt,
            }
        finally:
            await fetcher.close()

    data = asyncio.run(run())
    if args.json:
        _print_json(data)
        return 0 if data.get("error") is None and data.get("robots_allowed", True) else 1
    print(f"URL: {data['url']}")
    print(f"Robots allowed: {data.get('robots_allowed')}  Crawl-delay: {data.get('crawl_delay') if data.get('crawl_delay') is not None else '-'}")
    if data.get("sitemaps"):
        print(f"Sitemaps: {', '.join(data['sitemaps'])}")
    if not data.get("robots_allowed"):
        return 1
    print(f"Status: {data.get('status')}  Error: {data.get('error') or '-'}  Type: {data.get('content_type') or '-'}")
    print(f"Title: {data.get('title') or '-'}")
    print(f"Words: {data.get('word_count')}  Links: {data.get('links_count')}  JSON-LD: {data.get('jsonld_count')}  JS required: {data.get('js_required')}")
    print(f"Noindex: {data.get('noindex')}  Nofollow: {data.get('nofollow')}")
    if data.get("extracted"):
        print("Extracted:")
        for name, value in data["extracted"].items():
            print(f"  {name}: {value}")
    if args.links:
        print("Links:")
        for link in data.get("links", [])[: args.links_limit]:
            print(f"  {link}")
    print("Text excerpt:")
    print(data.get("text_excerpt") or "-")
    return 0 if data.get("error") is None else 1


def cmd_doctor(args: Any) -> int:
    checks: list[tuple[str, bool, str]] = []
    py_ok = sys.version_info >= (3, 10)
    checks.append(("python", py_ok, platform.python_version()))
    for module in ("curl_cffi", "lxml", "rich", "charset_normalizer", "cssselect"):
        try:
            mod = __import__(module)
            version = getattr(mod, "__version__", "installed")
            checks.append((module, True, str(version)))
        except Exception:
            checks.append((module, module in ("charset_normalizer", "cssselect"), "not installed" + (" (optional)" if module in ("charset_normalizer", "cssselect") else "")))
    chrome = find_chrome(getattr(args, "chrome_path", None))
    checks.append(("chrome/chromium", chrome is not None, chrome or "not found (render mode will fall back to HTTP)"))
    try:
        import sqlite3

        conn = sqlite3.connect(":memory:")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.close()
        checks.append(("sqlite3 WAL", True, sqlite3.sqlite_version))
    except Exception as exc:  # noqa: BLE001
        checks.append(("sqlite3 WAL", False, str(exc)))
    writable = os.access(os.getcwd(), os.W_OK)
    checks.append(("cwd writable", writable, os.getcwd()))
    if args.json:
        _print_json({"checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks]})
    else:
        print("CrawlingKitty doctor")
        for name, ok, detail in checks:
            mark = "ok" if ok else "warn"
            print(f"  [{mark:4}] {name}: {detail}")
    return 0 if all(ok for _, ok, _ in checks) else 1


def cmd_content(args: Any) -> int:
    url = normalize_url(args.url)
    if not url:
        print(f"error: invalid URL: {args.url!r}", file=sys.stderr)
        return 2
    _, result = asyncio.run(_fetch_one(args, url))
    if result.error is not None or result.status is None:
        print(f"error: fetch failed: {result.error or result.status}", file=sys.stderr)
        return 1
    page = parse_html(
        result.body,
        result.content_type,
        result.final_url,
        main_content=True,
        markdown=not args.no_markdown,
        feeds=True,
    )
    if args.json:
        payload = {
            "url": result.final_url,
            "status": result.status,
            "title": page.title,
            "word_count": page.word_count,
            "content_text": page.content_text,
            "feed_links": page.feed_links,
        }
        if not args.no_markdown:
            payload["content_markdown"] = page.content_markdown
        _print_json(payload)
        return 0
    print(f"URL: {result.final_url}  Status: {result.status}")
    print(f"Title: {page.title or '-'}")
    print(f"Words: {page.word_count}  Main words: {len(page.content_text.split())}")
    if page.feed_links:
        print(f"Feeds ({len(page.feed_links)}):")
        for feed in page.feed_links:
            print(f"  {feed}")
    print("Main content:")
    print(page.content_text[: args.limit] or "-")
    if not args.no_markdown:
        print()
        print("Markdown:")
        print(page.content_markdown[: args.limit] or "-")
    return 0


def cmd_feeds(args: Any) -> int:
    url = normalize_url(args.url)
    if not url:
        print(f"error: invalid URL: {args.url!r}", file=sys.stderr)
        return 2
    _, result = asyncio.run(_fetch_one(args, url))
    if result.error is not None or result.status is None:
        print(f"error: fetch failed: {result.error or result.status}", file=sys.stderr)
        return 1
    if is_feed(result.content_type, result.body):
        feed = parse_feed(result.body, result.content_type, result.final_url)
        data: dict[str, Any] = {
            "url": result.final_url,
            "kind": feed.kind,
            "title": feed.title,
            "error": feed.error,
            "entries": [entry.to_dict() for entry in feed.entries],
        }
    else:
        page = parse_html(result.body, result.content_type, result.final_url, feeds=True)
        feeds = list(page.feed_links)
        entries: list[dict[str, str]] = []
        if args.follow:
            for feed_url in feeds[:5]:
                _, fres = asyncio.run(_fetch_one(args, feed_url))
                if fres.error is None and fres.body:
                    parsed = parse_feed(fres.body, fres.content_type, fres.final_url)
                    entries.extend(entry.to_dict() for entry in parsed.entries)
        data = {"url": result.final_url, "kind": "html", "feeds": feeds, "entries": entries}
    if args.json:
        _print_json(data)
        return 0
    print(f"URL: {data['url']}  Kind: {data['kind']}")
    if data.get("title"):
        print(f"Title: {data['title']}")
    if data.get("error"):
        print(f"Error: {data['error']}")
    if data.get("feeds"):
        print(f"Feeds ({len(data['feeds'])}):")
        for feed_url in data["feeds"]:
            print(f"  {feed_url}")
    entries = data.get("entries") or []
    if entries:
        print(f"Entries ({len(entries)}):")
        for entry in entries[: args.limit]:
            print(f"  {entry.get('title') or '-'}  {entry.get('link') or ''}")
    elif data["kind"] == "html" and not data.get("feeds"):
        print("No feeds discovered.")
    return 0


def cmd_diff(args: Any) -> int:
    try:
        old = load_records(args.old)
        new = load_records(args.new)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    diff = diff_records(old, new)
    if args.json:
        _print_json(diff)
    else:
        print(format_diff(diff))
    if args.fail_on_diff and (diff["added"] or diff["removed"] or diff["changed"]):
        return 1
    return 0


def cmd_report(args: Any) -> int:
    try:
        records = load_records(args.input)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    stats = None
    if args.stats:
        try:
            with open(args.stats, "r", encoding="utf-8") as fh:
                stats = json.load(fh)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read stats: {exc}", file=sys.stderr)
            return 2
        if not isinstance(stats, dict):
            print("error: stats file must contain a JSON object", file=sys.stderr)
            return 2
        if isinstance(stats.get("stats"), dict):
            stats = stats["stats"]
    out = args.output or "report.html"
    try:
        write_html_report(out, records, stats, title=args.title or "CrawlingKitty report")
    except OSError as exc:
        print(f"error: cannot write report: {exc}", file=sys.stderr)
        return 1
    print(f"wrote {out} ({len(records)} records)")
    return 0


def cmd_proxies(args: Any) -> int:
    proxies = list(args.proxy or [])
    if args.proxy_file:
        try:
            with open(args.proxy_file, "r", encoding="utf-8") as fh:
                proxies.extend(
                    line.strip()
                    for line in fh
                    if line.strip() and not line.strip().startswith("#")
                )
        except OSError as exc:
            print(f"error: cannot read proxy file: {exc}", file=sys.stderr)
            return 2
    if not proxies:
        print("error: no proxies given (use --proxy or --proxy-file)", file=sys.stderr)
        return 2
    target = normalize_url(args.url)
    if not target:
        print(f"error: invalid URL: {args.url!r}", file=sys.stderr)
        return 2

    async def run() -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for raw in proxies:
            try:
                cfg = CrawlConfig.from_dict(
                    {
                        "seeds": [target],
                        "mode": "manual",
                        "max_pages": 1,
                        "max_depth": 0,
                        "max_retries": 0,
                        "respect_robots": False,
                        "discover_sitemaps": False,
                        "timeout": args.timeout,
                        "proxies": [raw],
                        "proxy_strategy": "sticky",
                        "session_realism": False,
                        "detect_blocks": False,
                        "soft_404": False,
                    }
                )
            except ValueError as exc:
                results.append({"proxy": _redact_proxy(str(raw)), "ok": False, "error": str(exc)})
                continue
            fetcher = Fetcher(cfg)
            try:
                res = await fetcher.fetch(target, gate=False)
            finally:
                await fetcher.close()
            ok = res.error is None and res.status is not None and res.status < 500
            results.append(
                {
                    "proxy": _redact_proxy(str(raw)),
                    "ok": ok,
                    "status": res.status,
                    "error": res.error,
                    "elapsed_ms": round(res.elapsed_ms, 1),
                }
            )
        return results

    results = asyncio.run(run())
    if args.json:
        _print_json({"target": target, "results": results})
    else:
        print(f"Target: {target}")
        for item in results:
            mark = "ok  " if item["ok"] else "fail"
            detail = item.get("error") or f"status={item.get('status')}"
            print(f"  [{mark}] {item['proxy']}  {detail}  {item.get('elapsed_ms', 0)} ms")
    return 0 if all(item["ok"] for item in results) else 1
