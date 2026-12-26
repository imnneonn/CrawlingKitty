"""Command-line interface for the crawler."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import sys
import time
from typing import Any

from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .config import DEFAULT_CONTENT_TYPES, CrawlConfig, defaults_for_mode
from .engine import CrawlEngine


def _human_bytes(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(n) < 1024 or unit == "GiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} GiB"


def add_cli_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("urls", nargs="*", help="seed URL(s)")
    parser.add_argument("--seed-file", help="file with one seed URL per line")
    parser.add_argument("--mode", choices=("auto", "manual", "ids"), default=None, help="crawl mode (default: auto)")
    parser.add_argument("--config", metavar="FILE", default=None, help="JSON/TOML config file (CLI flags override it)")
    parser.add_argument("--set", action="append", default=[], metavar="KEY=VALUE", help="override one config key (repeatable)")
    parser.add_argument("--url-template", default=None, metavar="URL", help="ids mode: URL template with {id}, e.g. https://example.com/item/{id}")
    parser.add_argument("--id-type", choices=("numeric", "hex", "alpha", "alphanumeric"), default=None, help="ids mode: ID alphabet (default: numeric)")
    parser.add_argument("--id-length", type=int, default=None, help="ids mode: ID length (default: 6)")
    parser.add_argument("--id-count", type=int, default=None, help="ids mode: number of random IDs to try (default: 100)")
    parser.add_argument("--id-case", choices=("lower", "upper", "mixed"), default=None, help="ids mode: letter case (default: lower)")
    parser.add_argument("--success-string", default=None, help="ids mode: literal substring that marks a hit")
    parser.add_argument("--success-regex", default=None, help="ids mode: regex that marks a hit")
    parser.add_argument("--fail-string", default=None, help="ids mode: literal substring that marks a miss")
    parser.add_argument("--fail-regex", default=None, help="ids mode: regex that marks a miss")
    parser.add_argument("--id-match-errors", action="store_true", help="ids mode: evaluate success/fail rules on 4xx/5xx bodies too")
    parser.add_argument("--proxy", action="append", default=[], metavar="URL", help="proxy URL (repeatable), e.g. http://user:pass@host:8080 or socks5://host:1080")
    parser.add_argument("--proxy-file", default=None, metavar="FILE", help="file with one proxy per line")
    parser.add_argument("--proxy-strategy", choices=("sticky", "round_robin", "random", "least_used", "weighted"), default=None, help="proxy rotation strategy (default: sticky)")
    parser.add_argument("--proxy-sticky-ttl", type=float, default=None, help="sticky proxy binding lifetime in seconds")
    parser.add_argument("--proxy-sticky-max-requests", type=int, default=None, help="max requests per sticky proxy binding")
    parser.add_argument("--proxy-failure-threshold", type=int, default=None, help="consecutive proxy failures before cooldown")
    parser.add_argument("--proxy-cooldown", type=float, default=None, help="base proxy cooldown in seconds")
    parser.add_argument("--proxy-max-cooldown", type=float, default=None, help="maximum proxy cooldown in seconds")
    parser.add_argument("--max-pages", type=int, default=None, help="maximum pages to fetch")
    parser.add_argument("--depth", type=int, default=None, help="maximum link depth (-1 = unlimited)")
    parser.add_argument("--concurrency", type=int, default=None, help="global concurrent requests")
    parser.add_argument("--per-host", type=int, default=None, help="concurrent requests per host")
    parser.add_argument("--delay", type=float, default=None, help="minimum delay between requests to one host (seconds)")
    parser.add_argument("--timeout", type=float, default=None, help="request timeout in seconds")
    parser.add_argument("--retries", type=int, default=None, help="retries for transient failures")
    parser.add_argument("--max-body", type=int, default=None, help="maximum response body size in bytes")
    parser.add_argument("--no-robots", action="store_true", help="do not consult robots.txt")
    parser.add_argument("--robots-403-allow", action="store_true", help="treat robots.txt 401/403 as allow (RFC 9309)")
    parser.add_argument("--max-crawl-delay", type=float, default=None, help="clamp robots.txt Crawl-delay to this many seconds")
    parser.add_argument("--robots-agent", action="append", default=[], metavar="NAME", help="extra robots.txt agent name to honour (repeatable)")
    parser.add_argument("--no-sitemaps", action="store_true", help="do not discover sitemaps in auto mode")
    parser.add_argument("--sitemaps", action="store_true", help="discover sitemaps in manual mode too")
    parser.add_argument("--sitemap-only", action="store_true", help="seed from sitemaps but do not follow page outlinks")
    parser.add_argument("--sitemap-since", default=None, metavar="DATE", help="only queue sitemap URLs whose lastmod is on/after DATE")
    parser.add_argument("--no-sitemap-priority", action="store_true", help="ignore sitemap priority for queue ordering")
    parser.add_argument("--adaptive", dest="adaptive", action="store_true", default=None, help="force adaptive politeness")
    parser.add_argument("--no-adaptive", dest="adaptive", action="store_false", help="disable adaptive politeness")
    parser.add_argument("--any-domain", action="store_true", help="follow links to other domains")
    parser.add_argument("--allow-domain", action="append", default=[], metavar="HOST", help="extra allowed host/domain")
    parser.add_argument("--include", action="append", default=[], metavar="REGEX", help="only crawl URLs matching REGEX")
    parser.add_argument("--exclude", action="append", default=[], metavar="REGEX", help="skip URLs matching REGEX")
    parser.add_argument("--strategy", choices=("bfs", "dfs", "priority"), default=None, help="frontier visit strategy (default: bfs)")
    parser.add_argument("--max-url-length", type=int, default=None, help="reject URLs longer than this (0 = off)")
    parser.add_argument("--max-path-segments", type=int, default=None, help="reject URLs with more path segments (0 = off)")
    parser.add_argument("--max-query-params", type=int, default=None, help="reject URLs with more query parameters (0 = off)")
    parser.add_argument("--no-trap-filter", action="store_true", help="disable repeated-segment crawler-trap filter")
    parser.add_argument("--filter-similar", action="store_true", help="collapse templated URL families before fetching")
    parser.add_argument("--filter-similar-threshold", type=int, default=None, help="distinct values before a path position becomes a wildcard")
    parser.add_argument("--ignore-query-params", action="store_true", help="ignore query strings when deduplicating URLs")
    parser.add_argument("--max-duration", type=float, default=None, help="stop after this many seconds (0 = off)")
    parser.add_argument("--max-pages-per-domain", type=int, default=None, help="maximum pages per host (0 = off)")
    parser.add_argument("--stale-pages", type=int, default=None, help="stop after N consecutive pages add no new URLs (0 = off)")
    parser.add_argument("--max-bytes", type=int, default=None, help="stop after downloading this many bytes (0 = off)")
    parser.add_argument("--max-errors", type=int, default=None, help="stop after this many failed pages (0 = off)")
    parser.add_argument("--user-agent", default=None, help="User-Agent header")
    parser.add_argument("--header", "-H", action="append", default=[], metavar="'Name: Value'", help="custom request header (repeatable)")
    parser.add_argument("--cookie", default=None, help="Cookie header value, e.g. 'a=1; b=2'")
    parser.add_argument("--cookie-file", default=None, metavar="FILE", help="cookie file (Netscape or name=value lines)")
    parser.add_argument("--no-referer", action="store_true", help="do not send Referer for discovered links")
    parser.add_argument("--stealth-randomize", choices=("version", "accept_language", "all"), default=None, help="rotate browser profile fields consistently")
    parser.add_argument("--stealth-accept-language", default=None, help="explicit Accept-Language for the browser profile")
    parser.add_argument("--stealth-dnt", action="store_true", help="send DNT: 1")
    parser.add_argument("--stealth-sec-gpc", action="store_true", help="send Sec-GPC: 1")
    parser.add_argument("--pacing-rate", type=float, default=None, help="sustained requests/sec per host (0 = off)")
    parser.add_argument("--pacing-burst", type=float, default=None, help="token bucket burst capacity")
    parser.add_argument("--pacing-jitter", type=float, default=None, help="delay jitter fraction/sigma")
    parser.add_argument("--pacing-jitter-mode", choices=("none", "uniform", "lognormal"), default=None, help="jitter distribution")
    parser.add_argument("--pacing-ramp-seconds", type=float, default=None, help="ramp concurrency/rate over this many seconds")
    parser.add_argument("--pacing-ramp-curve", choices=("linear", "exponential", "smoothstep"), default=None, help="ramp curve")
    parser.add_argument("--max-rpm", type=float, default=None, help="global requests-per-minute cap (0 = off)")
    parser.add_argument("--max-rpm-host", type=float, default=None, help="per-host requests-per-minute cap (0 = off)")
    parser.add_argument("--host-rule", action="append", default=[], metavar="GLOB:DELAY:PARALLELISM", help="per-host delay/concurrency rule (repeatable)")
    parser.add_argument("--no-detect-blocks", action="store_true", help="disable bot-block/challenge detection and host pauses")
    parser.add_argument("--no-soft-404", action="store_true", help="disable soft-404 detection")
    parser.add_argument("--no-session-realism", action="store_true", help="disable per-host cookie jars and conditional requests")
    parser.add_argument("--no-conditional", action="store_true", help="do not send If-None-Match/If-Modified-Since within a run")
    parser.add_argument("--session-max-uses", type=int, default=None, help="requests before a logical session is rotated")
    parser.add_argument("--no-rotate-on-block", action="store_true", help="keep the same session after a block response")
    parser.add_argument("--warmup", action="store_true", help="queue each seed origin root before crawling")
    parser.add_argument("--extract", action="append", default=[], metavar="NAME=SELECTOR[@attr]", help="extract a field (repeatable; XPath, CSS, regex:, jsonld:, json:)")
    parser.add_argument("--extract-file", default=None, metavar="FILE", help="JSON file with extraction rules")
    parser.add_argument("--no-jsonld", action="store_true", help="do not parse JSON-LD blocks into records")
    parser.add_argument("--js-crawl", action="store_true", help="extract API endpoints from inline/linked JavaScript")
    parser.add_argument("--js-max-bytes", type=int, default=None, help="max JS asset size in bytes")
    parser.add_argument("--assets", action="store_true", help="extract and enqueue images/CSS/media assets")
    parser.add_argument("--cache-dir", default=None, metavar="DIR", help="replay/TTL HTTP response cache directory")
    parser.add_argument("--cache-ttl", type=float, default=None, help="response cache TTL in seconds (0 = no expiry)")
    parser.add_argument("--state", default=None, metavar="FILE", help="SQLite checkpoint file for true resume")
    parser.add_argument("--checkpoint-interval", type=float, default=None, help="seconds between checkpoints")
    parser.add_argument("--recheck", action="store_true", help="send ETag/Last-Modified validators on resume")
    parser.add_argument("--warc", default=None, metavar="FILE", help="write a WARC/1.1 archive")
    parser.add_argument("--cdx", default=None, metavar="FILE", help="write a CDXJ index")
    parser.add_argument("--warc-max-size", type=int, default=None, help="rotate WARC files after this many bytes (0 = off)")
    parser.add_argument("--rejected-log", default=None, metavar="FILE", help="write rejected URLs with reasons (JSONL)")
    parser.add_argument("--report", default=None, metavar="FILE", help="write a JSON crawl report at the end")
    parser.add_argument("--render", choices=("never", "auto", "always"), default=None, help="render pages with local headless Chrome (default: never)")
    parser.add_argument("--render-budget-ms", type=int, default=None, help="virtual time budget for rendering")
    parser.add_argument("--render-timeout", type=float, default=None, help="render process timeout in seconds")
    parser.add_argument("--chrome-path", default=None, help="path to a Chrome/Chromium binary")
    parser.add_argument("--no-render-images", action="store_true", help="disable images while rendering")
    parser.add_argument("--output", "-o", default=None, help="output file (default: crawl-<timestamp>.<format>)")
    parser.add_argument("--format", choices=("jsonl", "json", "csv"), default=None, help="output format")
    parser.add_argument("--output-mode", choices=("overwrite", "append", "create"), default=None, help="output file mode")
    parser.add_argument("--fields", default=None, metavar="a,b,c", help="CSV column selection/order")
    parser.add_argument("--main-content", action="store_true", help="extract readability-style main content into content_text")
    parser.add_argument("--markdown", action="store_true", help="extract main content as Markdown into content_markdown")
    parser.add_argument("--feeds", action="store_true", help="discover and parse RSS/Atom/JSON feeds")
    parser.add_argument("--lang", dest="lang_filter", action="append", default=[], metavar="LANG", help="only keep pages whose lang matches (repeatable)")
    parser.add_argument("--content-include", default=None, metavar="REGEX", help="only keep pages whose text matches REGEX")
    parser.add_argument("--content-exclude", default=None, metavar="REGEX", help="skip pages whose text matches REGEX")
    parser.add_argument("--min-words", type=int, default=None, help="skip pages with fewer words")
    parser.add_argument("--max-words", type=int, default=None, help="skip pages with more words")
    parser.add_argument("--allow-private", action="store_true", help="allow private/loopback addresses (SSRF guard off)")
    parser.add_argument("--block-private", action="store_true", help="always block private/loopback addresses, even for local seeds")
    parser.add_argument("--screenshots", default=None, metavar="DIR", help="capture a screenshot of each HTML page into DIR")
    parser.add_argument("--screenshot-width", type=int, default=None, help="screenshot viewport width")
    parser.add_argument("--screenshot-height", type=int, default=None, help="screenshot viewport height")
    parser.add_argument("--screenshot-format", choices=("png", "jpeg"), default=None, help="screenshot image format")
    parser.add_argument("--edges", default=None, metavar="FILE", help="write link graph edges (JSONL)")
    parser.add_argument("--report-html", default=None, metavar="FILE", help="write a self-contained HTML report at the end")
    parser.add_argument("--retry-status", default=None, metavar="CODES", help="comma-separated HTTP statuses to retry")
    parser.add_argument("--backoff-base", type=float, default=None, help="retry backoff base seconds")
    parser.add_argument("--backoff-cap", type=float, default=None, help="retry backoff cap seconds")
    parser.add_argument("--backoff-mode", choices=("full", "equal", "decorrelated", "none"), default=None, help="retry backoff mode")
    parser.add_argument("--max-retry-after", type=float, default=None, help="cap Retry-After waits at this many seconds")
    parser.add_argument("--connect-timeout", type=float, default=None, help="connect timeout in seconds")
    parser.add_argument("--max-redirects", type=int, default=None, help="maximum redirects per URL")
    parser.add_argument("--no-redirects", action="store_true", help="do not follow redirects")
    parser.add_argument("--max-queue", type=int, default=None, help="maximum queued URLs")
    parser.add_argument("--max-sitemaps", type=int, default=None, help="maximum sitemaps to fetch")
    parser.add_argument("--max-sitemap-urls", type=int, default=None, help="maximum sitemap URLs to read")
    parser.add_argument("--allow-content-type", action="append", default=[], metavar="MIME", help="allowed response MIME type (repeatable; replaces defaults)")
    parser.add_argument("--ignore-nofollow", action="store_true", help="follow links even when nofollow is set")
    parser.add_argument("--pacing-ramp-start", type=float, default=None, help="ramp starting fraction of concurrency/rate")
    parser.add_argument("--dry-run", action="store_true", help="print the resolved config and exit")
    parser.add_argument("--no-text", action="store_true", help="do not extract page text")
    parser.add_argument("--no-dedup", action="store_true", help="disable content deduplication")
    parser.add_argument("--near-dup", action="store_true", help="enable SimHash near-duplicate detection")
    parser.add_argument("--store-html", metavar="DIR", default=None, help="save raw HTML bodies to DIR")
    parser.add_argument("--resume", action="store_true", help="resume a crawl (restores checkpoint state, skips output URLs)")
    parser.add_argument("--impersonate", default=None, help="curl_cffi browser fingerprint (e.g. chrome)")
    parser.add_argument("--quiet", "-q", action="store_true", help="no live display")
    parser.add_argument("--json", dest="json_summary", action="store_true", help="print a JSON summary at the end")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")


def load_config_file(path: str) -> dict[str, Any]:
    """Load a JSON or TOML config file into a plain dict."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise SystemExit(f"error: cannot read config file: {exc}")
    text = raw.decode("utf-8", errors="replace")
    if path.lower().endswith(".toml"):
        try:
            import tomllib

            data = tomllib.loads(text)
        except Exception as exc:  # noqa: BLE001
            raise SystemExit(f"error: invalid TOML config: {exc}")
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"error: invalid JSON config: {exc}")
    if not isinstance(data, dict):
        raise SystemExit("error: config file must contain an object/table")
    if isinstance(data.get("config"), dict):
        data = data["config"]
    return data


def _parse_set_value(raw: str) -> Any:
    text = raw.strip()
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    if text.lower() in ("null", "none"):
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return text


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        return [s.strip() for s in value.replace(",", "\n").splitlines() if s.strip()]
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def config_from_args(args: argparse.Namespace) -> CrawlConfig:
    file_data: dict[str, Any] = load_config_file(args.config) if getattr(args, "config", None) else {}
    set_overrides: dict[str, Any] = {}
    for item in getattr(args, "set", []) or []:
        if "=" not in item:
            raise SystemExit(f"error: --set expects KEY=VALUE, got {item!r}")
        key, raw_value = item.split("=", 1)
        key = key.strip()
        if key not in CrawlConfig.__dataclass_fields__:
            raise SystemExit(f"error: unknown config key in --set: {key!r}")
        set_overrides[key] = _parse_set_value(raw_value)
    mode = args.mode or set_overrides.get("mode") or file_data.get("mode") or "auto"
    if not isinstance(mode, str) or mode not in ("auto", "manual", "ids"):
        raise SystemExit(f"error: unknown mode: {mode!r}")
    defaults = defaults_for_mode(mode)
    seeds = list(args.urls or [])
    if args.seed_file:
        try:
            with open(args.seed_file, "r", encoding="utf-8") as fh:
                seeds.extend(
                    line.strip()
                    for line in fh
                    if line.strip() and not line.strip().startswith("#")
                )
        except OSError as exc:
            raise SystemExit(f"error: cannot read seed file: {exc}")
    if not seeds and not sys.stdin.isatty():
        try:
            seeds.extend(line.strip() for line in sys.stdin if line.strip() and not line.strip().startswith("#"))
        except OSError:
            pass
    if not seeds and isinstance(file_data.get("seeds"), list):
        seeds = list(file_data["seeds"])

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
            raise SystemExit(f"error: cannot read proxy file: {exc}")
    if not proxies and isinstance(file_data.get("proxies"), list):
        proxies = list(file_data["proxies"])

    def choose(name: str, arg_value: Any, fallback: Any = None) -> Any:
        if arg_value is not None:
            return arg_value
        if name in file_data:
            return file_data[name]
        if name in defaults:
            return defaults[name]
        return fallback

    def flag(name: str, arg_value: bool, default: Any = False) -> Any:
        if arg_value:
            return True
        if name in file_data:
            return file_data[name]
        return default

    data: dict[str, Any] = {
        "seeds": seeds,
        "mode": mode,
        "max_pages": choose("max_pages", args.max_pages),
        "max_depth": choose("max_depth", args.depth),
        "concurrency": choose("concurrency", args.concurrency),
        "per_host_concurrency": choose("per_host_concurrency", args.per_host),
        "delay": choose("delay", args.delay),
        "adaptive": choose("adaptive", args.adaptive),
        "timeout": choose("timeout", args.timeout),
        "max_retries": choose("max_retries", args.retries),
        "max_body_bytes": choose("max_body_bytes", args.max_body, 2 * 1024 * 1024),
        "respect_robots": False if args.no_robots else file_data.get("respect_robots", True),
        "discover_sitemaps": (
            True
            if args.sitemaps
            else (
                False
                if args.no_sitemaps
                else (file_data.get("discover_sitemaps", True) if mode == "auto" else file_data.get("discover_sitemaps", False))
            )
        ),
        "same_domain": False if args.any_domain else file_data.get("same_domain", True),
        "allowed_domains": list(dict.fromkeys(_as_list(file_data.get("allowed_domains")) + list(args.allow_domain or []))),
        "include_patterns": args.include or file_data.get("include_patterns", []),
        "exclude_patterns": args.exclude or file_data.get("exclude_patterns", []),
        "user_agent": choose("user_agent", args.user_agent, "CrawlingKitty/1.0 (+local research crawler)"),
        "extract_text": False if args.no_text else file_data.get("extract_text", True),
        "dedup_content": False if args.no_dedup else file_data.get("dedup_content", bool(defaults.get("dedup_content"))),
        "near_dup": True if args.near_dup else file_data.get("near_dup", bool(defaults.get("near_dup"))),
        "store_html": choose("store_html", args.store_html),
        "output_format": args.format or set_overrides.get("output_format") or file_data.get("output_format") or "jsonl",
        "resume": True if args.resume else file_data.get("resume", False),
        "impersonate": choose("impersonate", args.impersonate),
        "proxies": proxies,
        "headers": _as_list(file_data.get("headers")) + list(args.header or []),
        "cookie": choose("cookie", args.cookie, ""),
        "cookie_file": choose("cookie_file", args.cookie_file),
        "send_referer": False if args.no_referer else file_data.get("send_referer", True),
        "stealth_randomize": choose("stealth_randomize", args.stealth_randomize),
        "stealth_accept_language": choose("stealth_accept_language", args.stealth_accept_language),
        "stealth_dnt": flag("stealth_dnt", args.stealth_dnt),
        "stealth_sec_gpc": flag("stealth_sec_gpc", args.stealth_sec_gpc),
        "proxy_strategy": choose("proxy_strategy", args.proxy_strategy, "sticky"),
        "proxy_sticky_ttl": choose("proxy_sticky_ttl", args.proxy_sticky_ttl, 600.0),
        "proxy_sticky_max_requests": choose("proxy_sticky_max_requests", args.proxy_sticky_max_requests, 50),
        "proxy_failure_threshold": choose("proxy_failure_threshold", args.proxy_failure_threshold, 3),
        "proxy_cooldown": choose("proxy_cooldown", args.proxy_cooldown, 30.0),
        "proxy_max_cooldown": choose("proxy_max_cooldown", args.proxy_max_cooldown, 600.0),
        "pacing_rate": choose("pacing_rate", args.pacing_rate, 0.0),
        "pacing_burst": choose("pacing_burst", args.pacing_burst, 2.0),
        "pacing_jitter": choose("pacing_jitter", args.pacing_jitter, 0.25),
        "pacing_jitter_mode": choose("pacing_jitter_mode", args.pacing_jitter_mode, "uniform"),
        "pacing_ramp_seconds": choose("pacing_ramp_seconds", args.pacing_ramp_seconds, 0.0),
        "pacing_ramp_curve": choose("pacing_ramp_curve", args.pacing_ramp_curve, "linear"),
        "max_rpm": choose("max_rpm", args.max_rpm, 0.0),
        "max_rpm_host": choose("max_rpm_host", args.max_rpm_host, 0.0),
        "host_rules": args.host_rule or file_data.get("host_rules", []),
        "detect_blocks": False if args.no_detect_blocks else file_data.get("detect_blocks", True),
        "soft_404": False if args.no_soft_404 else file_data.get("soft_404", True),
        "session_realism": False if args.no_session_realism else file_data.get("session_realism", True),
        "conditional_requests": False if args.no_conditional else file_data.get("conditional_requests", True),
        "session_max_uses": choose("session_max_uses", args.session_max_uses, 50),
        "rotate_on_block": False if args.no_rotate_on_block else file_data.get("rotate_on_block", True),
        "warmup": flag("warmup", args.warmup),
        "extract": _as_list(file_data.get("extract")) + list(args.extract or []),
        "extract_file": choose("extract_file", args.extract_file),
        "jsonld": False if args.no_jsonld else file_data.get("jsonld", True),
        "js_crawl": flag("js_crawl", args.js_crawl),
        "js_max_bytes": choose("js_max_bytes", args.js_max_bytes, 512 * 1024),
        "assets": flag("assets", args.assets),
        "max_url_length": choose("max_url_length", args.max_url_length, 2048),
        "max_path_segments": choose("max_path_segments", args.max_path_segments, 20),
        "max_query_params": choose("max_query_params", args.max_query_params, 50),
        "trap_filter": False if args.no_trap_filter else file_data.get("trap_filter", True),
        "filter_similar": flag("filter_similar", args.filter_similar),
        "filter_similar_threshold": choose("filter_similar_threshold", args.filter_similar_threshold, 10),
        "ignore_query_params": flag("ignore_query_params", args.ignore_query_params),
        "max_duration": choose("max_duration", args.max_duration, 0.0),
        "max_pages_per_domain": choose("max_pages_per_domain", args.max_pages_per_domain, 0),
        "stale_pages": choose("stale_pages", args.stale_pages, 0),
        "max_bytes": choose("max_bytes", args.max_bytes, 0),
        "max_errors": choose("max_errors", args.max_errors, 0),
        "strategy": choose("strategy", args.strategy, "bfs"),
        "sitemap_only": flag("sitemap_only", args.sitemap_only),
        "sitemap_since": choose("sitemap_since", args.sitemap_since),
        "sitemap_priority": False if args.no_sitemap_priority else file_data.get("sitemap_priority", True),
        "robots_403_allow": flag("robots_403_allow", args.robots_403_allow),
        "max_crawl_delay": choose("max_crawl_delay", args.max_crawl_delay, 0.0),
        "robots_agents": list(dict.fromkeys(_as_list(file_data.get("robots_agents")) + list(args.robots_agent or []))),
        "cache_dir": choose("cache_dir", args.cache_dir),
        "cache_ttl": choose("cache_ttl", args.cache_ttl, 3600.0),
        "state_file": choose("state_file", args.state),
        "checkpoint_interval": choose("checkpoint_interval", args.checkpoint_interval, 5.0),
        "recheck": flag("recheck", args.recheck),
        "warc": choose("warc", args.warc),
        "cdx": choose("cdx", args.cdx),
        "warc_max_size": choose("warc_max_size", args.warc_max_size, 0),
        "rejected_log": choose("rejected_log", args.rejected_log),
        "report": choose("report", args.report),
        "render": choose("render", args.render, "never"),
        "render_budget_ms": choose("render_budget_ms", args.render_budget_ms, 5000),
        "render_timeout": choose("render_timeout", args.render_timeout, 15.0),
        "chrome_path": choose("chrome_path", args.chrome_path),
        "render_block_images": False if args.no_render_images else file_data.get("render_block_images", True),
        "output_mode": choose("output_mode", args.output_mode, "overwrite"),
        "fields": [f.strip() for f in args.fields.split(",") if f.strip()] if args.fields else file_data.get("fields", []),
        "main_content": flag("main_content", args.main_content),
        "markdown": flag("markdown", args.markdown),
        "feeds": flag("feeds", args.feeds),
        "lang_filter": _as_list(file_data.get("lang_filter")) + list(args.lang_filter or []),
        "content_include": choose("content_include", args.content_include, ""),
        "content_exclude": choose("content_exclude", args.content_exclude, ""),
        "min_words": choose("min_words", args.min_words, 0),
        "max_words": choose("max_words", args.max_words, 0),
        "allow_private": flag("allow_private", args.allow_private),
        "block_private": flag("block_private", args.block_private),
        "screenshots": choose("screenshots", args.screenshots),
        "screenshot_width": choose("screenshot_width", args.screenshot_width, 1280),
        "screenshot_height": choose("screenshot_height", args.screenshot_height, 900),
        "screenshot_format": choose("screenshot_format", args.screenshot_format, "png"),
        "edges": choose("edges", args.edges),
        "report_html": choose("report_html", args.report_html),
        "retry_status": (
            [int(x) for x in args.retry_status.replace(",", " ").split() if x.strip()]
            if args.retry_status
            else file_data.get("retry_status", [408, 425, 429, 500, 502, 503, 504, 522, 524])
        ),
        "backoff_base": choose("backoff_base", args.backoff_base, 0.5),
        "backoff_cap": choose("backoff_cap", args.backoff_cap, 30.0),
        "backoff_mode": choose("backoff_mode", args.backoff_mode, "full"),
        "max_retry_after": choose("max_retry_after", args.max_retry_after, 60.0),
        "connect_timeout": choose("connect_timeout", args.connect_timeout, 5.0),
        "max_redirects": choose("max_redirects", args.max_redirects, 5),
        "follow_redirects": False if args.no_redirects else file_data.get("follow_redirects", True),
        "max_queue": choose("max_queue", args.max_queue, 200_000),
        "max_sitemaps": choose("max_sitemaps", args.max_sitemaps, 50),
        "max_sitemap_urls": choose("max_sitemap_urls", args.max_sitemap_urls, 50_000),
        "allowed_content_types": args.allow_content_type or file_data.get("allowed_content_types", list(DEFAULT_CONTENT_TYPES)),
        "respect_nofollow": False if args.ignore_nofollow else file_data.get("respect_nofollow", True),
        "pacing_ramp_start_fraction": choose("pacing_ramp_start_fraction", args.pacing_ramp_start, 0.25),
    }
    if mode == "ids":
        data.update(
            {
                "url_template": args.url_template or file_data.get("url_template", ""),
                "id_type": choose("id_type", args.id_type),
                "id_length": choose("id_length", args.id_length),
                "id_count": choose("id_count", args.id_count),
                "id_case": choose("id_case", args.id_case),
                "success_string": args.success_string or file_data.get("success_string", ""),
                "success_regex": args.success_regex or file_data.get("success_regex", ""),
                "fail_string": args.fail_string or file_data.get("fail_string", ""),
                "fail_regex": args.fail_regex or file_data.get("fail_regex", ""),
                "id_match_errors": flag("id_match_errors", args.id_match_errors),
            }
        )
        pass
    if mode == "manual" and args.no_sitemaps:
        data["discover_sitemaps"] = False
    if args.output:
        data["output"] = args.output
    elif "output" in file_data:
        data["output"] = file_data["output"]

    for key, value in set_overrides.items():
        data[key] = value

    if mode == "ids" and args.max_pages is None and "max_pages" not in file_data and "max_pages" not in set_overrides:
        data["max_pages"] = data.get("id_count", 100)
    if not data.get("output"):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        data["output"] = f"crawl-{stamp}.{data.get('output_format', 'jsonl')}"

    return CrawlConfig.from_dict(data)


def _render_live(engine: CrawlEngine, console: Console) -> Panel:
    stats = engine.snapshot_stats()
    grid = Table.grid(expand=True)
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)
    grid.add_row(
        f"[bold]State[/] {stats.get('state', '?')}",
        f"[bold]Pages[/] {stats['pages_fetched']}",
        f"[bold]OK[/] {stats['pages_ok']}",
        f"[bold]Failed[/] {stats['pages_failed']}",
    )
    grid.add_row(
        f"[bold]Queue[/] {stats.get('frontier', {}).get('queued', 0)}",
        f"[bold]In-flight[/] {stats['in_flight']}",
        f"[bold]Pages/s[/] {stats['pages_per_sec']:.1f}",
        f"[bold]Bytes[/] {_human_bytes(stats['bytes_downloaded'])}",
    )
    grid.add_row(
        f"[bold]Skipped[/] {stats['pages_skipped']}",
        f"[bold]Duplicates[/] {stats['duplicates']}",
        f"[bold]Hits[/] {stats['hits']}" if engine.config.mode == "ids" else f"[bold]Links[/] {stats['links_enqueued']}",
        f"[bold]Elapsed[/] {stats['elapsed']:.1f}s",
    )

    status_bits = " ".join(f"{k}:{v}" for k, v in sorted(stats.get("status_counts", {}).items()))
    lines = [grid, Text(f"Status: {status_bits or '-'}", style="dim")]

    recent = list(reversed(engine.results[-8:]))
    if recent:
        table = Table(show_header=True, header_style="bold", box=None, pad_edge=False, expand=True)
        table.add_column("Status", width=6)
        table.add_column("URL", overflow="ellipsis", no_wrap=True, ratio=1)
        table.add_column("Title", overflow="ellipsis", no_wrap=True, ratio=1)
        table.add_column("ms", width=7, justify="right")
        for rec in recent:
            status = rec.get("error") or rec.get("status") or "-"
            table.add_row(str(status), rec.get("url", ""), rec.get("title", ""), f"{rec.get('elapsed_ms', 0):.0f}")
        lines.append(table)
    return Panel("\n".join(str(x) for x in lines), title="CrawlingKitty", border_style="cyan")


def print_summary(engine: CrawlEngine, console: Console) -> None:
    stats = engine.snapshot_stats()
    table = Table(title="Crawl summary", show_header=False, box=None)
    table.add_column("key", style="bold")
    table.add_column("value")
    table.add_row("State", str(stats.get("state")))
    if stats.get("stop_reason"):
        table.add_row("Stop reason", str(stats["stop_reason"]))
    table.add_row("Pages fetched", str(stats["pages_fetched"]))
    table.add_row("OK / failed / skipped", f"{stats['pages_ok']} / {stats['pages_failed']} / {stats['pages_skipped']}")
    table.add_row("Duplicates", str(stats["duplicates"]))
    if engine.config.mode == "ids":
        table.add_row("Hits", str(stats["hits"]))
        if stats.get("hits_output"):
            table.add_row("Hits log", str(stats["hits_output"]))
    table.add_row("Links found / enqueued", f"{stats['links_found']} / {stats['links_enqueued']}")
    table.add_row("Bytes downloaded", _human_bytes(stats["bytes_downloaded"]))
    table.add_row("Elapsed", f"{stats['elapsed']:.2f}s ({stats['pages_per_sec']:.1f} pages/s)")
    table.add_row("Latency p50 / p95", f"{stats.get('latency_p50_ms', 0):.0f} ms / {stats.get('latency_p95_ms', 0):.0f} ms")
    extras = []
    for key, label in (
        ("retries", "retries"),
        ("blocked", "blocked"),
        ("soft_404", "soft-404"),
        ("not_modified", "not-modified"),
        ("cached", "cached"),
        ("rendered", "rendered"),
        ("truncated", "truncated"),
        ("filtered_content", "filtered-content"),
        ("feeds_parsed", "feeds"),
        ("feed_entries", "feed-entries"),
        ("screenshots", "screenshots"),
        ("edges_written", "edges"),
        ("changed_pages", "changed"),
    ):
        if stats.get(key):
            extras.append(f"{label}={stats[key]}")
    if extras:
        table.add_row("Signals", ", ".join(extras))
    table.add_row("Status counts", ", ".join(f"{k}={v}" for k, v in sorted(stats.get("status_counts", {}).items())) or "-")
    if stats.get("errors"):
        table.add_row("Errors", ", ".join(f"{k}={v}" for k, v in sorted(stats["errors"].items())))
    if engine.config.output:
        table.add_row("Output", f"{engine.config.output} ({engine.config.output_format})")
    if stats.get("state_file"):
        table.add_row("Checkpoint", str(stats["state_file"]))
    if stats.get("warc"):
        table.add_row("WARC", str(stats["warc"]))
    if stats.get("cdx"):
        table.add_row("CDX", str(stats["cdx"]))
    console.print(table)


async def _run_engine(engine: CrawlEngine, args: argparse.Namespace, console: Console) -> int:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, engine.stop)
        except (NotImplementedError, RuntimeError):
            pass

    live: Live | None = None
    stop_display = asyncio.Event()

    async def display_loop() -> None:
        while not stop_display.is_set():
            if live is not None:
                live.update(_render_live(engine, console))
            await asyncio.sleep(0.25)

    if not args.quiet and not args.json_summary:
        live = Live(_render_live(engine, console), console=console, refresh_per_second=4, transient=False)
        live.start()
        display_task = asyncio.create_task(display_loop())
    else:
        display_task = None

    try:
        await engine.run()
    finally:
        stop_display.set()
        if display_task is not None:
            await display_task
        if live is not None:
            live.stop()

    if args.json_summary:
        summary = engine.snapshot_stats()
        summary["output"] = engine.config.output
        summary["mode"] = engine.config.mode
        summary["seeds"] = engine.config.seeds
        print(json.dumps(summary, indent=2, default=str))
    else:
        print_summary(engine, console)
    return 0 if engine.state in ("finished", "stopped") else 1


def run_cli(args: argparse.Namespace) -> int:
    console = Console(no_color=args.no_color, stderr=False)
    try:
        config = config_from_args(args)
    except (ValueError, TypeError) as exc:
        console.print(f"[red]error:[/] {exc}")
        return 2
    problems = config.validate()
    if problems:
        for problem in problems:
            console.print(f"[red]error:[/] {problem}")
        return 2
    if getattr(args, "dry_run", False):
        print(json.dumps(config.public_dict(), indent=2, default=str))
        return 0
    engine = CrawlEngine(config)
    try:
        return asyncio.run(_run_engine(engine, args, console))
    except KeyboardInterrupt:
        engine.stop()
        return 130
