"""Crawl engine: dispatcher, workers, parsing, dedup, stats and events."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import queue
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .config import CrawlConfig
from .dedup import ContentDeduper
from .extract import extract_fields, parse_extract_specs
from .feeds import COMMON_FEED_PATHS, FeedResult, is_feed, parse_feed
from .fetcher import Fetcher, FetchResult, parse_retry_after
from .frontier import Frontier, seed_scope
from .idmode import MatchRules, build_url, compile_rules, generate_ids, hits_output_path
from .parser import decode_body, detect_charset, extract_js_endpoints, parse_html
from .render import capture_screenshot, find_chrome, is_js_shell, render_url
from .report_html import write_html_report
from .robots import RobotsCache
from .sitemaps import discover_sitemaps
from .state import StateStore
from .stealth_detection_response import DetectionGuard, DetectionPolicy, apply_to_limiter, detect_block
from .storage import ResultWriter, load_resume_urls, load_resume_validators
from .urls import host_of, normalize_url, url_origin
from .warc import WarcWriter, sha1_digest

MAX_TEXT_CHARS = 50_000
MAX_IN_MEMORY_RESULTS = 5_000
MAX_LOGS = 300
MAX_LATENCIES = 2_000
HEADER_KEEP = ("server", "last-modified", "etag", "content-language", "x-robots-tag", "content-type", "content-length")
JS_MIMES = ("application/javascript", "text/javascript", "application/x-javascript")
JS_EXTS = (".js", ".mjs")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _detect_mime(body: bytes, declared: str) -> str:
    head = (body or b"")[:512]
    if head.startswith(b"%PDF"):
        return "application/pdf"
    if head.startswith(b"\x1f\x8b"):
        return "application/gzip"
    if head.startswith(b"\x89PNG"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"GIF8"):
        return "image/gif"
    if head.startswith(b"PK\x03\x04"):
        return "application/zip"
    stripped = head.lstrip()
    if stripped[:1] in (b"{", b"["):
        return "application/json"
    low = stripped[:64].lower()
    if low.startswith(b"<!doctype html") or low.startswith(b"<html"):
        return "text/html"
    if low.startswith(b"<?xml"):
        return "application/xml"
    return declared or ""


@dataclass
class CrawlStats:
    pages_fetched: int = 0
    pages_ok: int = 0
    pages_failed: int = 0
    pages_skipped: int = 0
    bytes_downloaded: int = 0
    links_found: int = 0
    links_enqueued: int = 0
    duplicates: int = 0
    hits: int = 0
    in_flight: int = 0
    retries: int = 0
    rate_limited: int = 0
    blocked: int = 0
    soft_404: int = 0
    not_modified: int = 0
    cached: int = 0
    truncated: int = 0
    rendered: int = 0
    js_required: int = 0
    filtered_similar: int = 0
    filtered_content: int = 0
    feeds_parsed: int = 0
    feed_entries: int = 0
    screenshots: int = 0
    edges_written: int = 0
    changed_pages: int = 0
    stop_reason: str = ""
    status_counts: dict[str, int] = field(default_factory=dict)
    errors: dict[str, int] = field(default_factory=dict)
    retry_histogram: dict[str, int] = field(default_factory=dict)
    latencies_ms: list[float] = field(default_factory=list)
    elapsed: float = 0.0
    pages_per_sec: float = 0.0
    bytes_per_sec: float = 0.0

    def record_latency(self, ms: float) -> None:
        try:
            value = float(ms)
        except (TypeError, ValueError):
            return
        if value <= 0:
            return
        self.latencies_ms.append(value)
        if len(self.latencies_ms) > MAX_LATENCIES:
            del self.latencies_ms[:500]

    def percentiles(self) -> tuple[float, float]:
        if not self.latencies_ms:
            return 0.0, 0.0
        values = sorted(self.latencies_ms)
        n = len(values)
        p50 = values[min(n - 1, int(n * 0.50))]
        p95 = values[min(n - 1, int(n * 0.95))]
        return round(p50, 1), round(p95, 1)

    def to_dict(self) -> dict[str, Any]:
        p50, p95 = self.percentiles()
        return {
            "pages_fetched": self.pages_fetched,
            "pages_ok": self.pages_ok,
            "pages_failed": self.pages_failed,
            "pages_skipped": self.pages_skipped,
            "bytes_downloaded": self.bytes_downloaded,
            "links_found": self.links_found,
            "links_enqueued": self.links_enqueued,
            "duplicates": self.duplicates,
            "hits": self.hits,
            "in_flight": self.in_flight,
            "retries": self.retries,
            "rate_limited": self.rate_limited,
            "blocked": self.blocked,
            "soft_404": self.soft_404,
            "not_modified": self.not_modified,
            "cached": self.cached,
            "truncated": self.truncated,
            "rendered": self.rendered,
            "js_required": self.js_required,
            "filtered_similar": self.filtered_similar,
            "filtered_content": self.filtered_content,
            "feeds_parsed": self.feeds_parsed,
            "feed_entries": self.feed_entries,
            "screenshots": self.screenshots,
            "edges_written": self.edges_written,
            "changed_pages": self.changed_pages,
            "stop_reason": self.stop_reason,
            "status_counts": dict(self.status_counts),
            "errors": dict(self.errors),
            "retry_histogram": dict(self.retry_histogram),
            "latency_p50_ms": p50,
            "latency_p95_ms": p95,
            "elapsed": round(self.elapsed, 2),
            "pages_per_sec": round(self.pages_per_sec, 2),
            "bytes_per_sec": round(self.bytes_per_sec, 1),
        }


class CrawlEngine:
    def __init__(self, config: CrawlConfig) -> None:
        self.config = config
        self.state = "idle"  # idle | running | paused | stopping | finished | stopped | error
        self.stats = CrawlStats()
        self.frontier: Frontier | None = None
        self.fetcher: Fetcher | None = None
        self.robots_cache: RobotsCache | None = None
        self.deduper: ContentDeduper | None = None
        self.writer: ResultWriter | None = None
        self.hits_writer: ResultWriter | None = None
        self.hits_output: str | None = None
        self.state_store: StateStore | None = None
        self.warc: WarcWriter | None = None
        self.guard: DetectionGuard | None = None
        self.extract_rules: list[dict[str, Any]] = []
        self._id_by_url: dict[str, str] = {}
        self._id_rules: MatchRules | None = None
        self.results: list[dict[str, Any]] = []
        self._by_url: dict[str, dict[str, Any]] = {}
        self.logs: deque[dict[str, str]] = deque(maxlen=MAX_LOGS)
        self._subscribers: list[queue.Queue] = []
        self._sub_lock = threading.Lock()
        self.on_event: Any = None
        self._stop_requested = False
        self._paused = False
        self._resume_event: asyncio.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._in_flight = 0
        self._inflight_items: dict[str, Any] = {}
        self._started_mono = 0.0
        self._finished_mono = 0.0
        self._last_stats_emit = 0.0
        self._error: str | None = None
        self._run_lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._resumed_pages = 0
        self._resumed_bytes = 0
        self._resumed_failed = 0
        self._last_checkpoint = 0.0
        self._domain_pages: dict[str, int] = {}
        self._stale_pages = 0
        self._render_warned = False
        self._rejected_fh: Any = None
        self._deadline = 0.0
        self._sitemap_only = False
        self._edges_fh: Any = None
        self._screenshot_warned = False
        self._screenshot_chrome: str | None = None
        self._feed_probed_hosts: set[str] = set()
        self._content_include_re: Any = None
        self._content_exclude_re: Any = None
        self._content_include_raw = ""
        self._content_exclude_raw = ""

    # ------------------------------------------------------------------ events
    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=2000)
        with self._sub_lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._sub_lock:
            try:
                self._subscribers.remove(q)
            except ValueError:
                pass

    def _emit(self, kind: str, data: Any) -> None:
        event = {"type": kind, "data": data}
        callback = self.on_event
        if callback is not None:
            try:
                callback(event)
            except Exception:
                pass
        with self._sub_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(event)
                except Exception:
                    pass

    def log(self, level: str, message: str) -> None:
        entry = {"ts": _now_iso(), "level": level, "msg": message}
        with self._state_lock:
            self.logs.append(entry)
        self._emit("log", entry)

    def _emit_state(self) -> None:
        self._emit("state", {"state": self.state, "error": self._error})

    def _emit_stats(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_stats_emit < 0.2:
            return
        self._last_stats_emit = now
        if self._started_mono:
            end = self._finished_mono or now
            self.stats.elapsed = max(0.0, end - self._started_mono)
            if self.stats.elapsed > 0:
                self.stats.pages_per_sec = self.stats.pages_fetched / self.stats.elapsed
                self.stats.bytes_per_sec = self.stats.bytes_downloaded / self.stats.elapsed
        self._emit("stats", self.snapshot_stats())

    def snapshot_stats(self) -> dict[str, Any]:
        data = self.stats.to_dict()
        data["state"] = self.state
        if self.frontier is not None:
            data["frontier"] = self.frontier.snapshot()
            remaining = self.frontier.total + self._in_flight
            if self.stats.pages_per_sec > 0:
                data["eta_seconds"] = round(remaining / self.stats.pages_per_sec, 1)
        if self.fetcher is not None:
            data["hosts"] = self.fetcher.limiter.snapshot()
            data["requests"] = self.fetcher.requests
            data["retries"] = self.fetcher.retries
            if self.fetcher.proxy_pool is not None:
                data["proxies"] = self.fetcher.proxy_pool.snapshot()
                data["proxy_strategy"] = self.fetcher.proxy_pool.strategy
                data["sticky_hosts"] = self.fetcher.proxy_pool.host_bindings()
            if self.fetcher.cache is not None:
                data["cache"] = self.fetcher.cache.stats()
        if self.guard is not None:
            data["blocks"] = self.guard.snapshot()
        if self.hits_output:
            data["hits_output"] = self.hits_output
        if self.config.state_file or (self.config.resume and self.config.output):
            data["state_file"] = self.config.state_file or (self.config.output + ".state.db")
        if self.config.warc:
            data["warc"] = self.config.warc
        if self.config.cdx:
            data["cdx"] = self.config.cdx
        data["domain_pages"] = dict(self._domain_pages)
        data["stale_pages"] = self._stale_pages
        if self.config.mode == "ids":
            data["id_by_url"] = dict(self._id_by_url)
        return data

    # ------------------------------------------------------------- lifecycle
    def start(self) -> None:
        """Start the crawl in a background thread (used by the GUI)."""
        with self._run_lock:
            if self.state in ("running", "paused", "stopping"):
                raise RuntimeError("crawl already running")
            self._reset()
            self._thread = threading.Thread(target=self._thread_main, name="crawl-engine", daemon=True)
            self._thread.start()

    def _thread_main(self) -> None:
        try:
            asyncio.run(self.run())
        except Exception as exc:  # noqa: BLE001
            self._error = f"{type(exc).__name__}: {exc}"
            self.state = "error"
            self.log("error", f"engine crashed: {self._error}")
            self._emit_state()

    def _reset(self) -> None:
        self.state = "idle"
        self.stats = CrawlStats()
        self.results = []
        self._by_url = {}
        self._id_by_url = {}
        self._id_rules = None
        self.hits_writer = None
        self.hits_output = None
        self.logs.clear()
        self._stop_requested = False
        self._paused = False
        self._error = None
        self._tasks = set()
        self._in_flight = 0
        self._inflight_items = {}
        self._started_mono = 0.0
        self._finished_mono = 0.0
        self._last_stats_emit = 0.0
        self._resumed_pages = 0
        self._resumed_bytes = 0
        self._resumed_failed = 0
        self._last_checkpoint = 0.0
        self._domain_pages = {}
        self._stale_pages = 0
        self._render_warned = False
        self._deadline = 0.0
        self._sitemap_only = False
        self._feed_probed_hosts = set()
        self._screenshot_warned = False
        self._screenshot_chrome = None
        self._content_include_re = None
        self._content_exclude_re = None
        self._content_include_raw = ""
        self._content_exclude_raw = ""

    def stop(self) -> None:
        self._stop_requested = True
        self._paused = False
        loop = self._loop
        if loop is not None and loop.is_running():
            try:
                loop.call_soon_threadsafe(self._cancel_tasks)
            except RuntimeError:
                pass

    def _cancel_tasks(self) -> None:
        if self._resume_event is not None:
            self._resume_event.set()
        for task in list(self._tasks):
            task.cancel()

    def pause(self) -> None:
        if self.state == "running":
            self._paused = True
            self.state = "paused"
            self._emit_state()
            self.log("info", "crawl paused")
            self._checkpoint()

    def resume(self) -> None:
        if self.state == "paused":
            self._paused = False
            self.state = "running"
            loop = self._loop
            if loop is not None and self._resume_event is not None:
                try:
                    loop.call_soon_threadsafe(self._resume_event.set)
                except RuntimeError:
                    pass
            self._emit_state()
            self.log("info", "crawl resumed")

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    # --------------------------------------------------------------- helpers
    async def _fetch_robots(self, url: str, max_bytes: int) -> tuple[int | None, bytes]:
        assert self.fetcher is not None
        res = await self.fetcher.fetch(url, max_bytes=max_bytes, gate=False, bypass_limiter=True)
        return res.status, res.body

    async def _fetch_sitemap(self, url: str, max_bytes: int) -> tuple[int | None, bytes]:
        assert self.fetcher is not None
        res = await self.fetcher.fetch(url, max_bytes=max_bytes, gate=False, bypass_limiter=True)
        return res.status, res.body

    async def _check_robots(self, url: str) -> bool:
        if not self.config.respect_robots or self.robots_cache is None:
            return True
        origin = url_origin(url)
        rules = await self.robots_cache.get(origin)
        if rules.crawl_delay:
            assert self.fetcher is not None
            host = host_of(url)
            st = self.fetcher.limiter.hosts.get(host)
            current = st.delay if st is not None else self.config.delay
            self.fetcher.limiter.set_delay(host, max(current, rules.crawl_delay))
        return rules.can_fetch(url)

    def _allowed_mimes(self) -> list[str]:
        allowed = list(self.config.allowed_content_types)
        if self.config.js_crawl:
            for mime in JS_MIMES:
                if mime not in allowed:
                    allowed.append(mime)
        if self.config.feeds:
            from .feeds import FEED_MIMES

            for mime in FEED_MIMES:
                if mime not in allowed:
                    allowed.append(mime)
        return allowed

    def _on_reject(self, url: str, parent: str | None, reason: str, depth: int) -> None:
        if self._rejected_fh is None:
            return
        try:
            self._rejected_fh.write(
                json.dumps({"url": url, "parent": parent, "reason": reason, "depth": depth}, ensure_ascii=False) + "\n"
            )
        except OSError:
            pass

    def _checkpoint(self) -> None:
        if self.state_store is None or self.frontier is None:
            return
        loop = self._loop
        if loop is not None and loop.is_running() and threading.current_thread() is not self._thread:
            try:
                loop.call_soon_threadsafe(self._checkpoint_sync)
            except RuntimeError:
                pass
            return
        self._checkpoint_sync()

    def _checkpoint_sync(self) -> None:
        if self.state_store is None or self.frontier is None:
            return
        with self._state_lock:
            try:
                self.state_store.save_frontier(self.frontier, self._inflight_items.values())
                if self.robots_cache is not None:
                    self.state_store.save_robots(self.robots_cache)
                if self.fetcher is not None:
                    self.state_store.save_hosts(self.fetcher.limiter)
                self.state_store.save_stats(self.snapshot_stats())
                self._last_checkpoint = time.monotonic()
            except Exception as exc:  # noqa: BLE001
                self.log("error", f"checkpoint failed: {exc}")

    def _restore_stats(self, data: dict[str, Any]) -> None:
        if not data:
            return
        for key in (
            "pages_fetched", "pages_ok", "pages_failed", "pages_skipped", "bytes_downloaded",
            "links_found", "links_enqueued", "duplicates", "hits", "retries", "rate_limited",
            "blocked", "soft_404", "not_modified", "cached", "truncated", "rendered",
            "js_required", "filtered_similar", "filtered_content", "feeds_parsed",
            "feed_entries", "screenshots", "edges_written", "changed_pages",
        ):
            if key in data:
                try:
                    setattr(self.stats, key, int(data[key] or 0))
                except (TypeError, ValueError):
                    pass
        for key in ("status_counts", "errors", "retry_histogram"):
            if isinstance(data.get(key), dict):
                setattr(self.stats, key, dict(data[key]))
        if isinstance(data.get("domain_pages"), dict):
            restored_domains: dict[str, int] = {}
            for host, count in data["domain_pages"].items():
                try:
                    restored_domains[str(host)] = int(count or 0)
                except (TypeError, ValueError):
                    continue
            self._domain_pages = restored_domains
        try:
            self._stale_pages = max(0, int(data.get("stale_pages") or 0))
        except (TypeError, ValueError):
            self._stale_pages = 0
        if isinstance(data.get("id_by_url"), dict):
            self._id_by_url = {str(url): str(value) for url, value in data["id_by_url"].items() if value is not None}
        self._resumed_pages = self.stats.pages_fetched
        self._resumed_bytes = self.stats.bytes_downloaded
        self._resumed_failed = self.stats.pages_failed

    # ------------------------------------------------------------------- run
    async def run(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._resume_event = asyncio.Event()
        self._resume_event.set()
        self._started_mono = time.monotonic()
        self.state = "running"
        self._emit_state()
        self.log("info", f"starting crawl in {self.config.mode} mode with {len(self.config.seeds)} seed(s)")

        seeds = [normalize_url(s) for s in self.config.seeds]
        seeds = [s for s in seeds if s]
        if not seeds:
            self._error = "no valid seed URLs"
            self.state = "error"
            self.log("error", self._error)
            self._emit_state()
            return

        try:
            self.extract_rules = parse_extract_specs(self.config.extract, self.config.extract_file)
        except ValueError as exc:
            self._error = str(exc)
            self.state = "error"
            self.log("error", self._error)
            self._emit_state()
            return

        if self.config.mode == "ids":
            try:
                self._id_rules = compile_rules(self.config)
            except ValueError as exc:
                self._error = str(exc)
                self.state = "error"
                self.log("error", self._error)
                self._emit_state()
                return

        if self.config.content_include:
            self._content_include_re = re.compile(self.config.content_include)
            self._content_include_raw = self.config.content_include
        if self.config.content_exclude:
            self._content_exclude_re = re.compile(self.config.content_exclude)
            self._content_exclude_raw = self.config.content_exclude

        if self.config.edges:
            try:
                parent = os.path.dirname(os.path.abspath(self.config.edges))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                self._edges_fh = open(self.config.edges, "w", encoding="utf-8")
                self.log("info", f"link graph edges -> {self.config.edges}")
            except OSError as exc:
                self.log("error", f"cannot open edges file: {exc}")

        if self.config.screenshots:
            self._screenshot_chrome = find_chrome(self.config.chrome_path)
            if self._screenshot_chrome is None:
                self._screenshot_warned = True
                self.log("warn", "screenshots: no Chrome/Chromium found; skipping screenshots")

        seed_hosts, seed_domains = seed_scope(seeds)
        self.frontier = Frontier(self.config, seed_hosts, seed_domains)
        self.fetcher = Fetcher(self.config)
        self.robots_cache = RobotsCache(
            self._fetch_robots,
            self.config.user_agent,
            allow_403=self.config.robots_403_allow,
            max_crawl_delay=self.config.max_crawl_delay or None,
            extra_agents=self.config.robots_agents,
        )
        self.deduper = ContentDeduper(self.config.near_dup)
        self.guard = (
            DetectionGuard(DetectionPolicy(max_retries=self.config.max_retries, block_pause=30.0, challenge_pause=60.0))
            if self.config.detect_blocks
            else None
        )
        self._sitemap_only = bool(self.config.sitemap_only)
        self._deadline = time.monotonic() + self.config.max_duration if self.config.max_duration > 0 else 0.0

        state_path = self.config.state_file
        if state_path is None and self.config.output and self.config.resume:
            state_path = self.config.output + ".state.db"
        if state_path:
            self.state_store = StateStore(state_path)
            if self.config.resume and self.state_store.has_state():
                restored = self.state_store.load_frontier(self.frontier)
                robots_loaded = self.state_store.load_robots(self.robots_cache)
                hosts_loaded = self.state_store.load_hosts(self.fetcher.limiter)
                self._restore_stats(self.state_store.load_stats())
                self.log(
                    "info",
                    f"resume: restored {restored} queued URLs, {len(self.frontier.seen)} seen, "
                    f"{robots_loaded} robots, {hosts_loaded} hosts from {state_path}",
                )
            else:
                self.state_store.reset()
            self._last_checkpoint = time.monotonic()

        resumed_urls: set[str] = set()
        if self.config.resume and self.config.output and self.config.output_format == "jsonl":
            resumed_urls = load_resume_urls(self.config.output)
            for url in resumed_urls:
                self.frontier.mark_seen(url)
            if resumed_urls:
                self.log("info", f"resume: {len(resumed_urls)} URLs already visited")

        if self.config.recheck and self.config.resume:
            validators: dict[str, tuple[str | None, str | None]] = {}
            if self.state_store is not None:
                validators.update(self.state_store.validators())
                for url in self.state_store.history_urls():
                    resumed_urls.add(url)
            if self.config.output:
                for url, pair in load_resume_validators(self.config.output).items():
                    validators.setdefault(url, pair)
                    resumed_urls.add(url)
            self.fetcher.set_validators(validators)
            if validators:
                self.log("info", f"recheck: {len(validators)} URLs have ETag/Last-Modified validators")
            requeued = 0
            for url in sorted(resumed_urls):
                if self.frontier.add(url, 0, None, force=True, revisit=True):
                    requeued += 1
            if requeued:
                self.log("info", f"recheck: re-queued {requeued} previously visited URLs")

        if self.config.output:
            self.writer = ResultWriter(
                self.config.output,
                self.config.output_format,
                self.config.resume,
                mode=self.config.output_mode,
                fields=self.config.fields or None,
            )
            self.writer.open()
            self.log("info", f"writing results to {self.writer.path} ({self.config.output_format})")

        if self.config.rejected_log:
            try:
                parent = os.path.dirname(os.path.abspath(self.config.rejected_log))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                self._rejected_fh = open(self.config.rejected_log, "w", encoding="utf-8")
                self.frontier.on_reject = self._on_reject
            except OSError as exc:
                self.log("error", f"cannot open rejected log: {exc}")

        if self.config.warc or self.config.cdx:
            self.warc = WarcWriter(
                self.config.warc,
                cdx_path=self.config.cdx,
                max_size=self.config.warc_max_size,
                user_agent=self.config.user_agent,
            )
            self.warc.open()
            self.log("info", f"archive output: warc={self.config.warc or '-'} cdx={self.config.cdx or '-'}")

        if self.config.mode == "ids":
            if self.config.resume and self._id_by_url:
                self.log("info", f"ids: resume with {len(self._id_by_url)} known ID mappings")
            else:
                ids = generate_ids(
                    self.config.id_type,
                    self.config.id_length,
                    self.config.id_count,
                    self.config.id_case,
                )
                queued = 0
                for id_value in ids:
                    url = normalize_url(build_url(self.config.url_template, id_value))
                    if not url:
                        continue
                    self._id_by_url[url] = id_value
                    if self.frontier.add(url, 0, None, force=True):
                        queued += 1
                self.log(
                    "info",
                    f"ids: generated {len(ids)} {self.config.id_type} IDs (length {self.config.id_length}, case {self.config.id_case}), {queued} queued for {self.config.url_template}",
                )
            if self.config.output:
                self.hits_output = hits_output_path(self.config.output)
                self.hits_writer = ResultWriter(self.hits_output, "jsonl", self.config.resume)
                self.hits_writer.open()
                self.log("info", f"ids: hits will be logged to {self.hits_output}")
        else:
            for seed in seeds:
                self.frontier.add(seed, 0, None, force=True)
            if self.config.warmup:
                for origin in sorted({url_origin(s) for s in seeds}):
                    self.frontier.add(origin.rstrip("/") + "/", 0, None)

        try:
            if self.config.mode == "auto" and self.config.discover_sitemaps:
                origins = sorted({url_origin(s) for s in seeds})
                if self.config.respect_robots:
                    for origin in origins:
                        await self.robots_cache.get(origin)
                self.log("info", "auto: discovering sitemaps")
                entries = await discover_sitemaps(
                    self._fetch_sitemap,
                    self.robots_cache,
                    origins,
                    max_sitemaps=self.config.max_sitemaps,
                    max_urls=self.config.max_sitemap_urls,
                    since=self.config.sitemap_since,
                    with_meta=True,
                )
                added = 0
                for entry in entries:
                    priority = float(entry.get("priority", 0.0) or 0.0) if self.config.sitemap_priority else 0.0
                    if self.frontier.add(entry["loc"], 0, None, priority=priority):
                        added += 1
                if added:
                    self._stale_pages = 0
                self.log("info", f"auto: {len(entries)} sitemap URLs discovered, {added} queued")

            await self._dispatch()
        except asyncio.CancelledError:
            pass
        except Exception as exc:  # noqa: BLE001
            self._error = f"{type(exc).__name__}: {exc}"
            self.log("error", f"crawl error: {self._error}")
        finally:
            for task in list(self._tasks):
                task.cancel()
            if self._tasks:
                await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()
            self._in_flight = 0
            self.stats.in_flight = 0
            self._checkpoint()
            if self.writer is not None:
                self.writer.close()
            if self.hits_writer is not None:
                self.hits_writer.close()
            if self.warc is not None:
                self.warc.close()
            if self._rejected_fh is not None:
                try:
                    self._rejected_fh.close()
                except OSError:
                    pass
                self._rejected_fh = None
            if self._edges_fh is not None:
                try:
                    self._edges_fh.close()
                except OSError:
                    pass
                self._edges_fh = None
            if self.fetcher is not None:
                await self.fetcher.close()
            if self.state_store is not None:
                self.state_store.close()
                self.state_store = None
            self._finished_mono = time.monotonic()
            if self._error:
                self.state = "error"
            elif self._stop_requested:
                self.state = "stopped"
                if not self.stats.stop_reason:
                    self.stats.stop_reason = "stopped"
            else:
                self.state = "finished"
                if not self.stats.stop_reason:
                    self.stats.stop_reason = "completed"
            if self.config.report:
                try:
                    report = self.build_report()
                    parent = os.path.dirname(os.path.abspath(self.config.report))
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    with open(self.config.report, "w", encoding="utf-8") as fh:
                        json.dump(report, fh, indent=2, default=str)
                except OSError as exc:
                    self.log("error", f"cannot write report: {exc}")
            if self.config.report_html:
                try:
                    parent = os.path.dirname(os.path.abspath(self.config.report_html))
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    write_html_report(
                        self.config.report_html,
                        list(self.results),
                        self.stats.to_dict(),
                        title=f"CrawlingKitty report — {', '.join(self.config.seeds[:3]) or self.config.mode}",
                    )
                    self.log("info", f"html report -> {self.config.report_html}")
                except OSError as exc:
                    self.log("error", f"cannot write html report: {exc}")
            self._emit_stats(force=True)
            self._emit_state()
            summary = (
                f"crawl {self.state}: {self.stats.pages_fetched} pages, {self.stats.pages_ok} ok, "
                f"{self.stats.pages_failed} failed, {self.stats.pages_skipped} skipped"
            )
            if self.stats.stop_reason:
                summary += f" (stop: {self.stats.stop_reason})"
            if self.config.mode == "ids":
                summary += f", {self.stats.hits} hit(s)"
                if self.hits_output:
                    summary += f" -> {self.hits_output}"
            self.log("info", summary)

    async def _dispatch(self) -> None:
        assert self.frontier is not None and self.fetcher is not None
        limiter = self.fetcher.limiter
        while True:
            if self._stop_requested:
                break
            if self._paused:
                self._checkpoint()
                self._resume_event.clear()  # type: ignore[union-attr]
                await self._resume_event.wait()  # type: ignore[union-attr]
                continue
            if self.stats.pages_fetched - self._resumed_pages + self._in_flight >= self.config.max_pages:
                if self._in_flight == 0:
                    self.stats.stop_reason = "max_pages"
                    self.log("info", f"max pages reached ({self.config.max_pages})")
                    break
                await asyncio.sleep(0.005)
                self._emit_stats()
                continue
            if self._deadline and time.monotonic() >= self._deadline:
                if self._in_flight == 0:
                    self.stats.stop_reason = "duration"
                    self.log("info", f"max duration reached ({self.config.max_duration}s)")
                    break
                await asyncio.sleep(0.005)
                self._emit_stats()
                continue
            if self.config.max_bytes and self.stats.bytes_downloaded - self._resumed_bytes >= self.config.max_bytes:
                if self._in_flight == 0:
                    self.stats.stop_reason = "max_bytes"
                    self.log("info", f"byte quota reached ({self.config.max_bytes} bytes)")
                    break
                await asyncio.sleep(0.005)
                self._emit_stats()
                continue
            if self.config.max_errors and self.stats.pages_failed - self._resumed_failed >= self.config.max_errors:
                if self._in_flight == 0:
                    self.stats.stop_reason = "max_errors"
                    self.log("info", f"max errors reached ({self.config.max_errors})")
                    break
                await asyncio.sleep(0.005)
                self._emit_stats()
                continue
            if self.config.stale_pages and self._stale_pages >= self.config.stale_pages:
                self.stats.stop_reason = "stale"
                self.log("info", f"no new links for {self.config.stale_pages} pages; stopping")
                break
            if self.state_store is not None and time.monotonic() - self._last_checkpoint >= self.config.checkpoint_interval:
                self._checkpoint()
            if self.guard is not None:
                for blocked_host in list(self.frontier.host_queues):
                    if self.guard.is_stopped(blocked_host):
                        self.frontier.drop_host(blocked_host, "host_blocked")
            limit = self.fetcher.pacing.concurrency_limit(self.config.concurrency)
            if self._in_flight >= limit:
                await asyncio.sleep(0.005)
                self._emit_stats()
                continue
            item = self.frontier.pop_ready(limiter)
            if item is None:
                if self.frontier.empty() and self._in_flight == 0:
                    break
                await asyncio.sleep(0.01)
                self._emit_stats()
                continue
            host = host_of(item.url)
            if self.config.max_pages_per_domain and self._domain_pages.get(host, 0) >= self.config.max_pages_per_domain:
                self.frontier._reject(item.url, item.parent, "domain_budget", item.depth)
                continue
            if self.guard is not None and self.guard.is_stopped(host):
                self.frontier._reject(item.url, item.parent, "host_blocked", item.depth)
                continue
            await limiter.acquire(host)
            self._in_flight += 1
            self.stats.in_flight = self._in_flight
            self._domain_pages[host] = self._domain_pages.get(host, 0) + 1
            self._inflight_items[item.url] = item
            task = asyncio.create_task(self._process(item))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            self._emit_stats()

    async def _render(self, url: str) -> FetchResult | None:
        rr = await render_url(
            url,
            chrome_path=self.config.chrome_path,
            budget_ms=self.config.render_budget_ms,
            timeout=self.config.render_timeout,
            block_images=self.config.render_block_images,
        )
        if rr.error == "no_browser":
            if not self._render_warned:
                self._render_warned = True
                self.log("warn", "render requested but no Chrome/Chromium found; falling back to HTTP (set --chrome-path or CHROME_PATH)")
            return None
        if rr.error:
            self.log("warn", f"render failed for {url}: {rr.error}")
            return None
        return FetchResult(
            url=url,
            final_url=rr.final_url or url,
            status=rr.status or 200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=rr.html.encode("utf-8", errors="replace"),
            elapsed_ms=rr.elapsed_ms,
            content_type="text/html; charset=utf-8",
            rendered=True,
        )

    async def _process(self, item: Any) -> None:
        assert self.fetcher is not None and self.frontier is not None
        host = host_of(item.url)
        limiter = self.fetcher.limiter
        result: FetchResult | None = None
        record: dict[str, Any]
        released = False
        try:
            rendered: FetchResult | None = None
            if self.config.render == "always" and self.config.mode != "ids":
                if await self.fetcher._private_blocked(item.url):
                    rendered = FetchResult(url=item.url, final_url=item.url, error="private_address")
                elif self.config.respect_robots and not await self._check_robots(item.url):
                    rendered = FetchResult(url=item.url, final_url=item.url, error="robots_disallowed")
                else:
                    rendered = await self._render(item.url)
            if rendered is not None:
                result = rendered
            else:
                result = await self.fetcher.fetch(
                    item.url,
                    check_url=self._check_robots if self.config.respect_robots else None,
                    check_scope=self.frontier.in_scope if self.config.same_domain else None,
                    reserved=True,
                    referrer=item.parent if self.config.send_referer else None,
                    direct=item.parent is None,
                    gate=self.config.mode != "ids",
                )
                if (
                    self.config.render == "auto"
                    and result.ok
                    and not result.cached
                    and "html" in (result.content_type or "").lower()
                ):
                    html = decode_body(result.body, result.content_type)
                    if is_js_shell(html):
                        blocked = await self.fetcher._private_blocked(item.url) or await self.fetcher._private_blocked(
                            result.final_url
                        )
                        if not blocked:
                            rendered = await self._render(item.url)
                            if rendered is not None:
                                result = rendered
            status = result.status if result is not None else None
            elapsed = (result.elapsed_ms / 1000.0) if result is not None else 0.0
            retry_after = parse_retry_after(result.headers.get("retry-after")) if result is not None else None
            await limiter.release(host, status, elapsed, retry_after)
            released = True
            record = await self._handle_result(item, result)
        except asyncio.CancelledError:
            if self.frontier is not None:
                try:
                    self.frontier.add(item.url, item.depth, item.parent, force=True, revisit=True)
                except Exception:
                    pass
                if self._domain_pages.get(host, 0) > 0:
                    self._domain_pages[host] -= 1
            raise
        except Exception as exc:  # noqa: BLE001
            record = self._make_record(item, None, error=f"internal: {type(exc).__name__}: {exc}")
            self._finish_record(record)
        finally:
            self._inflight_items.pop(item.url, None)
            if not released:
                status = result.status if result is not None else None
                elapsed = (result.elapsed_ms / 1000.0) if result is not None else 0.0
                retry_after = parse_retry_after(result.headers.get("retry-after")) if result is not None else None
                await limiter.release(host, status, elapsed, retry_after)
            self._in_flight = max(0, self._in_flight - 1)
            self.stats.in_flight = self._in_flight

    # ------------------------------------------------------------- record path
    def _make_record(self, item: Any, result: FetchResult | None, error: str | None = None) -> dict[str, Any]:
        headers = result.headers if result is not None else {}
        body = result.body if result is not None else b""
        return {
            "url": item.url,
            "final_url": result.final_url if result is not None else item.url,
            "status": result.status if result is not None else None,
            "content_type": result.content_type if result is not None else "",
            "mime_detected": _detect_mime(body, (result.content_type if result is not None else "").split(";", 1)[0].strip().lower()),
            "charset": detect_charset(result.content_type if result is not None else "", body) or "",
            "title": "",
            "meta_description": "",
            "lang": "",
            "depth": item.depth,
            "parent": item.parent,
            "fetched_at": _now_iso(),
            "elapsed_ms": round(result.elapsed_ms, 1) if result is not None else 0.0,
            "size_bytes": len(body) if result is not None else 0,
            "word_count": 0,
            "content_hash": "",
            "content_digest": sha1_digest(body) if body else "",
            "simhash": 0,
            "duplicate_of": None,
            "noindex": False,
            "nofollow": False,
            "canonical": None,
            "links_count": 0,
            "links": [],
            "text_excerpt": "",
            "text": "",
            "error": error,
            "redirect_chain": list(result.redirect_chain) if result is not None else [],
            "headers": {k: headers[k] for k in HEADER_KEEP if k in headers},
            "truncated": bool(result.truncated) if result is not None else False,
            "cached": bool(result.cached) if result is not None else False,
            "not_modified": bool(result.not_modified) if result is not None else False,
            "soft_404": False,
            "bot_block": None,
            "rendered": bool(result.rendered) if result is not None else False,
            "js_required": False,
            "retries": int(result.retries) if result is not None else 0,
            "json_keys": [],
            "jsonld": [],
            "extracted": {},
            "content_text": "",
            "content_markdown": "",
            "feed_links": [],
            "feed_entries": 0,
            "screenshot": None,
            "changed": None,
            "previous_digest": None,
            "skip_reason": None,
        }

    def _evaluate_id(self, status: int | None, text: str, *, allow_http_error: bool = False) -> tuple[bool, str]:
        rules = self._id_rules or MatchRules()
        text = text or ""
        if rules.fail_string and rules.fail_string in text:
            return False, "fail_string"
        if rules.fail_regex is not None and rules.fail_regex.search(text):
            return False, "fail_regex"
        if status is None or not (200 <= status < 400):
            if allow_http_error and rules.has_success:
                if rules.success_string and rules.success_string in text:
                    return True, "success_string"
                if rules.success_regex is not None and rules.success_regex.search(text):
                    return True, "success_regex"
            return False, "http_error"
        return rules.evaluate(status, text)

    def _register_hit(self, record: dict[str, Any], item: Any, result: FetchResult, reason: str) -> None:
        self.stats.hits += 1
        self.log("hit", f"hit id={record.get('id')} status={result.status} match={reason} url={item.url}")
        if self.hits_writer is not None:
            try:
                self.hits_writer.write(record)
            except OSError as exc:
                self.log("error", f"failed to write hit: {exc}")

    def _content_filter_reason(self, record: dict[str, Any]) -> str | None:
        cfg = self.config
        if cfg.lang_filter:
            lang = (record.get("lang") or "").strip().lower()
            if lang and not any(lang == want or lang.startswith(want + "-") for want in cfg.lang_filter):
                return "lang"
        words = int(record.get("word_count") or 0)
        if cfg.extract_text or cfg.main_content:
            if cfg.min_words and words < cfg.min_words:
                return "min_words"
            if cfg.max_words and words > cfg.max_words:
                return "max_words"
        if self._content_include_re is not None or self._content_exclude_re is not None:
            haystack = "\n".join(
                str(record.get(key) or "")
                for key in ("title", "meta_description", "text", "content_text", "text_excerpt")
            )
            if self._content_include_re is not None and not self._content_include_re.search(haystack):
                return "content_include"
            if self._content_exclude_re is not None and self._content_exclude_re.search(haystack):
                return "content_exclude"
        return None

    def _write_edges(self, source: str, links: list[str]) -> None:
        if self._edges_fh is None:
            return
        try:
            for link in links:
                self._edges_fh.write(json.dumps({"from": source, "to": link}, ensure_ascii=False) + "\n")
                self.stats.edges_written += 1
        except OSError:
            pass

    def _handle_feed_links(self, record: dict[str, Any], feed_links: list[str], item: Any) -> bool:
        assert self.frontier is not None
        if self._sitemap_only:
            return False
        added = 0
        for link in feed_links:
            if self.frontier.add(link, item.depth + 1, item.url):
                added += 1
                self.stats.links_enqueued += 1
        if added:
            self._stale_pages = 0
            self.log("info", f"feeds: {added} feed link(s) discovered on {item.url}")
        if not feed_links and item.depth == 0:
            host = host_of(item.url)
            if host and host not in self._feed_probed_hosts:
                self._feed_probed_hosts.add(host)
                origin = url_origin(item.url).rstrip("/")
                probed = 0
                for path in COMMON_FEED_PATHS:
                    if self.frontier.add(origin + path, item.depth + 1, item.url):
                        self.stats.links_enqueued += 1
                        probed += 1
                if probed:
                    self._stale_pages = 0
                    added += probed
        return added > 0

    def _handle_feed_document(self, record: dict[str, Any], result: FetchResult, item: Any) -> bool:
        if not self.config.feeds or not is_feed(result.content_type, result.body):
            return False
        feed = parse_feed(result.body, result.content_type, result.final_url)
        record["feed_kind"] = feed.kind
        record["feed_title"] = feed.title
        record["feed_entries"] = len(feed.entries)
        record["feed_items"] = [entry.to_dict() for entry in feed.entries[:100]]
        if feed.title:
            record["title"] = feed.title
        if feed.error:
            record["feed_error"] = feed.error
        excerpt = " ".join(entry.title for entry in feed.entries if entry.title)
        record["text_excerpt"] = excerpt[:600]
        record["word_count"] = len(excerpt.split())
        record["content_hash"] = hashlib.sha1(excerpt.lower().encode("utf-8", errors="ignore")).hexdigest()
        self.stats.feeds_parsed += 1
        self.stats.feed_entries += len(feed.entries)
        filter_reason = None if self.config.mode == "ids" else self._content_filter_reason(record)
        if filter_reason is not None:
            record["skipped"] = True
            record["skip_reason"] = f"content_filter:{filter_reason}"
            self.stats.filtered_content += 1
            return True
        if self.config.mode != "ids" and not self._sitemap_only:
            added = 0
            for entry in feed.entries:
                if entry.link and self.frontier is not None and self.frontier.add(entry.link, item.depth + 1, item.url):
                    added += 1
                    self.stats.links_enqueued += 1
            if added:
                self._stale_pages = 0
                self.log("info", f"feeds: {len(feed.entries)} entries in {item.url}, {added} queued")
        return True

    async def _capture_screenshot(self, record: dict[str, Any], url: str) -> None:
        if self._screenshot_warned or self._screenshot_chrome is None or not self.config.screenshots:
            return
        if self.fetcher is not None and await self.fetcher._private_blocked(url):
            return
        cfg = self.config
        try:
            os.makedirs(cfg.screenshots, exist_ok=True)
            ext = "jpg" if cfg.screenshot_format == "jpeg" else "png"
            name = hashlib.sha1(url.encode("utf-8")).hexdigest()[:16] + "." + ext
            path = os.path.join(cfg.screenshots, name)
            ok, err = await capture_screenshot(
                url,
                path,
                chrome_path=self._screenshot_chrome,
                width=cfg.screenshot_width,
                height=cfg.screenshot_height,
                budget_ms=cfg.render_budget_ms,
                timeout=cfg.render_timeout,
            )
            if ok:
                record["screenshot"] = path
                self.stats.screenshots += 1
            else:
                self.log("warn", f"screenshot failed for {url}: {err}")
        except Exception as exc:  # noqa: BLE001
            self.log("warn", f"screenshot failed for {url}: {exc}")

    async def _handle_result(self, item: Any, result: FetchResult) -> dict[str, Any]:
        assert self.frontier is not None and self.deduper is not None
        ids_mode = self.config.mode == "ids"
        error = result.error
        if error is None and result.status is not None and result.status >= 400:
            error = f"http_{result.status}"
        record = self._make_record(item, result, error=error)
        if ids_mode:
            record["id"] = self._id_by_url.get(item.url)
            record["success"] = False
            record["match"] = None

        signal = result.block if result.block is not None else detect_block(result.status, result.headers, result.body)
        if signal is not None and signal.kind == "auth_wall" and result.status == 407:
            signal = None
        if signal is not None and signal.kind == "soft_404" and not self.config.soft_404:
            signal = None
        if signal is not None and signal.kind == "soft_404" and not result.cached:
            record["soft_404"] = True
            record["block"] = signal.to_dict()
            self.stats.soft_404 += 1
            if error is None:
                record["skipped"] = True
                record["skip_reason"] = "soft_404"
            if ids_mode:
                record["match"] = "soft_404"
            signal = None
        if signal is not None and signal.kind != "none" and not result.cached and self.guard is not None:
            host = host_of(item.url)
            decision = self.guard.observe(
                host,
                signal,
                attempt=result.retries,
                has_proxy=self.fetcher.proxy_pool is not None if self.fetcher is not None else False,
            )
            if self.fetcher is not None:
                apply_to_limiter(self.fetcher.limiter, host, decision)
                st = self.fetcher.limiter.hosts.get(host)
                if st is not None and st.delay > self.fetcher.limiter.base_delay:
                    self.fetcher.pacing.set_min_delay(host, st.delay)
            if signal.is_block:
                record["bot_block"] = signal.kind
                record["bot_block_provider"] = signal.provider
                record["block"] = signal.to_dict()
                self.stats.blocked += 1
                if signal.kind == "rate_limit":
                    self.stats.rate_limited += 1
                error = signal.error_code or error or "blocked"
                record["error"] = error
                if ids_mode:
                    record["match"] = signal.error_code or signal.kind

        if error is not None:
            if ids_mode:
                if (
                    self.config.id_match_errors
                    and result.status is not None
                    and result.status >= 400
                    and result.body
                ):
                    raw_text = decode_body(result.body, result.content_type)
                    success, reason = self._evaluate_id(result.status, raw_text, allow_http_error=True)
                    record["success"] = success
                    record["match"] = reason
                    record["text_excerpt"] = " ".join(raw_text.split())[:600]
                    if success:
                        self._register_hit(record, item, result, reason)
                else:
                    record["match"] = error
            self._finish_record(record, result)
            return record

        if record.get("skipped"):
            self._finish_record(record, result)
            return record

        if result.skipped:
            record["skipped"] = True
            record["skip_reason"] = result.skip_reason or "skipped"
            self._finish_record(record, result)
            return record

        mime = (result.content_type or "").split(";", 1)[0].strip().lower()
        allowed = self._allowed_mimes()
        if not ids_mode and mime not in allowed:
            record["error"] = None
            record["skipped"] = True
            record["skip_reason"] = f"content_type:{mime or 'unknown'}"
            self._finish_record(record, result)
            return record

        if result.not_modified and not result.body:
            record["not_modified"] = True
            self._finish_record(record, result)
            return record

        if not ids_mode and self._handle_feed_document(record, result, item):
            self._finish_record(record, result)
            return record

        if not ids_mode and self.config.js_crawl and (
            mime in JS_MIMES or result.final_url.split("?", 1)[0].lower().endswith(JS_EXTS)
        ):
            text = decode_body(result.body, result.content_type)
            endpoints, scripts = extract_js_endpoints(text, result.final_url)
            record["js_asset"] = True
            record["js_endpoints"] = endpoints
            record["script_urls"] = scripts
            record["text_excerpt"] = " ".join(text.split())[:600]
            if not ids_mode:
                added = 0
                for ep in endpoints:
                    if self.frontier.add(ep, item.depth + 1, item.url):
                        added += 1
                        self.stats.links_enqueued += 1
                if added:
                    self._stale_pages = 0
            self._finish_record(record, result)
            return record

        if mime in ("text/html", "application/xhtml+xml"):
            x_robots = result.headers.get("x-robots-tag")
            page = parse_html(
                result.body,
                result.content_type,
                result.final_url,
                extract_text=self.config.extract_text,
                respect_nofollow=self.config.respect_nofollow,
                x_robots_tag=x_robots,
                extract_rules=self.extract_rules or None,
                jsonld=self.config.jsonld,
                js_crawl=self.config.js_crawl,
                assets=self.config.assets,
                main_content=self.config.main_content,
                markdown=self.config.markdown,
                feeds=self.config.feeds,
            )
            record.update(
                {
                    "title": page.title,
                    "meta_description": page.meta_description,
                    "lang": page.lang,
                    "noindex": page.noindex,
                    "nofollow": page.nofollow,
                    "canonical": page.canonical,
                    "word_count": page.word_count,
                    "content_hash": page.content_hash,
                    "simhash": page.simhash,
                    "links_count": len(page.links),
                    "links": page.links,
                    "text_excerpt": page.text_excerpt,
                    "text": page.text[:MAX_TEXT_CHARS],
                    "jsonld": page.jsonld,
                    "extracted": page.extracted,
                    "js_required": page.js_required,
                    "dom": page.dom,
                    "js_endpoints": page.js_endpoints,
                    "script_urls": page.script_urls,
                    "assets": page.assets,
                    "content_text": page.content_text[:MAX_TEXT_CHARS],
                    "content_markdown": page.content_markdown[:MAX_TEXT_CHARS],
                    "feed_links": page.feed_links,
                }
            )
            if page.js_required:
                self.stats.js_required += 1
            filter_reason = None if ids_mode else self._content_filter_reason(record)
            if filter_reason is not None:
                record["skipped"] = True
                record["skip_reason"] = f"content_filter:{filter_reason}"
                self.stats.filtered_content += 1
                self._finish_record(record, result)
                return record
            feed_enqueued = False
            if self.config.feeds and not ids_mode:
                feed_enqueued = self._handle_feed_links(record, page.feed_links, item)
            if self.config.screenshots and not ids_mode:
                await self._capture_screenshot(record, record.get("final_url") or item.url)
            if self._edges_fh is not None and not ids_mode:
                self._write_edges(item.url, page.links)
            if self.config.store_html:
                try:
                    os.makedirs(self.config.store_html, exist_ok=True)
                    name = hashlib.sha1(item.url.encode("utf-8")).hexdigest() + ".html"
                    with open(os.path.join(self.config.store_html, name), "wb") as fh:
                        fh.write(result.body)
                except OSError:
                    pass
            if self.config.dedup_content and page.content_hash:
                dup = self.deduper.check(page.content_hash, page.simhash, item.url)
                if dup is not None:
                    record["duplicate_of"] = dup
                    record["text"] = ""
                    self.stats.duplicates += 1
                else:
                    self.deduper.add(page.content_hash, page.simhash, item.url)
            if not ids_mode and not self._sitemap_only and not (self.config.respect_nofollow and page.nofollow):
                added = 0
                for link in page.links:
                    if self.frontier.add(link, item.depth + 1, item.url):
                        added += 1
                        self.stats.links_enqueued += 1
                if self.config.js_crawl:
                    for ep in page.js_endpoints:
                        if self.frontier.add(ep, item.depth + 1, item.url):
                            added += 1
                            self.stats.links_enqueued += 1
                    for script in page.script_urls:
                        if not self.frontier.in_scope(script):
                            continue
                        if self.frontier.add(script, item.depth + 1, item.url, force=True):
                            added += 1
                            self.stats.links_enqueued += 1
                if self.config.assets:
                    for asset in page.assets:
                        if self.frontier.add(asset, item.depth + 1, item.url):
                            added += 1
                            self.stats.links_enqueued += 1
                if added == 0 and not feed_enqueued:
                    self._stale_pages += 1
                else:
                    self._stale_pages = 0
            self.stats.links_found += len(page.links)
        elif mime in ("application/json", "application/ld+json") or mime.endswith("+json"):
            text = decode_body(result.body, result.content_type)
            normalized = " ".join(text.split())
            record["text"] = normalized[:MAX_TEXT_CHARS]
            record["text_excerpt"] = normalized[:600]
            record["word_count"] = len(normalized.split())
            record["content_hash"] = hashlib.sha1(normalized.lower().encode("utf-8", errors="ignore")).hexdigest()
            parsed: Any = None
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    record["json_keys"] = sorted(str(k) for k in parsed.keys())[:100]
                elif isinstance(parsed, list):
                    record["json_keys"] = [f"list[{len(parsed)}]"]
                record["json_type"] = type(parsed).__name__
            except (json.JSONDecodeError, ValueError):
                record["json_error"] = True
            if self.extract_rules:
                record["extracted"] = extract_fields(
                    None,
                    self.extract_rules,
                    text=text,
                    html=text,
                    json_data=parsed,
                    base_url=result.final_url,
                    url=item.url,
                )
            if self.config.main_content:
                record["content_text"] = normalized[:MAX_TEXT_CHARS]
                if self.config.markdown:
                    record["content_markdown"] = normalized[:MAX_TEXT_CHARS]
            filter_reason = None if ids_mode else self._content_filter_reason(record)
            if filter_reason is not None:
                record["skipped"] = True
                record["skip_reason"] = f"content_filter:{filter_reason}"
                self.stats.filtered_content += 1
                self._finish_record(record, result)
                return record
            if self.config.dedup_content and record["content_hash"]:
                dup = self.deduper.check(record["content_hash"], 0, item.url)
                if dup is not None:
                    record["duplicate_of"] = dup
                    record["text"] = ""
                    self.stats.duplicates += 1
                else:
                    self.deduper.add(record["content_hash"], 0, item.url)
        elif mime.startswith("text/") or mime in ("application/xml",) or mime.endswith("+xml"):
            text = decode_body(result.body, result.content_type)
            normalized = " ".join(text.split())
            record["text"] = normalized[:MAX_TEXT_CHARS]
            record["text_excerpt"] = normalized[:600]
            record["word_count"] = len(normalized.split())
            record["content_hash"] = hashlib.sha1(normalized.lower().encode("utf-8", errors="ignore")).hexdigest()
            if self.extract_rules:
                record["extracted"] = extract_fields(
                    None,
                    self.extract_rules,
                    text=normalized,
                    html=text,
                    base_url=result.final_url,
                    url=item.url,
                )
            if self.config.main_content:
                record["content_text"] = normalized[:MAX_TEXT_CHARS]
                if self.config.markdown:
                    record["content_markdown"] = normalized[:MAX_TEXT_CHARS]
            filter_reason = None if ids_mode else self._content_filter_reason(record)
            if filter_reason is not None:
                record["skipped"] = True
                record["skip_reason"] = f"content_filter:{filter_reason}"
                self.stats.filtered_content += 1
                self._finish_record(record, result)
                return record
            if self.config.dedup_content and record["content_hash"]:
                dup = self.deduper.check(record["content_hash"], 0, item.url)
                if dup is not None:
                    record["duplicate_of"] = dup
                    record["text"] = ""
                    self.stats.duplicates += 1
                else:
                    self.deduper.add(record["content_hash"], 0, item.url)

        if ids_mode:
            raw_text = decode_body(result.body, result.content_type)
            if not record["text"]:
                normalized = " ".join(raw_text.split())
                record["text"] = normalized[:MAX_TEXT_CHARS]
                record["text_excerpt"] = normalized[:600]
                record["word_count"] = len(normalized.split())
                record["content_hash"] = hashlib.sha1(normalized.lower().encode("utf-8", errors="ignore")).hexdigest()
            success, reason = self._evaluate_id(result.status, raw_text)
            record["success"] = success
            record["match"] = reason
            if success:
                self._register_hit(record, item, result, reason)

        self._finish_record(record, result)
        return record

    def _finish_record(self, record: dict[str, Any], result: FetchResult | None = None) -> None:
        self.stats.pages_fetched += 1
        self.stats.record_latency(record.get("elapsed_ms", 0.0))
        status = record.get("status")
        if record.get("error") in ("robots_disallowed", "private_address"):
            self.stats.pages_skipped += 1
            key = "robots" if record["error"] == "robots_disallowed" else "private_address"
            self.stats.status_counts[key] = self.stats.status_counts.get(key, 0) + 1
        elif record.get("error"):
            self.stats.pages_failed += 1
            key = str(record["error"])
            self.stats.errors[key] = self.stats.errors.get(key, 0) + 1
            self.stats.status_counts[key] = self.stats.status_counts.get(key, 0) + 1
        elif record.get("skipped"):
            self.stats.pages_skipped += 1
            self.stats.status_counts["skipped"] = self.stats.status_counts.get("skipped", 0) + 1
        else:
            self.stats.pages_ok += 1
            key = str(status) if status is not None else "unknown"
            self.stats.status_counts[key] = self.stats.status_counts.get(key, 0) + 1
        if not record.get("cached"):
            self.stats.bytes_downloaded += int(record.get("size_bytes") or 0)
        if record.get("cached"):
            self.stats.cached += 1
        if record.get("truncated"):
            self.stats.truncated += 1
        if record.get("rendered"):
            self.stats.rendered += 1
        if record.get("not_modified"):
            self.stats.not_modified += 1
        retries = int(record.get("retries") or 0)
        bucket = f"{min(retries, 3)}{'+' if retries >= 3 else ''}"
        self.stats.retry_histogram[bucket] = self.stats.retry_histogram.get(bucket, 0) + 1

        if self.warc is not None and result is not None and result.status is not None and not result.cached and not result.skipped:
            try:
                self.warc.write_exchange(
                    record.get("final_url") or record["url"],
                    result.status,
                    result.headers,
                    result.body,
                    request_headers=self.fetcher._headers(result.final_url or record["url"]) if self.fetcher is not None else None,
                    ip=result.ip,
                    mime=record.get("mime_detected") or "",
                )
            except Exception as exc:  # noqa: BLE001
                self.log("error", f"warc write failed: {exc}")

        if self.state_store is not None:
            headers = record.get("headers") or {}
            try:
                previous = self.state_store.previous_digest(record["url"])
                digest = record.get("content_digest", "")
                if previous:
                    record["previous_digest"] = previous
                    if record.get("not_modified"):
                        record["changed"] = False
                    elif digest:
                        record["changed"] = digest != previous
                    if record.get("changed") is True:
                        self.stats.changed_pages += 1
                self.state_store.record_history(
                    record["url"],
                    record.get("status"),
                    content_digest=digest,
                    etag=headers.get("etag", ""),
                    last_modified=headers.get("last-modified", ""),
                )
            except Exception:
                pass

        with self._state_lock:
            self.results.append(record)
            self._by_url[record["url"]] = record
            if len(self.results) > MAX_IN_MEMORY_RESULTS:
                drop = self.results[:1000]
                del self.results[:1000]
                for old in drop:
                    url = old.get("url", "")
                    if self._by_url.get(url) is old:
                        self._by_url.pop(url, None)

        if self.writer is not None:
            try:
                self.writer.write(record)
            except OSError as exc:
                self.log("error", f"failed to write result: {exc}")

        compact = {
            "url": record["url"],
            "final_url": record["final_url"],
            "status": record["status"],
            "content_type": record["content_type"],
            "title": record["title"],
            "depth": record["depth"],
            "elapsed_ms": record["elapsed_ms"],
            "size_bytes": record["size_bytes"],
            "word_count": record["word_count"],
            "duplicate_of": record["duplicate_of"],
            "error": record["error"],
            "skipped": record.get("skipped", False),
            "links_count": record["links_count"],
            "fetched_at": record["fetched_at"],
            "text_excerpt": record["text_excerpt"],
            "id": record.get("id"),
            "success": record.get("success"),
            "match": record.get("match"),
            "extracted": record.get("extracted") or {},
            "soft_404": record.get("soft_404", False),
            "bot_block": record.get("bot_block"),
            "rendered": record.get("rendered", False),
            "js_required": record.get("js_required", False),
            "not_modified": record.get("not_modified", False),
            "cached": record.get("cached", False),
            "truncated": record.get("truncated", False),
            "changed": record.get("changed"),
            "screenshot": record.get("screenshot"),
            "feed_entries": record.get("feed_entries", 0),
            "skip_reason": record.get("skip_reason"),
        }
        self._emit("page", compact)
        self._emit_stats()

    # --------------------------------------------------------------- queries
    @staticmethod
    def _compact(r: dict[str, Any]) -> dict[str, Any]:
        return {
            "url": r["url"],
            "final_url": r["final_url"],
            "status": r["status"],
            "content_type": r["content_type"],
            "title": r["title"],
            "depth": r["depth"],
            "elapsed_ms": r["elapsed_ms"],
            "size_bytes": r["size_bytes"],
            "word_count": r["word_count"],
            "duplicate_of": r["duplicate_of"],
            "error": r["error"],
            "skipped": r.get("skipped", False),
            "links_count": r["links_count"],
            "fetched_at": r["fetched_at"],
            "text_excerpt": r["text_excerpt"],
            "id": r.get("id"),
            "success": r.get("success"),
            "match": r.get("match"),
            "extracted": r.get("extracted") or {},
            "soft_404": r.get("soft_404", False),
            "bot_block": r.get("bot_block"),
            "rendered": r.get("rendered", False),
            "js_required": r.get("js_required", False),
            "not_modified": r.get("not_modified", False),
            "cached": r.get("cached", False),
            "truncated": r.get("truncated", False),
            "changed": r.get("changed"),
            "screenshot": r.get("screenshot"),
            "feed_entries": r.get("feed_entries", 0),
            "skip_reason": r.get("skip_reason"),
        }

    def snapshot(self) -> dict[str, Any]:
        with self._state_lock:
            compact_results = [self._compact(r) for r in reversed(self.results[-500:])]
            logs = list(self.logs)[-100:]
            stats = self.snapshot_stats()
        return {
            "state": self.state,
            "error": self._error,
            "config": self.config.public_dict(),
            "stats": stats,
            "logs": logs,
            "results": compact_results,
            "output": self.config.output,
            "output_format": self.config.output_format,
        }

    def get_results(self, offset: int = 0, limit: int = 100, query: str = "") -> dict[str, Any]:
        with self._state_lock:
            items = list(reversed(self.results))
        if query:
            q = query.lower()
            items = [
                r
                for r in items
                if q in (r.get("url") or "").lower()
                or q in (r.get("title") or "").lower()
                or q in (r.get("text_excerpt") or "").lower()
            ]
        total = len(items)
        page = items[offset : offset + limit]
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "items": [self._compact(r) for r in page],
        }

    def get_result(self, url: str) -> dict[str, Any] | None:
        with self._state_lock:
            return self._by_url.get(url)

    def enqueue(self, urls: list[str], depth: int = 0) -> int:
        """Add URLs to a running or paused crawl (used by ``POST /api/enqueue``)."""
        if self.frontier is None or self.state not in ("running", "paused"):
            return 0
        loop = self._loop
        if loop is not None and loop.is_running() and threading.current_thread() is not self._thread:
            try:
                future = asyncio.run_coroutine_threadsafe(self._enqueue_async(urls, depth), loop)
                return int(future.result(timeout=5.0))
            except Exception:
                return 0
        return self._enqueue_sync(urls, depth)

    async def _enqueue_async(self, urls: list[str], depth: int = 0) -> int:
        return self._enqueue_sync(urls, depth)

    def _enqueue_sync(self, urls: list[str], depth: int = 0) -> int:
        if self.frontier is None:
            return 0
        added = 0
        for raw in urls:
            norm = normalize_url(str(raw))
            if not norm:
                continue
            if self.frontier.add(norm, depth, None, force=True):
                added += 1
        if added:
            self._stale_pages = 0
            self.log("info", f"enqueued {added} URL(s)")
            loop = self._loop
            if loop is not None and loop.is_running() and self._resume_event is not None and not self._paused:
                try:
                    loop.call_soon_threadsafe(self._resume_event.set)
                except RuntimeError:
                    pass
        return added

    def build_report(self) -> dict[str, Any]:
        """Aggregate crawl statistics for ``--report`` / ``/api/report``."""
        hosts: dict[str, dict[str, int]] = {}
        mimes: dict[str, int] = {}
        statuses: dict[str, int] = {}
        digests: set[str] = set()
        with self._state_lock:
            records = list(self.results)
        for rec in records:
            host = host_of(rec.get("url", ""))
            bucket = hosts.setdefault(host, {"pages": 0, "ok": 0, "failed": 0, "bytes": 0})
            bucket["pages"] += 1
            bucket["bytes"] += int(rec.get("size_bytes") or 0)
            if rec.get("error"):
                bucket["failed"] += 1
            else:
                bucket["ok"] += 1
            mime = rec.get("mime_detected") or (rec.get("content_type") or "").split(";", 1)[0].strip().lower() or "unknown"
            mimes[mime] = mimes.get(mime, 0) + 1
            status = str(rec.get("status") if rec.get("status") is not None else (rec.get("error") or "unknown"))
            statuses[status] = statuses.get(status, 0) + 1
            if rec.get("content_digest"):
                digests.add(rec["content_digest"])
        stats = self.snapshot_stats()
        return {
            "state": self.state,
            "stop_reason": self.stats.stop_reason,
            "mode": self.config.mode,
            "seeds": list(self.config.seeds),
            "stats": stats,
            "unique_documents": len(digests),
            "hosts": hosts,
            "top_hosts": sorted(hosts.items(), key=lambda kv: kv[1]["pages"], reverse=True)[:20],
            "mime_types": mimes,
            "statuses": statuses,
            "errors": dict(self.stats.errors),
            "generated_at": _now_iso(),
        }
