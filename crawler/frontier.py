"""URL frontier: dedup, scope/filter checks, per-host queues and priority."""

from __future__ import annotations

import bisect
import heapq
import re
import threading
from collections import deque
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import parse_qsl, urlsplit

from .config import CrawlConfig
from .urls import host_of, is_in_scope, normalize_url, registrable_domain
from .urlshape import UrlShapeFilter

if TYPE_CHECKING:
    from .fetcher import HostLimiter

SKIP_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tiff", ".avif",
    ".mp3", ".mp4", ".avi", ".mov", ".webm", ".mkv", ".wav", ".ogg", ".flac", ".m4a",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt",
    ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".exe", ".dll", ".so", ".bin", ".iso", ".dmg", ".apk", ".deb", ".rpm",
}

JS_EXTENSIONS = {".js", ".mjs", ".map"}
ASSET_EXTENSIONS = {
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".ogg", ".wav", ".pdf",
}


@dataclass
class FrontierItem:
    url: str
    depth: int
    parent: str | None
    seq: int
    priority: float = 0.0


class Frontier:
    def __init__(self, config: CrawlConfig, seed_hosts: set[str], seed_domains: set[str]) -> None:
        self.config = config
        self.seed_hosts = seed_hosts
        self.seed_domains = seed_domains
        self.include_res = [re.compile(p) for p in config.include_patterns]
        self.exclude_res = [re.compile(p) for p in config.exclude_patterns]
        self.seen: set[str] = set()
        self.queued: set[str] = set()
        self.host_queues: dict[str, deque[FrontierItem]] = {}
        self.host_heap: list[tuple[tuple[Any, ...], int, str]] = []
        self.total = 0
        self.seq = 0
        self.filtered = 0
        self.duplicates = 0
        self.dropped = 0
        self.rejections: dict[str, int] = {}
        self.strategy = config.strategy
        self.shape_filter = (
            UrlShapeFilter(config.filter_similar_threshold, config.ignore_query_params)
            if config.filter_similar
            else None
        )
        self.on_reject: Callable[[str, str | None, str, int], None] | None = None
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ checks
    def in_scope(self, url: str) -> bool:
        return is_in_scope(
            url,
            self.seed_hosts,
            self.seed_domains,
            self.config.same_domain,
            self.config.allowed_domains,
        )

    def _trap_reason(self, url: str) -> str | None:
        cfg = self.config
        if cfg.max_url_length and len(url) > cfg.max_url_length:
            return "url_length"
        try:
            parts = urlsplit(url)
        except ValueError:
            return "invalid"
        segments = [s for s in parts.path.split("/") if s]
        if cfg.max_path_segments and len(segments) > cfg.max_path_segments:
            return "trap"
        if cfg.trap_filter:
            run = 1
            for i in range(1, len(segments)):
                if segments[i] == segments[i - 1]:
                    run += 1
                    if run >= 4:
                        return "trap"
                else:
                    run = 1
        if cfg.max_query_params and parts.query:
            try:
                count = len(parse_qsl(parts.query, keep_blank_values=True))
            except ValueError:
                count = parts.query.count("&") + 1
            if count > cfg.max_query_params:
                return "trap"
        return None

    def check(self, url: str, depth: int, *, apply_shape: bool = True) -> tuple[bool, str]:
        cfg = self.config
        if cfg.max_depth >= 0 and depth > cfg.max_depth:
            return False, "depth"
        if not self.in_scope(url):
            return False, "scope"
        if self.include_res and not any(r.search(url) for r in self.include_res):
            return False, "include"
        if any(r.search(url) for r in self.exclude_res):
            return False, "exclude"
        trap = self._trap_reason(url)
        if trap is not None:
            return False, trap
        path = url.split("?", 1)[0].lower()
        dot = path.rfind(".")
        if dot != -1:
            ext = path[dot:]
            if ext in SKIP_EXTENSIONS and not self.include_res:
                if not (cfg.js_crawl and ext in JS_EXTENSIONS) and not (cfg.assets and ext in ASSET_EXTENSIONS):
                    return False, "extension"
        if apply_shape and self.shape_filter is not None:
            if not self.shape_filter.check(url):
                return False, "similar"
        return True, "ok"

    def should_visit(self, url: str, depth: int) -> bool:
        return self.check(url, depth, apply_shape=False)[0]

    # ------------------------------------------------------------------- queue
    def _heap_key(self, item: FrontierItem) -> tuple[Any, ...]:
        if self.strategy == "dfs":
            return (-item.seq,)
        if self.strategy == "priority":
            return (-item.priority, item.depth, item.seq)
        return (item.depth, item.seq)

    def _reject(self, url: str, parent: str | None, reason: str, depth: int) -> None:
        self.rejections[reason] = self.rejections.get(reason, 0) + 1
        if self.on_reject is not None:
            try:
                self.on_reject(url, parent, reason, depth)
            except Exception:
                pass

    def add(
        self,
        url: str,
        depth: int,
        parent: str | None = None,
        *,
        force: bool = False,
        priority: float = 0.0,
        revisit: bool = False,
    ) -> bool:
        with self._lock:
            return self._add_locked(url, depth, parent, force=force, priority=priority, revisit=revisit)

    def _add_locked(
        self,
        url: str,
        depth: int,
        parent: str | None = None,
        *,
        force: bool = False,
        priority: float = 0.0,
        revisit: bool = False,
    ) -> bool:
        norm = normalize_url(url)
        if norm is None:
            self.filtered += 1
            self._reject(url, parent, "invalid", depth)
            return False
        if norm in self.seen and not revisit:
            self.duplicates += 1
            self._reject(norm, parent, "duplicate", depth)
            return False
        if revisit and norm in self.queued:
            return False
        if not force:
            ok, reason = self.check(norm, depth)
            if not ok:
                self.filtered += 1
                self._reject(norm, parent, reason, depth)
                return False
        if self.total >= self.config.max_queue:
            self.dropped += 1
            self._reject(norm, parent, "queue_full", depth)
            return False
        self.seen.add(norm)
        self.queued.add(norm)
        self.seq += 1
        item = FrontierItem(url=norm, depth=depth, parent=parent, seq=self.seq, priority=float(priority))
        host = host_of(norm)
        queue = self.host_queues.get(host)
        if queue is None:
            queue = deque()
            self.host_queues[host] = queue
        if self.strategy == "priority":
            bisect.insort(queue, item, key=lambda it: (-it.priority, it.depth, it.seq))
        else:
            queue.append(item)
        heapq.heappush(self.host_heap, (self._heap_key(item), item.seq, host))
        self.total += 1
        return True

    def restore_item(self, url: str, depth: int, parent: str | None, seq: int, priority: float = 0.0) -> bool:
        with self._lock:
            return self._restore_item_locked(url, depth, parent, seq, priority)

    def _restore_item_locked(self, url: str, depth: int, parent: str | None, seq: int, priority: float = 0.0) -> bool:
        norm = normalize_url(url)
        if norm is None:
            return False
        self.seen.add(norm)
        self.queued.add(norm)
        self.seq = max(self.seq, int(seq))
        item = FrontierItem(url=norm, depth=int(depth), parent=parent, seq=int(seq), priority=float(priority))
        host = host_of(norm)
        queue = self.host_queues.get(host)
        if queue is None:
            queue = deque()
            self.host_queues[host] = queue
        if self.strategy == "priority":
            bisect.insort(queue, item, key=lambda it: (-it.priority, it.depth, it.seq))
        else:
            queue.append(item)
        heapq.heappush(self.host_heap, (self._heap_key(item), item.seq, host))
        self.total += 1
        return True

    def mark_seen(self, url: str) -> None:
        norm = normalize_url(url)
        if norm:
            with self._lock:
                self.seen.add(norm)

    def pending_items(self) -> list[FrontierItem]:
        with self._lock:
            items: list[FrontierItem] = []
            for queue in self.host_queues.values():
                items.extend(queue)
            return items

    def pop_ready(self, limiter: "HostLimiter") -> FrontierItem | None:
        with self._lock:
            return self._pop_ready_locked(limiter)

    def _pop_ready_locked(self, limiter: "HostLimiter") -> FrontierItem | None:
        deferred: list[tuple[tuple[Any, ...], int, str]] = []
        chosen: FrontierItem | None = None
        while self.host_heap:
            key, seq, host = heapq.heappop(self.host_heap)
            queue = self.host_queues.get(host)
            if not queue:
                continue
            front = queue[-1] if self.strategy == "dfs" else queue[0]
            if front.seq != seq:
                continue
            if not limiter.can_acquire(host):
                deferred.append((key, seq, host))
                continue
            chosen = queue.pop() if self.strategy == "dfs" else queue.popleft()
            self.queued.discard(chosen.url)
            self.total -= 1
            if queue:
                nxt = queue[-1] if self.strategy == "dfs" else queue[0]
                heapq.heappush(self.host_heap, (self._heap_key(nxt), nxt.seq, host))
            else:
                self.host_queues.pop(host, None)
            break
        for entry in deferred:
            heapq.heappush(self.host_heap, entry)
        return chosen

    def drop_host(self, host: str, reason: str = "host_blocked") -> int:
        with self._lock:
            return self._drop_host_locked(host, reason)

    def _drop_host_locked(self, host: str, reason: str = "host_blocked") -> int:
        queue = self.host_queues.pop(host, None)
        if not queue:
            return 0
        count = 0
        while queue:
            item = queue.popleft()
            self.queued.discard(item.url)
            self.total -= 1
            self._reject(item.url, item.parent, reason, item.depth)
            count += 1
        return count

    def empty(self) -> bool:
        return self.total == 0

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._snapshot_locked()

    def _snapshot_locked(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "queued": self.total,
            "hosts": len(self.host_queues),
            "seen": len(self.seen),
            "filtered": self.filtered,
            "duplicates": self.duplicates,
            "dropped": self.dropped,
            "strategy": self.strategy,
            "rejections": dict(self.rejections),
        }
        if self.shape_filter is not None:
            data["shapes"] = self.shape_filter.snapshot()
        return data


def seed_scope(seeds: list[str]) -> tuple[set[str], set[str]]:
    hosts: set[str] = set()
    domains: set[str] = set()
    for seed in seeds:
        norm = normalize_url(seed)
        if not norm:
            continue
        host = host_of(norm)
        if host:
            hosts.add(host)
            domains.add(registrable_domain(host))
    return hosts, domains
