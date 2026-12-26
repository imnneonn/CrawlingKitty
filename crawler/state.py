"""SQLite-backed crawl checkpoint for true resume.

Stores the pending frontier queue (including items that were in flight when a
checkpoint was taken), the seen-URL set, the robots.txt cache, per-host
limiter state, URL history (validators for conditional re-crawls) and the last
stats snapshot. Uses stdlib ``sqlite3`` in WAL mode so a crash leaves a
readable database.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Iterable


class StateStore:
    def __init__(self, path: str) -> None:
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False, timeout=30.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE IF NOT EXISTS seen (url TEXT PRIMARY KEY, first_seen REAL);
                CREATE TABLE IF NOT EXISTS queue (
                    url TEXT PRIMARY KEY,
                    depth INTEGER NOT NULL DEFAULT 0,
                    parent TEXT,
                    seq INTEGER NOT NULL DEFAULT 0,
                    priority REAL NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS robots (
                    origin TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    age REAL NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS hosts (
                    host TEXT PRIMARY KEY,
                    data TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS history (
                    url TEXT PRIMARY KEY,
                    last_fetch_at REAL,
                    last_status INTEGER,
                    fetch_count INTEGER NOT NULL DEFAULT 0,
                    content_digest TEXT,
                    etag TEXT,
                    last_modified TEXT
                );
                CREATE TABLE IF NOT EXISTS stats (key TEXT PRIMARY KEY, value TEXT);
                """
            )

    # ------------------------------------------------------------------ reset
    def reset(self) -> None:
        with self._lock, self._conn:
            for table in ("queue", "seen", "robots", "hosts", "stats"):
                self._conn.execute(f"DELETE FROM {table}")

    def has_state(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM queue").fetchone()
            seen = self._conn.execute("SELECT COUNT(*) FROM seen").fetchone()
        return bool((row and row[0]) or (seen and seen[0]))

    # ---------------------------------------------------------------- frontier
    def save_frontier(self, frontier: Any, inflight: Iterable[Any] = ()) -> None:
        items: list[tuple[str, int, str | None, int, float]] = []
        for queue in frontier.host_queues.values():
            for item in queue:
                items.append((item.url, int(item.depth), item.parent, int(item.seq), float(getattr(item, "priority", 0.0))))
        for item in inflight:
            items.append((item.url, int(item.depth), item.parent, int(item.seq), float(getattr(item, "priority", 0.0))))
        seen = list(frontier.seen)
        now = time.time()
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM queue")
            if items:
                self._conn.executemany(
                    "INSERT OR REPLACE INTO queue (url, depth, parent, seq, priority) VALUES (?, ?, ?, ?, ?)",
                    items,
                )
            if seen:
                self._conn.executemany(
                    "INSERT OR IGNORE INTO seen (url, first_seen) VALUES (?, ?)",
                    [(url, now) for url in seen],
                )

    def load_frontier(self, frontier: Any) -> int:
        with self._lock:
            rows = self._conn.execute(
                "SELECT url, depth, parent, seq, priority FROM queue ORDER BY seq"
            ).fetchall()
            seen_rows = self._conn.execute("SELECT url FROM seen").fetchall()
        for url in seen_rows:
            frontier.seen.add(url[0])
        restored = 0
        for url, depth, parent, seq, priority in rows:
            if frontier.restore_item(url, int(depth), parent, int(seq), float(priority)):
                restored += 1
        return restored

    # ------------------------------------------------------------------ robots
    def save_robots(self, cache: Any) -> None:
        rows: list[tuple[str, str, float]] = []
        for origin, rules in getattr(cache, "_cache", {}).items():
            try:
                data = rules.to_dict()
            except Exception:
                continue
            age = max(0.0, time.monotonic() - float(getattr(rules, "fetched_at", 0.0) or 0.0))
            rows.append((origin, json.dumps(data), age))
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM robots")
            if rows:
                self._conn.executemany("INSERT OR REPLACE INTO robots (origin, data, age) VALUES (?, ?, ?)", rows)

    def load_robots(self, cache: Any) -> int:
        from .robots import RobotsRules

        with self._lock:
            rows = self._conn.execute("SELECT origin, data, age FROM robots").fetchall()
        count = 0
        for origin, data, age in rows:
            try:
                rules = RobotsRules.from_dict(json.loads(data))
            except Exception:
                continue
            rules.fetched_at = time.monotonic() - max(0.0, float(age or 0.0))
            cache._cache[origin] = rules
            count += 1
        return count

    # ------------------------------------------------------------------- hosts
    def save_hosts(self, limiter: Any) -> None:
        now = time.monotonic()
        rows: list[tuple[str, str]] = []
        for host, st in getattr(limiter, "hosts", {}).items():
            data = {
                "limit": int(getattr(st, "limit", 1)),
                "delay": float(getattr(st, "delay", 0.0)),
                "next_allowed_in": max(0.0, float(getattr(st, "next_allowed", 0.0)) - now),
                "latency_ema": float(getattr(st, "latency_ema", 0.0)),
                "consecutive_errors": int(getattr(st, "consecutive_errors", 0)),
                "requests": int(getattr(st, "requests", 0)),
                "throttled": int(getattr(st, "throttled", 0)),
            }
            rows.append((host, json.dumps(data)))
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM hosts")
            if rows:
                self._conn.executemany("INSERT OR REPLACE INTO hosts (host, data) VALUES (?, ?)", rows)

    def load_hosts(self, limiter: Any) -> int:
        now = time.monotonic()
        with self._lock:
            rows = self._conn.execute("SELECT host, data FROM hosts").fetchall()
        count = 0
        for host, raw in rows:
            try:
                data = json.loads(raw)
            except (TypeError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            st = limiter._state(host)
            st.limit = max(1, int(data.get("limit", st.limit)))
            st.delay = max(limiter.base_delay, float(data.get("delay", st.delay)))
            st.next_allowed = now + max(0.0, float(data.get("next_allowed_in", 0.0)))
            st.latency_ema = float(data.get("latency_ema", 0.0))
            st.consecutive_errors = int(data.get("consecutive_errors", 0))
            st.requests = int(data.get("requests", 0))
            st.throttled = int(data.get("throttled", 0))
            if st.delay > limiter.base_delay:
                limiter.pacing.set_min_delay(host, st.delay)
            count += 1
        return count

    # ----------------------------------------------------------------- history
    def record_history(
        self,
        url: str,
        status: int | None,
        *,
        content_digest: str = "",
        etag: str = "",
        last_modified: str = "",
    ) -> None:
        now = time.time()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO history (url, last_fetch_at, last_status, fetch_count, content_digest, etag, last_modified)
                VALUES (?, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    last_fetch_at = excluded.last_fetch_at,
                    last_status = excluded.last_status,
                    fetch_count = history.fetch_count + 1,
                    content_digest = COALESCE(NULLIF(excluded.content_digest, ''), history.content_digest),
                    etag = COALESCE(NULLIF(excluded.etag, ''), history.etag),
                    last_modified = COALESCE(NULLIF(excluded.last_modified, ''), history.last_modified)
                """,
                (url, now, status, content_digest, etag, last_modified),
            )

    def validators(self) -> dict[str, tuple[str | None, str | None]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT url, etag, last_modified FROM history WHERE etag IS NOT NULL OR last_modified IS NOT NULL"
            ).fetchall()
        out: dict[str, tuple[str | None, str | None]] = {}
        for url, etag, last_modified in rows:
            if etag or last_modified:
                out[url] = (etag or None, last_modified or None)
        return out

    def previous_digest(self, url: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT content_digest FROM history WHERE url = ?", (url,)).fetchone()
        if not row or not row[0]:
            return None
        return str(row[0])

    def history_urls(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute("SELECT url FROM history ORDER BY last_fetch_at").fetchall()
        return [row[0] for row in rows]

    # ------------------------------------------------------------------- stats
    def save_stats(self, data: dict[str, Any]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO stats (key, value) VALUES ('last', ?)",
                (json.dumps(data, default=str),),
            )

    def load_stats(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT value FROM stats WHERE key = 'last'").fetchone()
        if not row:
            return {}
        try:
            data = json.loads(row[0])
        except (TypeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
            except Exception:
                pass
            try:
                self._conn.close()
            except Exception:
                pass
