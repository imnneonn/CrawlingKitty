"""robots.txt parsing and matching (RFC 9309)."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Iterable
from urllib.parse import urlsplit

MAX_ROBOTS_BYTES = 512 * 1024
ROBOTS_TTL = 3600.0


def product_token(user_agent: str) -> str:
    """Extract the product token from a User-Agent string."""
    token = (user_agent or "").strip().split("/")[0].split()[0] if (user_agent or "").strip() else "*"
    return token.lower() or "*"


def _wildcard_match(pattern: str, target: str) -> bool:
    """Linear-time robots.txt wildcard match (``*`` and optional trailing ``$``)."""
    anchored = pattern.endswith("$")
    body = pattern[:-1] if anchored else pattern
    p = 0
    t = 0
    star = -1
    mark = 0
    while t < len(target):
        if p == len(body):
            return not anchored
        ch = body[p]
        if ch == "*":
            star = p
            mark = t
            p += 1
        elif ch == target[t]:
            p += 1
            t += 1
        elif star != -1:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < len(body) and body[p] == "*":
        p += 1
    return p == len(body)


@dataclass
class RobotsRule:
    allow: bool
    pattern: str
    regex: re.Pattern[str]

    def matches(self, target: str) -> bool:
        return _wildcard_match(self.pattern, target)


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    anchored = pattern.endswith("$")
    body = pattern[:-1] if anchored else pattern
    out: list[str] = ["^"]
    prev_star = False
    for ch in body:
        if ch == "*":
            if not prev_star:
                out.append(".*")
            prev_star = True
        else:
            out.append(re.escape(ch))
            prev_star = False
    if anchored:
        out.append("$")
    return re.compile("".join(out))


@dataclass
class RobotsRules:
    rules: list[RobotsRule] = field(default_factory=list)
    crawl_delay: float | None = None
    sitemaps: list[str] = field(default_factory=list)
    status: str = "ok"  # ok | allow_all | deny_all
    fetched_at: float = 0.0

    @classmethod
    def allow_all(cls, status: str = "allow_all") -> "RobotsRules":
        return cls(status=status, fetched_at=time.monotonic())

    @classmethod
    def deny_all(cls, status: str = "deny_all") -> "RobotsRules":
        return cls(status=status, fetched_at=time.monotonic())

    def to_dict(self) -> dict[str, object]:
        return {
            "rules": [{"allow": r.allow, "pattern": r.pattern} for r in self.rules],
            "crawl_delay": self.crawl_delay,
            "sitemaps": list(self.sitemaps),
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "RobotsRules":
        if not isinstance(data, dict):
            raise ValueError("robots rules must be an object")
        rules: list[RobotsRule] = []
        for raw in data.get("rules") or []:
            if not isinstance(raw, dict):
                continue
            pattern = str(raw.get("pattern") or "")
            if not pattern:
                continue
            rules.append(RobotsRule(allow=bool(raw.get("allow")), pattern=pattern, regex=_compile_pattern(pattern)))
        delay = data.get("crawl_delay")
        return cls(
            rules=rules,
            crawl_delay=float(delay) if delay is not None else None,
            sitemaps=[str(s) for s in (data.get("sitemaps") or [])],
            status=str(data.get("status") or "ok"),
            fetched_at=time.monotonic(),
        )

    def can_fetch(self, url: str) -> bool:
        if self.status == "allow_all":
            return True
        if self.status == "deny_all":
            return False
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        best: RobotsRule | None = None
        for rule in self.rules:
            if not rule.matches(target):
                continue
            if best is None or len(rule.pattern) > len(best.pattern):
                best = rule
            elif len(rule.pattern) == len(best.pattern) and rule.allow and not best.allow:
                best = rule
        if best is None:
            return True
        return best.allow


def parse_robots(text: str, user_agent: str) -> RobotsRules:
    """Parse robots.txt text and return the rules that apply to *user_agent*."""
    token = product_token(user_agent)
    groups: list[tuple[list[str], list[RobotsRule], float | None]] = []
    sitemaps: list[str] = []

    current_agents: list[str] = []
    current_rules: list[RobotsRule] = []
    current_delay: float | None = None
    in_rules = False

    def flush() -> None:
        nonlocal current_agents, current_rules, current_delay, in_rules
        if current_agents:
            groups.append((current_agents, current_rules, current_delay))
        current_agents = []
        current_rules = []
        current_delay = None
        in_rules = False

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            if in_rules:
                flush()
            if value:
                current_agents.append(value.lower())
        elif key in ("allow", "disallow"):
            if not current_agents:
                continue
            in_rules = True
            if not value:
                # An empty Disallow means "allow everything"; an empty Allow
                # has no effect.
                continue
            current_rules.append(RobotsRule(allow=(key == "allow"), pattern=value, regex=_compile_pattern(value)))
        elif key == "crawl-delay":
            if current_agents:
                in_rules = True
                try:
                    delay = float(value)
                except ValueError:
                    continue
                if delay >= 0:
                    current_delay = delay
        elif key == "sitemap":
            if value:
                sitemaps.append(value)
    flush()

    matched_rules: list[RobotsRule] = []
    matched_delay: float | None = None
    specific = [
        (rules, delay)
        for agents, rules, delay in groups
        if any(a != "*" and (a in token or token.startswith(a)) for a in agents)
    ]
    fallback = [(rules, delay) for agents, rules, delay in groups if "*" in agents]
    chosen = specific if specific else fallback
    for rules, delay in chosen:
        matched_rules.extend(rules)
        if delay is not None:
            matched_delay = delay if matched_delay is None else max(matched_delay, delay)

    return RobotsRules(rules=matched_rules, crawl_delay=matched_delay, sitemaps=sitemaps, status="ok", fetched_at=time.monotonic())


class RobotsCache:
    """Per-origin robots.txt cache.

    ``fetch`` is an async callable ``(url, max_bytes) -> (status, body_bytes)``
    that performs a single HTTP GET without consulting robots.txt itself.
    """

    def __init__(
        self,
        fetch: Callable[[str, int], Awaitable[tuple[int | None, bytes]]],
        user_agent: str,
        ttl: float = ROBOTS_TTL,
        *,
        allow_403: bool = False,
        max_crawl_delay: float | None = None,
        extra_agents: list[str] | None = None,
    ) -> None:
        self._fetch = fetch
        self.user_agent = user_agent
        self.ttl = ttl
        self.allow_403 = bool(allow_403)
        self.max_crawl_delay = max_crawl_delay if max_crawl_delay and max_crawl_delay > 0 else None
        self.extra_agents = [a for a in (extra_agents or []) if a]
        self._cache: dict[str, RobotsRules] = {}
        self._locks: dict[str, object] = {}

    def _parse(self, text: str) -> RobotsRules:
        rules = parse_robots(text, self.user_agent)
        for agent in self.extra_agents:
            other = parse_robots(text, agent)
            seen = {(r.allow, r.pattern) for r in rules.rules}
            for rule in other.rules:
                if (rule.allow, rule.pattern) not in seen:
                    rules.rules.append(rule)
                    seen.add((rule.allow, rule.pattern))
            if other.crawl_delay is not None:
                rules.crawl_delay = other.crawl_delay if rules.crawl_delay is None else max(rules.crawl_delay, other.crawl_delay)
            for sm in other.sitemaps:
                if sm not in rules.sitemaps:
                    rules.sitemaps.append(sm)
        if self.max_crawl_delay is not None and rules.crawl_delay is not None:
            rules.crawl_delay = min(rules.crawl_delay, self.max_crawl_delay)
        return rules

    def cached(self, origin: str) -> RobotsRules | None:
        entry = self._cache.get(origin)
        if entry is None:
            return None
        if time.monotonic() - entry.fetched_at > self.ttl:
            return None
        return entry

    async def get(self, origin: str) -> RobotsRules:
        entry = self.cached(origin)
        if entry is not None:
            return entry
        import asyncio

        lock = self._locks.get(origin)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[origin] = lock
        async with lock:  # type: ignore[attr-defined]
            entry = self.cached(origin)
            if entry is not None:
                return entry
            url = origin.rstrip("/") + "/robots.txt"
            try:
                status, body = await self._fetch(url, MAX_ROBOTS_BYTES)
            except Exception:
                status, body = None, b""
            if status is None:
                rules = RobotsRules.deny_all("unreachable")
            elif 200 <= status < 300:
                text = body.decode("utf-8", errors="replace")
                rules = self._parse(text)
            elif status in (401, 403):
                rules = RobotsRules.allow_all(f"http_{status}") if self.allow_403 else RobotsRules.deny_all(f"http_{status}")
            elif status in (404, 410):
                rules = RobotsRules.allow_all(f"http_{status}")
            elif status == 429 or status >= 500:
                stale = self._cache.get(origin)
                if stale is not None and stale.status == "ok":
                    stale.fetched_at = time.monotonic() - self.ttl + 300.0
                    rules = stale
                else:
                    rules = RobotsRules.deny_all(f"http_{status}")
            else:
                rules = RobotsRules.allow_all(f"http_{status}")
            self._cache[origin] = rules
            return rules

    def sitemaps_for(self, origins: Iterable[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for origin in origins:
            entry = self._cache.get(origin)
            if entry is None:
                continue
            for sm in entry.sitemaps:
                if sm not in seen:
                    seen.add(sm)
                    out.append(sm)
        return out
