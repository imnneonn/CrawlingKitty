"""Proxy and session diversity: strategies, sticky host bindings, health, cookies, auth.

Self-contained module (stdlib + curl_cffi only) so it can be imported and tested
on its own.  The fetcher owns one :class:`ProxySessionPool`; the pool chooses a
proxy per request, keeps a sticky host->proxy binding, tracks per-proxy health
with a circuit breaker, and gives every proxy its own ``AsyncSession`` and
cookie jar so cookies never cross exits.
"""

from __future__ import annotations

import hashlib
import http.cookiejar
import inspect
import random
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import quote, unquote, urlsplit

from curl_cffi.requests import AsyncSession

PROXY_SCHEMES = ("http", "https", "socks4", "socks5", "socks5h")
STRATEGIES = ("round_robin", "random", "least_used", "sticky", "weighted")

OUTCOME_OK = "ok"
OUTCOME_NEUTRAL = "neutral"
OUTCOME_PROXY_FAILURE = "proxy_failure"
OUTCOME_HOST_BLOCK = "host_block"
OUTCOME_HOST_THROTTLE = "host_throttle"
OUTCOME_PROXY_AUTH = "proxy_auth"
OUTCOMES = (
    OUTCOME_OK,
    OUTCOME_NEUTRAL,
    OUTCOME_PROXY_FAILURE,
    OUTCOME_HOST_BLOCK,
    OUTCOME_HOST_THROTTLE,
    OUTCOME_PROXY_AUTH,
)

NEUTRAL_ERRORS = frozenset({"robots_disallowed", "too_large", "redirect_loop", "too_many_redirects"})


@dataclass(frozen=True)
class ProxyEndpoint:
    """One parsed proxy.  ``url`` never contains credentials; ``proxy_auth`` does."""

    key: str
    url: str
    proxy_auth: tuple[str, str] | None = field(default=None, repr=False)
    scheme: str = "http"
    host: str = ""
    port: int | None = None
    display: str = ""
    raw: str = field(default="", repr=False)

    @property
    def has_auth(self) -> bool:
        return self.proxy_auth is not None


def parse_proxy(raw: str) -> ProxyEndpoint | None:
    """Parse one proxy URL; return ``None`` for blanks/comments/invalid entries."""
    value = (raw or "").strip()
    if not value or value.startswith("#"):
        return None
    if "://" not in value:
        value = "http://" + value
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in PROXY_SCHEMES:
        return None
    host = parts.hostname
    if not host or any(ch.isspace() for ch in host):
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return None
    host_part = f"[{host}]" if ":" in host else host
    netloc = f"{host_part}:{port}" if port else host_part
    url = f"{scheme}://{netloc}"
    username = unquote(parts.username) if parts.username is not None else None
    password = unquote(parts.password) if parts.password is not None else None
    if username is not None:
        proxy_auth: tuple[str, str] | None = (username, password or "")
        digest = hashlib.sha256(f"{username}:{password or ''}".encode("utf-8")).hexdigest()[:8]
        key = f"{url}#{digest}"
        display = f"{scheme}://***@{netloc}"
        raw_url = f"{scheme}://{quote(username, safe='')}:{quote(password or '', safe='')}@{netloc}"
    else:
        proxy_auth = None
        key = url
        display = url
        raw_url = url
    return ProxyEndpoint(
        key=key,
        url=url,
        proxy_auth=proxy_auth,
        scheme=scheme,
        host=host,
        port=port,
        display=display,
        raw=raw_url,
    )


def normalize_proxy_url(raw: str) -> str | None:
    """Canonical full proxy URL (credentials re-encoded), or ``None`` if invalid."""
    endpoint = parse_proxy(raw)
    return endpoint.raw if endpoint is not None else None


def mask_proxy_url(raw: str) -> str:
    """Credential-masked proxy URL suitable for logs and snapshots."""
    endpoint = parse_proxy(raw)
    return endpoint.display if endpoint is not None else ""


def _mask_error(text: str) -> str:
    """Mask credentials in any ``scheme://user:pass@host`` fragment of an error."""
    import re

    return re.sub(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@", r"\1***@", str(text or ""))


def classify_outcome(
    status: int | None = None,
    error: str | None = None,
    ok: bool | None = None,
    outcome: str | None = None,
    host: str | None = None,
) -> str:
    """Map a fetch result to a proxy-health outcome class.

    - ``ok``: 2xx/3xx response.
    - ``neutral``: the proxy delivered a response that is not its fault
      (404/410/other 4xx, 5xx, robots/too-large/redirect errors).
    - ``proxy_failure``: timeout, connection error, or 403 without a host.
    - ``host_block``: 403 for a specific host (cool this proxy for that host only).
    - ``host_throttle``: 429/503, a host-level rate-limit signal.
    - ``proxy_auth``: 407, wrong proxy credentials or IP allow-list.
    """
    if outcome is not None:
        if outcome not in OUTCOMES:
            raise ValueError(f"unknown proxy outcome: {outcome!r}")
        return outcome
    if error:
        low = error.lower()
        if error in NEUTRAL_ERRORS:
            return OUTCOME_NEUTRAL
        if "407" in low or "proxy auth" in low or "proxy_auth" in low:
            return OUTCOME_PROXY_AUTH
        return OUTCOME_PROXY_FAILURE
    if status is None:
        if ok is True:
            return OUTCOME_OK
        if ok is False:
            return OUTCOME_PROXY_FAILURE
        return OUTCOME_NEUTRAL
    if status == 407:
        return OUTCOME_PROXY_AUTH
    if status in (429, 503):
        return OUTCOME_HOST_THROTTLE
    if status == 403:
        return OUTCOME_HOST_BLOCK if host else OUTCOME_PROXY_FAILURE
    if 200 <= status < 400:
        return OUTCOME_OK
    return OUTCOME_NEUTRAL


def _domain_matches(host: str, domain: str) -> bool:
    host = (host or "").lower()
    domain = (domain or "").lower()
    if not host or not domain:
        return False
    if domain.startswith("."):
        bare = domain[1:]
        return host == bare or host.endswith(domain)
    return host == domain


def _path_matches(request_path: str, cookie_path: str) -> bool:
    request_path = request_path or "/"
    cookie_path = cookie_path or "/"
    if cookie_path == "/":
        return True
    if request_path == cookie_path:
        return True
    if request_path.startswith(cookie_path):
        return cookie_path.endswith("/") or request_path[len(cookie_path)] == "/"
    return False


class CookieJarStore:
    """One ``http.cookiejar.CookieJar`` per proxy key.

    The same jar object is handed to the proxy's ``AsyncSession`` so curl_cffi
    updates it in place; the store adds explicit helpers for tests, snapshots
    and shared-session callers.  Snapshots never expose cookie values.
    """

    def __init__(self, max_cookies_per_proxy: int = 200) -> None:
        self._lock = threading.RLock()
        self._jars: dict[str, http.cookiejar.CookieJar] = {}
        self.max_cookies_per_proxy = max(1, int(max_cookies_per_proxy))

    def jar_for(self, proxy_key: str) -> http.cookiejar.CookieJar:
        with self._lock:
            jar = self._jars.get(proxy_key)
            if jar is None:
                jar = http.cookiejar.CookieJar()
                self._jars[proxy_key] = jar
            return jar

    def set_cookie(
        self,
        proxy_key: str,
        name: str,
        value: str,
        domain: str,
        path: str = "/",
        *,
        secure: bool = False,
        expires: float | None = None,
        http_only: bool = False,
    ) -> None:
        if not name or not domain:
            return
        expires_val = float(expires) if expires is not None else None
        cookie = http.cookiejar.Cookie(
            version=0,
            name=str(name),
            value=str(value),
            port=None,
            port_specified=False,
            domain=domain,
            domain_specified=domain.startswith("."),
            domain_initial_dot=domain.startswith("."),
            path=path or "/",
            path_specified=True,
            secure=bool(secure),
            expires=expires_val,
            discard=expires_val is None,
            comment=None,
            comment_url=None,
            rest={"HttpOnly": "True"} if http_only else {},
            rfc2109=False,
        )
        with self._lock:
            jar = self._jars.setdefault(proxy_key, http.cookiejar.CookieJar())
            jar.set_cookie(cookie)
            self._enforce_cap(jar)

    def _enforce_cap(self, jar: http.cookiejar.CookieJar) -> None:
        if len(jar) <= self.max_cookies_per_proxy:
            return
        now = time.time()
        for cookie in list(jar):
            if cookie.is_expired(now):
                try:
                    jar.clear(cookie.domain, cookie.path, cookie.name)
                except KeyError:
                    pass
        while len(jar) > self.max_cookies_per_proxy:
            cookies = list(jar)
            if not cookies:
                break
            victim = min(cookies, key=lambda c: (c.expires is None, c.expires or 0.0))
            try:
                jar.clear(victim.domain, victim.path, victim.name)
            except KeyError:
                break

    def cookies_for(self, proxy_key: str, url: str | None = None) -> dict[str, str]:
        with self._lock:
            jar = self._jars.get(proxy_key)
            if jar is None:
                return {}
            cookies = list(jar)
        now = time.time()
        host = scheme = path = None
        if url is not None:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            scheme = parts.scheme.lower()
            path = parts.path or "/"
        out: dict[str, str] = {}
        for cookie in cookies:
            if cookie.is_expired(now):
                continue
            if url is not None:
                if not _domain_matches(host or "", cookie.domain):
                    continue
                if not _path_matches(path or "/", cookie.path):
                    continue
                if cookie.secure and scheme != "https":
                    continue
            out[cookie.name] = cookie.value
        return out

    def cookie_header(self, proxy_key: str, url: str) -> str:
        return "; ".join(f"{name}={value}" for name, value in self.cookies_for(proxy_key, url).items())

    def merge(self, proxy_key: str, cookies: Any, url: str | None = None) -> int:
        """Merge cookies from a curl_cffi ``Cookies``, ``CookieJar``, dict or pairs."""
        if cookies is None:
            return 0
        jar = getattr(cookies, "jar", None)
        if jar is None and isinstance(cookies, http.cookiejar.CookieJar):
            jar = cookies
        if jar is not None:
            count = 0
            now = time.time()
            for cookie in list(jar):
                if cookie.is_expired(now):
                    continue
                rest = getattr(cookie, "_rest", None) or {}
                http_only = str(rest.get("HttpOnly", "")).lower() == "true"
                self.set_cookie(
                    proxy_key,
                    cookie.name,
                    cookie.value or "",
                    cookie.domain,
                    cookie.path or "/",
                    secure=cookie.secure,
                    expires=cookie.expires,
                    http_only=http_only,
                )
                count += 1
            return count
        if url is None:
            raise ValueError("url is required when merging a cookie mapping")
        parts = urlsplit(url)
        host = parts.hostname or ""
        if not host:
            raise ValueError(f"cannot derive cookie domain from url: {url!r}")
        items = cookies.items() if isinstance(cookies, dict) else cookies
        count = 0
        for name, value in items:
            self.set_cookie(proxy_key, name, value, host, "/")
            count += 1
        return count

    def count(self, proxy_key: str) -> int:
        with self._lock:
            jar = self._jars.get(proxy_key)
            return len(jar) if jar is not None else 0

    def clear(self, proxy_key: str | None = None) -> None:
        with self._lock:
            if proxy_key is None:
                self._jars.clear()
            else:
                self._jars.pop(proxy_key, None)

    def snapshot(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            for key, jar in self._jars.items():
                cookies = list(jar)
                out[key] = {
                    "count": len(cookies),
                    "names": sorted({c.name for c in cookies}),
                    "domains": sorted({c.domain for c in cookies}),
                }
            return out


@dataclass
class ProxyState:
    endpoint: ProxyEndpoint
    index: int
    requests: int = 0
    successes: int = 0
    failures: int = 0
    neutral: int = 0
    blocked: int = 0
    throttled: int = 0
    consecutive_failures: int = 0
    trips: int = 0
    cooldown_until: float = 0.0
    probe_in_flight: bool = False
    auth_failed: bool = False
    latency_ema_ms: float = 0.0
    last_used: float = 0.0
    last_error: str = ""
    host_cooldowns: dict[str, float] = field(default_factory=dict)

    def score(self, now: float) -> float:
        if self.auth_failed or now < self.cooldown_until:
            return 0.0
        total = self.successes + self.failures
        success_rate = (self.successes + 1.0) / (total + 2.0)
        latency_factor = 1.0 / (1.0 + (self.latency_ema_ms or 0.0) / 2000.0)
        return 0.75 * success_rate + 0.25 * latency_factor


@dataclass
class ReportResult:
    outcome: str
    known: bool = True
    proxy_disabled: bool = False
    auth_error: bool = False
    host_backoff: bool = False
    host_blocked: bool = False
    host_exhausted: bool = False
    retry_with_other_proxy: bool = False
    cooldown: float = 0.0


@dataclass
class HostBinding:
    proxy_key: str
    created_at: float
    requests: int = 0


class ProxySessionPool:
    """Proxy pool with rotation strategies, sticky hosts, health and per-proxy sessions."""

    def __init__(
        self,
        proxies: Iterable[str],
        *,
        strategy: str = "sticky",
        fallback_strategy: str = "weighted",
        sticky_ttl: float = 600.0,
        sticky_max_requests: int = 50,
        failure_threshold: int = 3,
        base_cooldown: float = 30.0,
        max_cooldown: float = 600.0,
        host_block_cooldown: float | None = None,
        cooldown_jitter: float = 0.2,
        impersonate: str | Sequence[str] | None = None,
        max_clients: int = 8,
        curl_options: dict[Any, Any] | None = None,
        cookie_store: CookieJarStore | None = None,
        clock: Callable[[], float] = time.monotonic,
        rng: random.Random | None = None,
        session_factory: Callable[..., Any] | None = None,
    ) -> None:
        strategy = (strategy or "sticky").lower()
        fallback_strategy = (fallback_strategy or "weighted").lower()
        if strategy not in STRATEGIES:
            raise ValueError(f"unknown proxy strategy: {strategy!r}")
        if fallback_strategy not in STRATEGIES or fallback_strategy == "sticky":
            raise ValueError(f"invalid fallback strategy: {fallback_strategy!r}")
        self.strategy = strategy
        self.fallback_strategy = fallback_strategy
        self.sticky_ttl = max(0.0, float(sticky_ttl))
        self.sticky_max_requests = max(1, int(sticky_max_requests))
        self.failure_threshold = max(1, int(failure_threshold))
        self.base_cooldown = max(0.0, float(base_cooldown))
        self.max_cooldown = max(self.base_cooldown, float(max_cooldown))
        self.host_block_cooldown = (
            self.base_cooldown if host_block_cooldown is None else max(0.0, float(host_block_cooldown))
        )
        self.cooldown_jitter = max(0.0, float(cooldown_jitter))
        self.max_clients = max(1, int(max_clients))
        self.curl_options = dict(curl_options or {})
        self.cookie_store = cookie_store if cookie_store is not None else CookieJarStore()
        self._clock = clock
        self._rng = rng if rng is not None else random.Random()
        self._session_factory = session_factory
        self._lock = threading.RLock()
        self._states: list[ProxyState] = []
        self._by_key: dict[str, ProxyState] = {}
        if isinstance(proxies, str):
            proxies = [proxies]
        for raw in proxies or []:
            endpoint = parse_proxy(raw)
            if endpoint is None or endpoint.key in self._by_key:
                continue
            state = ProxyState(endpoint=endpoint, index=len(self._states))
            self._states.append(state)
            self._by_key[endpoint.key] = state
        self._rr_index = 0
        self._sticky: dict[str, HostBinding] = {}
        self._sessions: dict[str, Any] = {}
        self._closed = False
        if impersonate is None:
            self._impersonates: list[str] = []
        elif isinstance(impersonate, str):
            self._impersonates = [impersonate]
        else:
            self._impersonates = [str(item) for item in impersonate if item]

    def __bool__(self) -> bool:
        return bool(self._states)

    def __len__(self) -> int:
        return len(self._states)

    def __repr__(self) -> str:
        return f"ProxySessionPool(strategy={self.strategy!r}, proxies={len(self._states)})"

    # -- selection ---------------------------------------------------------

    def _now(self) -> float:
        return self._clock()

    def _eligible(self, state: ProxyState, now: float, host: str | None) -> bool:
        if state.auth_failed or state.cooldown_until > now or state.probe_in_flight:
            return False
        if host and state.host_cooldowns.get(host, 0.0) > now:
            return False
        return True

    def _candidates(self, now: float, host: str | None) -> list[ProxyState]:
        return [state for state in self._states if self._eligible(state, now, host)]

    def _binding_valid(self, binding: HostBinding, state: ProxyState, now: float, host: str) -> bool:
        if state.auth_failed or state.cooldown_until > now or state.probe_in_flight:
            return False
        if self.sticky_ttl > 0 and now - binding.created_at >= self.sticky_ttl:
            return False
        if binding.requests >= self.sticky_max_requests:
            return False
        if host and state.host_cooldowns.get(host, 0.0) > now:
            return False
        return True

    def _select(self, candidates: list[ProxyState], now: float, host: str | None) -> ProxyState:
        strategy = self.fallback_strategy if self.strategy == "sticky" else self.strategy
        if strategy == "round_robin":
            candidate_ids = {state.index for state in candidates}
            total = len(self._states)
            for offset in range(total):
                idx = (self._rr_index + offset) % total
                state = self._states[idx]
                if state.index in candidate_ids:
                    self._rr_index = (idx + 1) % total
                    return state
            return candidates[0]
        if strategy == "random":
            return self._rng.choice(candidates)
        if strategy == "least_used":
            return min(candidates, key=lambda state: (state.requests, state.last_used, state.index))
        weights = [max(0.05, state.score(now)) for state in candidates]
        return self._rng.choices(candidates, weights=weights, k=1)[0]

    def _forced(self, now: float, host: str | None) -> ProxyState | None:
        usable = [state for state in self._states if not state.auth_failed]
        if not usable:
            return None

        def sort_key(state: ProxyState) -> tuple[float, float, int]:
            host_until = state.host_cooldowns.get(host, 0.0) if host else 0.0
            return (max(state.cooldown_until, host_until), -state.score(now), state.index)

        return min(usable, key=sort_key)

    def acquire(self, host: str | None = None) -> ProxyEndpoint | None:
        """Pick a proxy for the next request.

        Returns ``None`` only when the pool is empty or every proxy has failed
        authentication.  When all proxies are cooling down the least-bad one is
        returned rather than falling back to a direct connection.
        """
        host = host or None
        with self._lock:
            if not self._states:
                return None
            now = self._now()
            chosen: ProxyState | None = None
            if self.strategy == "sticky" and host:
                binding = self._sticky.get(host)
                if binding is not None:
                    state = self._by_key.get(binding.proxy_key)
                    if state is not None and self._binding_valid(binding, state, now, host):
                        chosen = state
                    else:
                        self._sticky.pop(host, None)
            if chosen is None:
                candidates = self._candidates(now, host)
                if candidates:
                    chosen = self._select(candidates, now, host)
                else:
                    chosen = self._forced(now, host)
                    if chosen is None:
                        return None
                if self.strategy == "sticky" and host:
                    self._sticky[host] = HostBinding(
                        proxy_key=chosen.endpoint.key, created_at=now, requests=0
                    )
            if chosen.trips > 0 and chosen.cooldown_until <= now and not chosen.probe_in_flight:
                chosen.probe_in_flight = True
            chosen.requests += 1
            chosen.last_used = now
            if self.strategy == "sticky" and host:
                binding = self._sticky.get(host)
                if binding is not None and binding.proxy_key == chosen.endpoint.key:
                    binding.requests += 1
            return chosen.endpoint

    def release(self, proxy: ProxyEndpoint | str | None) -> None:
        """Clear a half-open probe flag without recording an outcome (cancellation)."""
        with self._lock:
            state = self._resolve(proxy)
            if state is not None:
                state.probe_in_flight = False

    # -- health ------------------------------------------------------------

    def _resolve(self, proxy: ProxyEndpoint | str | None) -> ProxyState | None:
        if proxy is None:
            return None
        if isinstance(proxy, ProxyEndpoint):
            return self._by_key.get(proxy.key)
        key = str(proxy)
        state = self._by_key.get(key)
        if state is not None:
            return state
        for candidate in self._states:
            endpoint = candidate.endpoint
            if key in (endpoint.url, endpoint.display, endpoint.raw):
                return candidate
        return None

    def _jitter(self, value: float) -> float:
        if value <= 0 or self.cooldown_jitter <= 0:
            return value
        return value * (1.0 + self._rng.uniform(-self.cooldown_jitter, self.cooldown_jitter))

    def _trip(self, state: ProxyState, now: float) -> None:
        state.trips += 1
        base = self.base_cooldown * (2 ** (state.trips - 1))
        state.cooldown_until = now + self._jitter(min(self.max_cooldown, base))
        state.consecutive_failures = 0
        state.probe_in_flight = False

    def _has_other_usable(self, state: ProxyState, now: float, host: str | None) -> bool:
        return any(
            other is not state and self._eligible(other, now, host) for other in self._states
        )

    def _drop_bindings_for(self, state: ProxyState) -> None:
        for bound_host, binding in list(self._sticky.items()):
            if binding.proxy_key == state.endpoint.key:
                self._sticky.pop(bound_host, None)

    def _host_has_available(self, now: float, host: str | None) -> bool:
        return any(
            not state.auth_failed
            and state.cooldown_until <= now
            and (not host or state.host_cooldowns.get(host, 0.0) <= now)
            for state in self._states
        )

    def report(
        self,
        proxy: ProxyEndpoint | str | None,
        *,
        status: int | None = None,
        error: str | None = None,
        ok: bool | None = None,
        latency_ms: float | None = None,
        host: str | None = None,
        outcome: str | None = None,
    ) -> ReportResult:
        """Record the outcome of one request and update health/cooldowns."""
        host = host or None
        resolved = classify_outcome(
            status=status, error=error, ok=ok, outcome=outcome, host=host
        )
        with self._lock:
            state = self._resolve(proxy)
            if state is None:
                return ReportResult(outcome=resolved, known=False)
            now = self._now()
            was_probe = state.probe_in_flight
            state.probe_in_flight = False
            result = ReportResult(outcome=resolved)

            if resolved in (OUTCOME_OK, OUTCOME_NEUTRAL):
                state.successes += 1
                if resolved == OUTCOME_NEUTRAL:
                    state.neutral += 1
                state.consecutive_failures = 0
                state.trips = 0
                state.last_error = ""
                if host:
                    state.host_cooldowns.pop(host, None)
                if latency_ms is not None and latency_ms >= 0:
                    state.latency_ema_ms = (
                        latency_ms
                        if state.latency_ema_ms == 0
                        else 0.8 * state.latency_ema_ms + 0.2 * latency_ms
                    )
            elif resolved == OUTCOME_HOST_THROTTLE:
                state.throttled += 1
                state.neutral += 1
                state.successes += 1
                state.consecutive_failures = 0
                state.trips = 0
                if latency_ms is not None and latency_ms >= 0:
                    state.latency_ema_ms = (
                        latency_ms
                        if state.latency_ema_ms == 0
                        else 0.8 * state.latency_ema_ms + 0.2 * latency_ms
                    )
                result.host_backoff = True
            elif resolved == OUTCOME_HOST_BLOCK:
                state.failures += 1
                state.blocked += 1
                state.last_error = "host_block"
                if host:
                    state.host_cooldowns[host] = now + self._jitter(self.host_block_cooldown)
                    binding = self._sticky.get(host)
                    if binding is not None and binding.proxy_key == state.endpoint.key:
                        self._sticky.pop(host, None)
                    result.host_blocked = True
                    result.cooldown = round(max(0.0, state.host_cooldowns[host] - now), 3)
                    result.host_exhausted = not self._host_has_available(now, host)
                else:
                    state.consecutive_failures += 1
                    if was_probe or state.consecutive_failures >= self.failure_threshold:
                        self._trip(state, now)
                        self._drop_bindings_for(state)
                    result.proxy_disabled = state.cooldown_until > now
                    result.cooldown = round(max(0.0, state.cooldown_until - now), 3)
                result.retry_with_other_proxy = self._has_other_usable(state, now, host)
            elif resolved == OUTCOME_PROXY_AUTH:
                state.auth_failed = True
                state.cooldown_until = float("inf")
                state.last_error = "proxy_auth"
                state.consecutive_failures = 0
                self._drop_bindings_for(state)
                result.auth_error = True
                result.proxy_disabled = True
                result.retry_with_other_proxy = self._has_other_usable(state, now, host)
            else:  # OUTCOME_PROXY_FAILURE
                state.failures += 1
                state.consecutive_failures += 1
                raw_error = error or (f"http_{status}" if status is not None else "proxy_failure")
                state.last_error = _mask_error(raw_error)[:120]
                if was_probe or state.consecutive_failures >= self.failure_threshold:
                    self._trip(state, now)
                    self._drop_bindings_for(state)
                result.proxy_disabled = state.cooldown_until > now
                result.cooldown = (
                    round(max(0.0, state.cooldown_until - now), 3)
                    if state.cooldown_until > now
                    else 0.0
                )
                result.retry_with_other_proxy = self._has_other_usable(state, now, host)
            return result

    def reset_proxy(self, proxy: ProxyEndpoint | str | None) -> bool:
        """Re-enable an auth-failed or cooling proxy (e.g. after fixing credentials)."""
        with self._lock:
            state = self._resolve(proxy)
            if state is None:
                return False
            state.auth_failed = False
            state.cooldown_until = 0.0
            state.consecutive_failures = 0
            state.trips = 0
            state.probe_in_flight = False
            state.host_cooldowns.clear()
            return True

    def usable_count(self, host: str | None = None) -> int:
        with self._lock:
            now = self._now()
            return sum(1 for state in self._states if self._eligible(state, now, host))

    def has_usable_proxy(self, host: str | None = None) -> bool:
        return self.usable_count(host) > 0

    # -- sticky hosts ------------------------------------------------------

    def host_binding(self, host: str) -> str | None:
        with self._lock:
            binding = self._sticky.get(host)
            return binding.proxy_key if binding is not None else None

    def host_bindings(self) -> dict[str, str]:
        with self._lock:
            return {host: binding.proxy_key for host, binding in self._sticky.items()}

    def rotate_host(self, host: str) -> str | None:
        """Drop the sticky binding for *host* so the next acquire picks a new proxy."""
        with self._lock:
            binding = self._sticky.pop(host, None)
            return binding.proxy_key if binding is not None else None

    clear_host = rotate_host

    # -- sessions & cookies ------------------------------------------------

    def _impersonate_for(self, index: int) -> str | None:
        if not self._impersonates:
            return None
        return self._impersonates[index % len(self._impersonates)]

    def _create_session(self, state: ProxyState) -> Any:
        endpoint = state.endpoint
        kwargs: dict[str, Any] = {
            "max_clients": self.max_clients,
            "impersonate": self._impersonate_for(state.index),
            "default_headers": False,
            "curl_options": dict(self.curl_options),
            "proxy": endpoint.url,
            "cookies": self.cookie_store.jar_for(endpoint.key),
        }
        if endpoint.proxy_auth is not None:
            kwargs["proxy_auth"] = endpoint.proxy_auth
        if self._session_factory is not None:
            return self._session_factory(**kwargs)
        return AsyncSession(**kwargs)

    def session_for(self, proxy: ProxyEndpoint | str) -> Any:
        """Return the lazily created per-proxy session (own connection pool + cookie jar)."""
        state = self._resolve(proxy)
        if state is None:
            raise KeyError(f"unknown proxy: {mask_proxy_url(str(proxy)) or '***'}")
        with self._lock:
            if self._closed:
                raise RuntimeError("proxy session pool is closed")
            session = self._sessions.get(state.endpoint.key)
            if session is None:
                session = self._create_session(state)
                self._sessions[state.endpoint.key] = session
            return session

    async def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for session in sessions:
            try:
                result = session.close()
                if inspect.isawaitable(result):
                    await result
            except Exception:
                pass

    async def __aenter__(self) -> "ProxySessionPool":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    # -- stats -------------------------------------------------------------

    def snapshot(self) -> dict[str, dict[str, Any]]:
        """JSON-safe per-proxy stats keyed by non-secret proxy key."""
        with self._lock:
            now = self._now()
            out: dict[str, dict[str, Any]] = {}
            for state in self._states:
                endpoint = state.endpoint
                total = state.successes + state.failures
                out[endpoint.key] = {
                    "requests": state.requests,
                    "successes": state.successes,
                    "failures": state.failures,
                    "neutral": state.neutral,
                    "blocked": state.blocked,
                    "throttled": state.throttled,
                    "success_rate": round(state.successes / total, 3) if total else 0.0,
                    "score": round(state.score(now), 3),
                    "cooldown": (
                        0.0
                        if state.auth_failed
                        else round(max(0.0, state.cooldown_until - now), 1)
                    ),
                    "trips": state.trips,
                    "auth_failed": state.auth_failed,
                    "latency_ms": round(state.latency_ema_ms, 1),
                    "last_error": state.last_error,
                    "cookies": self.cookie_store.count(endpoint.key),
                    "session": endpoint.key in self._sessions,
                    "impersonate": self._impersonate_for(state.index) or "",
                    "display": endpoint.display,
                }
            return out

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "strategy": self.strategy,
                "fallback_strategy": self.fallback_strategy,
                "proxies": self.snapshot(),
                "sticky_hosts": self.host_bindings(),
                "cookies": self.cookie_store.snapshot(),
            }
