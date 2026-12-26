"""Async HTTP fetching with connection pooling, retries, stealth and adaptive politeness."""

from __future__ import annotations

import asyncio
import fnmatch
import re
import time
from dataclasses import dataclass, field
from datetime import timezone
from email.utils import parsedate_to_datetime
from types import SimpleNamespace
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin

from curl_cffi import CurlOpt
from curl_cffi.requests import AsyncSession

from .cache import ResponseCache
from .config import DEFAULT_USER_AGENT, CrawlConfig
from .feeds import FEED_MIMES
from .safety import is_private_ip, resolves_private
from .stealth_detection_response import detect_block
from .stealth_fingerprint_headers import build_headers, crawler_profile, curl_options_for, get_profile
from .stealth_pacing import PacingManager, TokenBucket
from .stealth_proxy_sessions import ProxySessionPool
from .stealth_session_realism import SessionPool, profile_for
from .urls import host_of, normalize_url

RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504, 522, 524}
_CRED_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@")


def _redact_error(text: str) -> str:
    return _CRED_URL_RE.sub(r"\1***@", str(text or ""))
REDIRECT_STATUS = {301, 302, 303, 307, 308}
NON_RETRYABLE_ERRORS = {
    "too_large",
    "robots_disallowed",
    "redirect_loop",
    "too_many_redirects",
    "redirect_out_of_scope",
    "proxy_unavailable",
    "host_blocked",
    "private_address",
}


@dataclass
class FetchResult:
    url: str
    final_url: str = ""
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed_ms: float = 0.0
    error: str | None = None
    redirect_chain: list[str] = field(default_factory=list)
    content_type: str = ""
    truncated: bool = False
    retries: int = 0
    cached: bool = False
    not_modified: bool = False
    skipped: bool = False
    skip_reason: str = ""
    rendered: bool = False
    redirect_out_of_scope: bool = False
    ip: str | None = None
    http_version: str = ""
    raw_headers: Any = field(default=None, repr=False, compare=False)
    block: Any = field(default=None, repr=False, compare=False)
    retryable: bool | None = None
    backoff_seconds: float = 0.0
    retire_session: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None and 200 <= self.status < 300


def parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, dt.timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return None


@dataclass
class HostState:
    limit: int
    delay: float
    in_flight: int = 0
    next_allowed: float = 0.0
    latency_ema: float = 0.0
    consecutive_errors: int = 0
    requests: int = 0
    throttled: int = 0


class HostLimiter:
    """Per-host concurrency + delay with pacing, cooldowns and adaptive throttling."""

    def __init__(
        self,
        per_host_concurrency: int,
        delay: float,
        adaptive: bool,
        *,
        pacing: PacingManager | None = None,
        host_rules: list[str] | None = None,
        max_rpm_host: float = 0.0,
    ) -> None:
        self.per_host_concurrency = max(1, int(per_host_concurrency))
        self.base_delay = max(0.0, float(delay))
        self.adaptive = bool(adaptive)
        self.cond = asyncio.Condition()
        self.hosts: dict[str, HostState] = {}
        if pacing is None:
            rate = (max_rpm_host / 60.0) if max_rpm_host and max_rpm_host > 0 else 0.0
            pacing = PacingManager.from_config(
                SimpleNamespace(delay=self.base_delay, adaptive=self.adaptive, pacing_rate=rate)
            )
        self.pacing = pacing
        self.host_rules = list(host_rules or [])

    def _match_rule(self, host: str) -> tuple[float, int] | None:
        for raw in self.host_rules:
            parts = raw.rsplit(":", 2)
            if len(parts) != 3:
                continue
            pattern, delay_s, limit_s = parts
            try:
                delay_v = float(delay_s)
                limit_v = int(limit_s)
            except ValueError:
                continue
            if pattern.startswith("re:"):
                try:
                    if re.search(pattern[3:], host):
                        return delay_v, limit_v
                except re.error:
                    continue
            elif fnmatch.fnmatch(host, pattern):
                return delay_v, limit_v
        return None

    def _state(self, host: str) -> HostState:
        st = self.hosts.get(host)
        if st is None:
            limit = self.per_host_concurrency
            delay = self.base_delay
            rule = self._match_rule(host)
            if rule is not None:
                delay = max(delay, rule[0])
                limit = max(1, rule[1])
            st = HostState(limit=limit, delay=delay)
            self.hosts[host] = st
            if delay > self.base_delay:
                self.pacing.set_min_delay(host, delay)
        return st

    def set_delay(self, host: str, delay: float) -> None:
        st = self._state(host)
        st.delay = max(self.base_delay, delay)
        self.pacing.set_min_delay(host, delay)

    def pause(self, host: str, seconds: float) -> None:
        st = self._state(host)
        st.next_allowed = max(st.next_allowed, time.monotonic() + max(0.0, seconds))
        self.pacing.pause(host, seconds)

    def can_acquire(self, host: str) -> bool:
        st = self.hosts.get(host)
        if st is None:
            return True
        limit = min(st.limit, self.pacing.concurrency_limit(st.limit))
        return st.in_flight < limit and self.pacing.ready(host)

    async def acquire(self, host: str) -> None:
        async with self.cond:
            while True:
                st = self._state(host)
                now = time.monotonic()
                limit = min(st.limit, self.pacing.concurrency_limit(st.limit))
                if st.in_flight < limit:
                    wait = self.pacing.try_acquire(host, now)
                    if wait <= 0.0:
                        st.in_flight += 1
                        st.requests += 1
                        return
                    timeout = max(0.005, min(0.25, wait))
                else:
                    timeout = 0.25
                try:
                    await asyncio.wait_for(self.cond.wait(), timeout=timeout)
                except asyncio.TimeoutError:
                    pass

    async def release(
        self,
        host: str,
        status: int | None,
        elapsed: float,
        retry_after: float | None = None,
    ) -> None:
        async with self.cond:
            st = self._state(host)
            st.in_flight = max(0, st.in_flight - 1)
            if status is not None:
                st.latency_ema = elapsed if st.latency_ema == 0 else (0.8 * st.latency_ema + 0.2 * elapsed)
            self.pacing.on_response(host, status, elapsed, retry_after)
            if status is not None and 200 <= status < 400:
                st.consecutive_errors = 0
                cap = self.per_host_concurrency
                rule = self._match_rule(host)
                if rule is not None:
                    cap = min(cap, max(1, rule[1]))
                if self.adaptive and st.limit < cap:
                    st.limit += 1
            elif status is None or status in (429, 503):
                st.consecutive_errors += 1
                st.throttled += 1
                if self.adaptive and status == 429:
                    st.limit = max(1, st.limit - 1)
            elif status >= 500:
                st.consecutive_errors += 1
                st.throttled += 1
            self.cond.notify_all()

    def snapshot(self) -> dict[str, dict[str, float | int]]:
        pacing = self.pacing.snapshot()
        out: dict[str, dict[str, float | int]] = {}
        for host, st in self.hosts.items():
            p = pacing.get(host, {})
            out[host] = {
                "in_flight": st.in_flight,
                "limit": st.limit,
                "delay": round(max(st.delay, float(p.get("min_delay", 0.0) or 0.0)), 3),
                "requests": st.requests,
                "throttled": st.throttled,
                "latency_ms": round(st.latency_ema * 1000, 1),
                "rate": p.get("rate", 0.0),
                "current_rate": p.get("current_rate", 0.0),
                "effective_rate": p.get("effective_rate", 0.0),
                "cooldown": p.get("cooldown", 0.0),
                "next_wait": p.get("next_wait", 0.0),
                "blocks": p.get("blocks", 0),
                "errors": p.get("errors", 0),
            }
        return out


class Fetcher:
    def __init__(self, config: CrawlConfig) -> None:
        self.config = config
        self._build_profile()
        curl_options: dict[Any, Any] = {
            CurlOpt.MAXFILESIZE_LARGE: max(config.max_body_bytes * 8, 64 * 1024 * 1024),
            CurlOpt.MAXAGE_CONN: 30,
            CurlOpt.TCP_KEEPALIVE: 1,
        }
        curl_options.update(curl_options_for(self.profile))
        self.curl_options = curl_options
        rates: list[float] = []
        if config.pacing_rate > 0:
            rates.append(config.pacing_rate)
        if config.max_rpm_host > 0:
            rates.append(config.max_rpm_host / 60.0)
        rate = min(rates) if rates else 0.0
        self.pacing = PacingManager.from_config(
            config,
            rate=rate,
            backoff_base=config.backoff_base,
            backoff_cap=config.backoff_cap,
            backoff_mode=config.backoff_mode,
            max_retry_after=config.max_retry_after,
        )
        self.limiter = HostLimiter(
            config.per_host_concurrency,
            config.delay,
            config.adaptive,
            pacing=self.pacing,
            host_rules=config.host_rules,
            max_rpm_host=config.max_rpm_host,
        )
        self.sem = asyncio.Semaphore(config.concurrency)
        self.session = AsyncSession(
            max_clients=max(4, config.concurrency),
            impersonate=self.profile.impersonate or config.impersonate,
            default_headers=False,
            curl_options=curl_options,
        )
        self.requests = 0
        self.retries = 0
        self.bytes_downloaded = 0
        self.proxy_pool = (
            ProxySessionPool(
                config.proxies,
                strategy=config.proxy_strategy,
                sticky_ttl=config.proxy_sticky_ttl,
                sticky_max_requests=config.proxy_sticky_max_requests,
                failure_threshold=config.proxy_failure_threshold,
                base_cooldown=config.proxy_cooldown,
                max_cooldown=config.proxy_max_cooldown,
                impersonate=config.impersonate,
                max_clients=max(4, config.concurrency),
                curl_options=curl_options,
            )
            if config.proxies
            else None
        )
        self.sessions = (
            SessionPool(
                profile=profile_for(config.impersonate, user_agent=config.user_agent),
                max_uses=config.session_max_uses,
                rotate_on_block=config.rotate_on_block,
            )
            if config.session_realism
            else None
        )
        self.cache = ResponseCache(config.cache_dir, config.cache_ttl) if config.cache_dir else None
        self.rpm_bucket = (
            TokenBucket(
                max(config.max_rpm, 0.0) / 60.0,
                capacity=max(1.0, min(60.0, config.max_rpm / 60.0 * 2.0 + 1.0)),
            )
            if config.max_rpm and config.max_rpm > 0
            else None
        )
        self.validators: dict[str, tuple[str | None, str | None]] = {}
        self._custom_headers = config.parsed_headers()
        self._cookie_header = config.cookie_header()
        self._private_cache: dict[str, tuple[bool, float]] = {}
        self._closed = False

    def _private_permitted(self, host: str) -> bool:
        if self.config.block_private:
            return False
        if not self.config.allow_private:
            return False
        if not getattr(self.config, "_auto_private", False):
            return True
        seed_hosts = {host_of(str(seed)) for seed in self.config.seeds}
        if host in seed_hosts:
            return True
        loopback = {"localhost", "127.0.0.1", "::1"}
        return host in loopback and bool(seed_hosts & loopback)

    async def _private_blocked(self, url: str) -> bool:
        host = host_of(url)
        if not host:
            return False
        if self._private_permitted(host):
            return False
        cached = self._private_cache.get(host)
        if cached is not None and time.monotonic() - cached[1] < 60.0:
            return cached[0]
        private = await resolves_private(host)
        self._private_cache[host] = (private, time.monotonic())
        return private

    def _build_profile(self) -> None:
        cfg = self.config
        custom_ua = bool(cfg.user_agent) and cfg.user_agent != DEFAULT_USER_AGENT
        if cfg.impersonate and not custom_ua:
            self.profile = get_profile(
                cfg.impersonate,
                accept_language=cfg.stealth_accept_language,
                randomize=cfg.stealth_randomize,
            )
        else:
            self.profile = crawler_profile(
                cfg.user_agent,
                accept_language=cfg.stealth_accept_language or "en-US,en;q=0.9",
            )

    def set_validators(self, validators: dict[str, tuple[str | None, str | None]]) -> None:
        self.validators = dict(validators or {})

    def _allowed_mimes(self) -> list[str]:
        allowed = list(self.config.allowed_content_types)
        if self.config.js_crawl:
            for mime in ("application/javascript", "text/javascript", "application/x-javascript"):
                if mime not in allowed:
                    allowed.append(mime)
        if self.config.feeds:
            for mime in FEED_MIMES:
                if mime not in allowed:
                    allowed.append(mime)
        return allowed

    def _headers(
        self,
        url: str,
        referer: str | None = None,
        *,
        user_activated: bool = True,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        merged: dict[str, str] = dict(self._custom_headers)
        extra = dict(extra or {})
        jar_cookie = extra.pop("Cookie", None) or extra.pop("cookie", None)
        cookie_parts = [part for part in (self._cookie_header, jar_cookie) if part]
        if cookie_parts and "cookie" not in {k.lower() for k in merged}:
            merged["Cookie"] = "; ".join(cookie_parts)
        if extra:
            merged.update(extra)
        return build_headers(
            self.profile,
            url=url,
            referer=referer,
            user_activated=user_activated,
            dnt=self.config.stealth_dnt,
            sec_gpc=True if self.config.stealth_sec_gpc else None,
            extra=merged or None,
        )

    @staticmethod
    def _abort(resp: object) -> None:
        quit_now = getattr(resp, "quit_now", None)
        if quit_now is not None:
            try:
                quit_now.set()
            except Exception:
                pass

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                await self.session.close()
            except Exception:
                pass
            if self.proxy_pool is not None:
                try:
                    await self.proxy_pool.close()
                except Exception:
                    pass

    async def _request_once(
        self,
        url: str,
        max_bytes: int,
        method: str,
        *,
        session: Any = None,
        referrer: str | None = None,
        direct: bool = False,
        dest: str = "document",
        user_activated: bool = True,
        attempt: int = 0,
        gate: bool = True,
    ) -> FetchResult:
        started = time.monotonic()
        host = host_of(url)
        if self.cache is not None and method == "GET":
            cached = self.cache.get(url)
            if cached is not None:
                return FetchResult(
                    url=url,
                    final_url=url,
                    status=cached.status,
                    headers=cached.headers,
                    body=cached.body,
                    elapsed_ms=0.0,
                    content_type=cached.headers.get("content-type", ""),
                    cached=True,
                )
        status: int | None = None
        headers: dict[str, str] = {}
        body = b""
        truncated = False
        error: str | None = None
        skipped = False
        skip_reason = ""
        not_modified = False
        resp: object | None = None
        raw_headers: Any = None
        ip: str | None = None
        http_version = ""
        endpoint = self.proxy_pool.acquire(host) if self.proxy_pool is not None else None
        if self.proxy_pool is not None and endpoint is None:
            return FetchResult(url=url, final_url=url, error="proxy_unavailable")
        session_obj = self.proxy_pool.session_for(endpoint) if endpoint is not None else self.session
        connect_timeout = min(self.config.connect_timeout, self.config.timeout)
        read_timeout = self.config.timeout
        total_timeout = max(self.config.timeout * 2.0, self.config.timeout + 5.0)
        extra: dict[str, str] = {}
        if self.config.recheck and url in self.validators:
            etag, last_modified = self.validators[url]
            if etag:
                extra["If-None-Match"] = etag
            if last_modified:
                extra["If-Modified-Since"] = last_modified
        elif self.sessions is not None and session is not None and self.config.conditional_requests:
            extra.update(self.sessions.cache.conditional_headers(session.id, url, method))
        if endpoint is None and self.sessions is not None and session is not None:
            cookie = session.cookies.cookie_header(url)
            if cookie:
                extra["Cookie"] = cookie
        try:
            async with self.sem:
                if self.rpm_bucket is not None:
                    wait = self.rpm_bucket.reserve()
                    if wait > 0:
                        await asyncio.sleep(wait)
                async with asyncio.timeout(total_timeout):
                    self.requests += 1
                    kwargs: dict[str, object] = {
                        "headers": self._headers(url, referrer, user_activated=user_activated, extra=extra or None),
                        "timeout": (connect_timeout, read_timeout),
                        "allow_redirects": False,
                        "stream": True,
                        "accept_encoding": self.profile.accept_encoding or "gzip, deflate, br, zstd",
                    }
                    if endpoint is None:
                        kwargs["discard_cookies"] = True
                    resp = await session_obj.request(method, url, **kwargs)
                    status = resp.status_code
                    raw_headers = resp.headers
                    headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
                    ip = getattr(resp, "primary_ip", None)
                    http_version = str(getattr(resp, "http_version", "") or "")
                    mime = headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    if (
                        gate
                        and method != "HEAD"
                        and self.config.mode != "ids"
                        and status is not None
                        and 200 <= status < 300
                        and mime
                        and mime not in self._allowed_mimes()
                    ):
                        skipped = True
                        skip_reason = f"content_type:{mime}"
                        self._abort(resp)
                        await resp.aclose()
                        resp = None
                    else:
                        chunks: list[bytes] = []
                        total = 0
                        if method != "HEAD":
                            async for chunk in resp.aiter_content():
                                if not chunk:
                                    continue
                                remaining = max_bytes - total
                                if len(chunk) > remaining:
                                    chunks.append(chunk[:remaining])
                                    total += remaining
                                    truncated = True
                                    break
                                chunks.append(chunk)
                                total += len(chunk)
                        body = b"".join(chunks)
                        if truncated:
                            self._abort(resp)
                        await resp.aclose()
                        resp = None
        except TimeoutError:
            error = "timeout"
        except Exception as exc:  # noqa: BLE001 - network errors are data here
            text = str(exc)
            if "curl: (63" in text or "CURLE_FILESIZE_EXCEEDED" in text:
                error = "too_large"
                truncated = True
            else:
                error = _redact_error(f"{type(exc).__name__}: {exc}")
        finally:
            if resp is not None:
                self._abort(resp)
                try:
                    await asyncio.shield(resp.aclose())
                except BaseException:
                    pass
        if (
            error is None
            and ip
            and self.proxy_pool is None
            and not self._private_permitted(host)
            and is_private_ip(str(ip))
        ):
            error = "private_address"
            body = b""
            truncated = False
        elapsed = time.monotonic() - started
        signal = detect_block(status, headers, body) if error is None and status is not None else None
        if self.proxy_pool is not None and endpoint is not None:
            outcome = None
            if signal is not None and signal.is_block and status is not None and 200 <= status < 300:
                outcome = "host_block"
            self.proxy_pool.report(
                endpoint,
                status=status,
                error=error,
                latency_ms=elapsed * 1000.0,
                host=host,
                outcome=outcome,
            )
        if error is None and not skipped:
            self.bytes_downloaded += len(body)
        result = FetchResult(
            url=url,
            final_url=url,
            status=status,
            headers=headers,
            body=body,
            elapsed_ms=elapsed * 1000.0,
            error=error,
            content_type=headers.get("content-type", ""),
            truncated=truncated,
            skipped=skipped,
            skip_reason=skip_reason,
            ip=ip,
            http_version=http_version,
            raw_headers=raw_headers,
            block=signal,
        )
        if self.sessions is not None and session is not None and error is None and status is not None and not skipped:
            decision = self.sessions.record_response(
                session,
                url,
                status=status,
                headers=raw_headers if raw_headers is not None else headers,
                body=body,
                method=method,
                attempt=attempt,
            )
            result.retryable = decision.retryable
            result.backoff_seconds = decision.backoff_seconds
            result.retire_session = decision.retire_session
            if decision.kind == "not_modified":
                result.not_modified = True
                cached = decision.cached_response
                if cached is not None:
                    result.body = cached.body
                    merged = dict(cached.headers)
                    merged.update(headers)
                    result.headers = merged
                    result.content_type = merged.get("content-type", cached.content_type)
        if (
            self.cache is not None
            and method == "GET"
            and error is None
            and not skipped
            and not truncated
            and status is not None
            and status != 304
            and not result.not_modified
            and not (signal is not None and (signal.is_block or signal.is_soft_404))
        ):
            self.cache.put(url, status, headers, body)
        return result

    async def _request_with_retries(
        self,
        url: str,
        max_bytes: int,
        method: str,
        *,
        session: Any = None,
        referrer: str | None = None,
        direct: bool = False,
        dest: str = "document",
        user_activated: bool = True,
        gate: bool = True,
    ) -> FetchResult:
        attempts = self.config.max_retries + 1
        last: FetchResult | None = None
        host = host_of(url)
        for attempt in range(attempts):
            result = await self._request_once(
                url,
                max_bytes,
                method,
                session=session,
                referrer=referrer,
                direct=direct,
                dest=dest,
                user_activated=user_activated,
                attempt=attempt,
                gate=gate,
            )
            result.retries = attempt
            last = result
            if result.retire_session and self.sessions is not None and attempt < attempts - 1:
                session = self.sessions.session_for(url, new=True)
            transient = (
                (result.error is not None and result.error not in NON_RETRYABLE_ERRORS)
                or (result.status in self.config.retry_status)
                or bool(result.retryable)
            )
            if result.error == "proxy_unavailable" and self.proxy_pool is not None and self.proxy_pool.usable_count(host) > 0:
                transient = True
            if (
                result.status == 403
                and self.proxy_pool is not None
                and self.proxy_pool.usable_count(host) > 0
                and attempt < attempts - 1
            ):
                transient = True
            if not transient or attempt >= attempts - 1:
                return result
            self.retries += 1
            retry_after = parse_retry_after(result.headers.get("retry-after"))
            backoff = self.pacing.retry_delay(host, attempt, retry_after)
            if result.backoff_seconds:
                backoff = max(backoff, min(result.backoff_seconds, self.config.max_retry_after))
            if result.status in (429, 503):
                self.pacing.pause(host, backoff)
            await asyncio.sleep(backoff)
        return last or FetchResult(url=url, error="no attempt made")

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int | None = None,
        method: str = "GET",
        check_url: Callable[[str], Awaitable[bool]] | None = None,
        check_scope: Callable[[str], bool] | None = None,
        reserved: bool = False,
        referrer: str | None = None,
        direct: bool | None = None,
        dest: str = "document",
        gate: bool = True,
        bypass_limiter: bool = False,
    ) -> FetchResult:
        """Fetch *url*, following redirects manually and checking each hop.

        When ``reserved`` is true the caller already holds a host slot from
        ``limiter.acquire()`` and is responsible for releasing it. When
        ``bypass_limiter`` is true (robots.txt / sitemap side fetches) the
        per-host limiter is skipped so a full host slot cannot deadlock.
        """
        cap = max_bytes if max_bytes is not None else self.config.max_body_bytes
        host = host_of(url)
        acquired_here = False
        held_host: str | None = None
        if not bypass_limiter:
            if reserved:
                held_host = host
            else:
                await self.limiter.acquire(host)
                acquired_here = True
                held_host = host
        chain: list[str] = []
        current = url
        current_method = method
        final: FetchResult | None = None
        session = self.sessions.session_for(url) if self.sessions is not None else None
        is_direct = (referrer is None) if direct is None else bool(direct)
        try:
            for hop in range(self.config.max_redirects + 1):
                if await self._private_blocked(current):
                    final = FetchResult(
                        url=url,
                        final_url=current,
                        status=None,
                        error="private_address",
                        redirect_chain=chain,
                    )
                    return final
                if check_url is not None:
                    try:
                        allowed = await check_url(current)
                    except Exception:
                        allowed = False
                    if not allowed:
                        final = FetchResult(
                            url=url,
                            final_url=current,
                            status=None,
                            error="robots_disallowed",
                            redirect_chain=chain,
                        )
                        return final
                if hop > 0 and check_scope is not None:
                    try:
                        in_scope = check_scope(current)
                    except Exception:
                        in_scope = False
                    if not in_scope:
                        final = FetchResult(
                            url=url,
                            final_url=current,
                            status=None,
                            error="redirect_out_of_scope",
                            redirect_chain=chain,
                            redirect_out_of_scope=True,
                        )
                        return final
                hop_host = host_of(current)
                hop_acquired = False
                if not bypass_limiter and hop_host != held_host:
                    await self.limiter.acquire(hop_host)
                    hop_acquired = True
                result: FetchResult | None = None
                try:
                    result = await self._request_with_retries(
                        current,
                        cap,
                        current_method,
                        session=session,
                        referrer=referrer,
                        direct=is_direct,
                        dest=dest,
                        user_activated=(hop == 0),
                        gate=gate,
                    )
                finally:
                    if hop_acquired:
                        hop_status = result.status if result is not None else None
                        hop_elapsed = (result.elapsed_ms / 1000.0) if result is not None else 0.0
                        hop_retry_after = (
                            parse_retry_after(result.headers.get("retry-after")) if result is not None else None
                        )
                        await self.limiter.release(hop_host, hop_status, hop_elapsed, hop_retry_after)
                if result is None:
                    final = FetchResult(url=url, final_url=current, error="no_response", redirect_chain=chain)
                    return final
                result.url = url
                result.final_url = current
                if result.status in REDIRECT_STATUS and result.headers.get("location"):
                    if not self.config.follow_redirects or hop >= self.config.max_redirects:
                        result.redirect_chain = chain
                        if hop >= self.config.max_redirects:
                            result.error = "too_many_redirects"
                        final = result
                        return final
                    try:
                        nxt = normalize_url(urljoin(current, result.headers["location"]))
                    except ValueError:
                        nxt = None
                    if nxt is None or nxt == current or nxt in chain:
                        result.error = "redirect_loop"
                        result.redirect_chain = chain
                        final = result
                        return final
                    chain.append(current)
                    current = nxt
                    if result.status == 303:
                        current_method = "GET"
                    continue
                result.redirect_chain = chain
                final = result
                return final
            final = FetchResult(url=url, final_url=current, error="too_many_redirects", redirect_chain=chain)
            return final
        finally:
            if acquired_here:
                status = final.status if final is not None else None
                elapsed = (final.elapsed_ms / 1000.0) if final is not None else 0.0
                retry_after = parse_retry_after(final.headers.get("retry-after")) if final is not None else None
                await self.limiter.release(host, status, elapsed, retry_after)
