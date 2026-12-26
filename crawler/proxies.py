"""Proxy list handling: normalisation, rotation and simple health tracking."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

PROXY_SCHEMES = ("http", "https", "socks4", "socks5", "socks5h")


def normalize_proxy(raw: str) -> str | None:
    """Normalise one proxy entry; return ``None`` for blanks/comments/invalid."""
    value = (raw or "").strip()
    if not value or value.startswith("#"):
        return None
    if "://" not in value:
        value = "http://" + value
    scheme, rest = value.split("://", 1)
    scheme = scheme.lower()
    if scheme not in PROXY_SCHEMES:
        return None
    rest = rest.strip()
    if not rest or rest.startswith("/"):
        return None
    return f"{scheme}://{rest}"


def load_proxy_file(path: str) -> list[str]:
    out: list[str] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                norm = normalize_proxy(line)
                if norm:
                    out.append(norm)
    except OSError as exc:
        raise ValueError(f"cannot read proxy file: {exc}") from exc
    return out


@dataclass
class ProxyState:
    url: str
    requests: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    disabled_until: float = 0.0


class ProxyPool:
    """Round-robin proxy pool with cooldown after repeated connection failures."""

    def __init__(self, proxies: list[str], cooldown: float = 30.0, max_failures: int = 3) -> None:
        self._lock = threading.Lock()
        self.states = [ProxyState(url=p) for p in proxies]
        self._index = 0
        self.cooldown = cooldown
        self.max_failures = max_failures

    def __bool__(self) -> bool:
        return bool(self.states)

    def __len__(self) -> int:
        return len(self.states)

    def acquire(self) -> str | None:
        if not self.states:
            return None
        now = time.monotonic()
        with self._lock:
            n = len(self.states)
            for _ in range(n):
                st = self.states[self._index % n]
                self._index = (self._index + 1) % n
                if st.disabled_until <= now:
                    st.requests += 1
                    return st.url
            st = min(self.states, key=lambda s: s.disabled_until)
            st.requests += 1
            return st.url

    def report(self, proxy: str | None, ok: bool) -> None:
        if not proxy:
            return
        with self._lock:
            for st in self.states:
                if st.url == proxy:
                    if ok:
                        st.consecutive_failures = 0
                    else:
                        st.failures += 1
                        st.consecutive_failures += 1
                        if st.consecutive_failures >= self.max_failures:
                            st.disabled_until = time.monotonic() + self.cooldown
                            st.consecutive_failures = 0
                    break

    def snapshot(self) -> dict[str, dict[str, float | int]]:
        from .config import _redact_proxy

        now = time.monotonic()
        with self._lock:
            return {
                _redact_proxy(st.url): {
                    "requests": st.requests,
                    "failures": st.failures,
                    "cooldown": round(max(0.0, st.disabled_until - now), 1),
                }
                for st in self.states
            }
