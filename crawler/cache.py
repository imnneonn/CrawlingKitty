"""On-disk HTTP response cache (replay + TTL) for fast, polite re-runs.

Entries are keyed by the SHA-256 of the normalised URL and stored as a small
JSON metadata file plus a raw body file. Corrupt or expired entries are
dropped and treated as misses; 5xx responses and ``Cache-Control: no-store``
are never cached.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field


@dataclass
class CachedResponse:
    url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    stored_at: float = 0.0


class ResponseCache:
    def __init__(self, directory: str, ttl: float = 3600.0) -> None:
        self.directory = directory
        self.ttl = max(0.0, float(ttl))
        self.hits = 0
        self.misses = 0
        self.stores = 0
        self.corrupt = 0
        os.makedirs(self.directory, exist_ok=True)

    @staticmethod
    def _key(url: str) -> str:
        return hashlib.sha256(url.encode("utf-8")).hexdigest()

    def _paths(self, key: str) -> tuple[str, str]:
        return (
            os.path.join(self.directory, key + ".json"),
            os.path.join(self.directory, key + ".body"),
        )

    def _drop(self, key: str) -> None:
        for path in self._paths(key):
            try:
                os.remove(path)
            except OSError:
                pass

    def get(self, url: str) -> CachedResponse | None:
        key = self._key(url)
        meta_path, body_path = self._paths(key)
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
            if not isinstance(meta, dict) or meta.get("url") != url:
                raise ValueError("bad cache metadata")
            stored_at = float(meta.get("stored_at") or 0.0)
            if self.ttl > 0 and time.time() - stored_at > self.ttl:
                self.misses += 1
                return None
            status = int(meta["status"])
            raw_headers = meta.get("headers") or {}
            if not isinstance(raw_headers, dict):
                raise ValueError("bad cache headers")
            headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}
            with open(body_path, "rb") as fh:
                body = fh.read()
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
            self.corrupt += 1
            self._drop(key)
            self.misses += 1
            return None
        self.hits += 1
        return CachedResponse(url=url, status=status, headers=headers, body=body, stored_at=stored_at)

    def put(self, url: str, status: int | None, headers: dict[str, str] | None, body: bytes) -> None:
        if status is None or not (200 <= int(status) < 400) or int(status) == 304:
            return
        sensitive = {"set-cookie", "cookie", "authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token"}
        clean = {
            str(k).lower(): str(v)
            for k, v in (headers or {}).items()
            if str(k).lower() not in sensitive
        }
        if "no-store" in clean.get("cache-control", "").lower():
            return
        key = self._key(url)
        meta_path, body_path = self._paths(key)
        meta = {"url": url, "status": int(status), "headers": clean, "stored_at": time.time()}
        try:
            tmp_meta = meta_path + ".tmp"
            with open(tmp_meta, "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
            os.replace(tmp_meta, meta_path)
            tmp_body = body_path + ".tmp"
            with open(tmp_body, "wb") as fh:
                fh.write(body or b"")
            os.replace(tmp_body, body_path)
            self.stores += 1
        except OSError:
            pass

    def stats(self) -> dict[str, int]:
        return {"hits": self.hits, "misses": self.misses, "stores": self.stores, "corrupt": self.corrupt}
