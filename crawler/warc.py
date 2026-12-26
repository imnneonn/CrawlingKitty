"""WARC/1.1 and CDXJ export (stdlib only).

Each record is written as its own gzip member so offsets are stable and the
archive is range-readable. ``WarcWriter`` can also run in CDX-only mode (no
WARC path) to emit a Common Crawl-style CDXJ index for the crawl.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

REASONS = {
    200: "OK",
    201: "Created",
    202: "Accepted",
    204: "No Content",
    301: "Moved Permanently",
    302: "Found",
    303: "See Other",
    304: "Not Modified",
    307: "Temporary Redirect",
    308: "Permanent Redirect",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    410: "Gone",
    429: "Too Many Requests",
    451: "Unavailable For Legal Reasons",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}


def sha1_digest(data: bytes) -> str:
    return "sha1:" + base64.b32encode(hashlib.sha1(data or b"").digest()).decode("ascii")


def surt(url: str) -> str:
    """Sort-friendly URI Reordering Transform (``https://www.example.com/a`` -> ``com,example)/a``)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if ":" in host:
        host_part = f"[{host}]"
    else:
        labels = [label for label in host.split(".") if label]
        host_part = ",".join(reversed(labels))
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and not ((parts.scheme == "http" and port == 80) or (parts.scheme == "https" and port == 443)):
        host_part += f":{port}"
    out = host_part + ")" + (parts.path or "/")
    if parts.query:
        out += "?" + parts.query
    return out


def _warc_date(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _cdx_timestamp(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y%m%d%H%M%S")


def _clean_line(value: object) -> str:
    return str(value).replace("\r", " ").replace("\n", " ")


_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
}


def _redact_header_value(name: str, value: object) -> str:
    if str(name).strip().lower() in _SENSITIVE_HEADERS:
        return "***"
    return _clean_line(value)


def _http_block(status: int, headers: dict[str, str], body: bytes) -> bytes:
    reason = REASONS.get(int(status), "Unknown")
    lines = [f"HTTP/1.1 {int(status)} {reason}"]
    for name, value in (headers or {}).items():
        if str(name).lower() in ("content-length", "transfer-encoding", "connection"):
            continue
        lines.append(f"{_clean_line(name)}: {_redact_header_value(name, value)}")
    lines.append(f"Content-Length: {len(body or b'')}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1", errors="replace")
    return head + (body or b"")


class WarcWriter:
    def __init__(
        self,
        path: str | None,
        *,
        cdx_path: str | None = None,
        max_size: int = 0,
        tool: str = "CrawlingKitty/1.0",
        user_agent: str = "",
    ) -> None:
        self.path = path or ""
        self._base_path = self.path
        self.cdx_path = cdx_path
        self.max_size = max(0, int(max_size))
        self.tool = tool
        self.user_agent = user_agent
        self._fh = None
        self._cdx_fh = None
        self._size = 0
        self._part = 1
        self.records = 0

    def open(self) -> None:
        if self.path:
            parent = os.path.dirname(os.path.abspath(self.path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            self._fh = open(self.path, "ab")
            self._size = os.path.getsize(self.path)
            self._write_record(self._warcinfo_record())
        if self.cdx_path:
            parent = os.path.dirname(os.path.abspath(self.cdx_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            self._cdx_fh = open(self.cdx_path, "a", encoding="utf-8")

    def close(self) -> None:
        for fh in (self._fh, self._cdx_fh):
            if fh is not None:
                try:
                    fh.flush()
                    fh.close()
                except OSError:
                    pass
        self._fh = None
        self._cdx_fh = None

    def _warcinfo_record(self) -> bytes:
        body = (
            f"software: {_clean_line(self.tool)}\r\n"
            f"format: WARC File Format 1.1\r\n"
            f"conformsTo: http://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/\r\n"
        )
        if self.user_agent:
            body += f"http-header-user-agent: {_clean_line(self.user_agent)}\r\n"
        body_bytes = body.encode("utf-8")
        headers = [
            "WARC/1.1",
            "WARC-Type: warcinfo",
            f"WARC-Record-ID: <urn:uuid:{uuid.uuid4()}>",
            f"WARC-Date: {_warc_date()}",
            f"WARC-Filename: {_clean_line(os.path.basename(self.path))}",
            "Content-Type: application/warc-fields",
            f"Content-Length: {len(body_bytes)}",
        ]
        return ("\r\n".join(headers) + "\r\n\r\n").encode("utf-8") + body_bytes + b"\r\n\r\n"

    def _write_record(self, record: bytes) -> tuple[int, int]:
        member = gzip.compress(record, mtime=0)
        offset = self._size
        self._fh.write(member)
        self._fh.flush()
        self._size += len(member)
        self.records += 1
        return offset, len(member)

    def _rotate_if_needed(self, estimate: int) -> None:
        if not self.path or not self.max_size or self._fh is None:
            return
        if self._size > 0 and self._size + estimate > self.max_size:
            self._fh.close()
            self._part += 1
            base, ext = os.path.splitext(self._base_path)
            self.path = f"{base}-{self._part:05d}{ext}"
            self._fh = open(self.path, "ab")
            self._size = os.path.getsize(self.path)
            self._write_record(self._warcinfo_record())

    def write_exchange(
        self,
        url: str,
        status: int | None,
        headers: dict[str, str] | None,
        body: bytes,
        *,
        request_headers: dict[str, str] | None = None,
        ip: str | None = None,
        timestamp: float | None = None,
        mime: str = "",
    ) -> dict[str, object]:
        """Write request + response records (WARC) and/or a CDXJ line."""
        ts = timestamp if timestamp is not None else time.time()
        status_int = int(status) if status is not None else 0
        body = body or b""
        headers = headers or {}
        info: dict[str, object] = {
            "urlkey": surt(url),
            "timestamp": _cdx_timestamp(ts),
            "url": url,
            "mime": mime or (headers.get("content-type", "").split(";", 1)[0].strip().lower()),
            "status": status_int,
            "digest": sha1_digest(body),
            "length": 0,
            "offset": 0,
            "filename": "",
        }
        if self._fh is not None and status is not None:
            req_id = f"<urn:uuid:{uuid.uuid4()}>"
            resp_id = f"<urn:uuid:{uuid.uuid4()}>"
            date = _warc_date(ts)
            if request_headers is not None:
                req_lines = [f"GET {_clean_line(urlsplit(url).path or '/')}{('?' + _clean_line(urlsplit(url).query)) if urlsplit(url).query else ''} HTTP/1.1"]
                for name, value in request_headers.items():
                    req_lines.append(f"{_clean_line(name)}: {_redact_header_value(name, value)}")
                req_block = ("\r\n".join(req_lines) + "\r\n\r\n").encode("iso-8859-1", errors="replace")
                req_headers = [
                    "WARC/1.1",
                    "WARC-Type: request",
                    f"WARC-Record-ID: {req_id}",
                    f"WARC-Date: {date}",
                    f"WARC-Target-URI: {_clean_line(url)}",
                    f"WARC-Concurrent-To: {resp_id}",
                    "Content-Type: application/http; msgtype=request",
                    f"Content-Length: {len(req_block)}",
                ]
                self._rotate_if_needed(len(req_block) + 512)
                self._write_record(("\r\n".join(req_headers) + "\r\n\r\n").encode("utf-8") + req_block + b"\r\n\r\n")
            http_block = _http_block(status_int, headers, body)
            resp_headers = [
                "WARC/1.1",
                "WARC-Type: response",
                f"WARC-Record-ID: {resp_id}",
                f"WARC-Date: {date}",
                f"WARC-Target-URI: {_clean_line(url)}",
            ]
            if ip:
                resp_headers.append(f"WARC-IP-Address: {_clean_line(ip)}")
            resp_headers += [
                f"WARC-Block-Digest: {sha1_digest(http_block)}",
                f"WARC-Payload-Digest: {sha1_digest(body)}",
                "Content-Type: application/http; msgtype=response",
                f"Content-Length: {len(http_block)}",
            ]
            record = ("\r\n".join(resp_headers) + "\r\n\r\n").encode("utf-8") + http_block + b"\r\n\r\n"
            self._rotate_if_needed(len(record) + 512)
            offset, length = self._write_record(record)
            info["offset"] = offset
            info["length"] = length
            info["filename"] = os.path.basename(self.path)
        if self._cdx_fh is not None:
            line = {
                "url": info["url"],
                "mime": info["mime"],
                "status": info["status"],
                "digest": info["digest"],
                "length": info["length"],
                "offset": info["offset"],
                "filename": info["filename"],
            }
            self._cdx_fh.write(f"{_clean_line(info['urlkey'])} {info['timestamp']} {json.dumps(line, separators=(',', ':'))}\n")
            self._cdx_fh.flush()
        return info
