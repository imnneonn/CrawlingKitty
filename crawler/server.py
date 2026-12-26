"""Local web server + JSON/SSE API for the crawler GUI."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import queue
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .config import CrawlConfig
from .engine import CrawlEngine
from .extract import parse_extract_specs
from .fetcher import Fetcher
from .parser import parse_html
from .storage import sanitize_csv_value
from .urls import normalize_url

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}


class EventHub:
    def __init__(self, history: int = 500) -> None:
        self._subs: list[queue.Queue] = []
        self._lock = threading.Lock()
        self._history: deque[tuple[int, dict[str, Any]]] = deque(maxlen=history)
        self._next_id = 1

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=1000)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            try:
                self._subs.remove(q)
            except ValueError:
                pass

    def publish(self, event: dict[str, Any]) -> None:
        with self._lock:
            eid = self._next_id
            self._next_id += 1
            self._history.append((eid, event))
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait((eid, event))
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait((eid, event))
                except Exception:
                    pass

    def replay(self, last_id: int) -> list[tuple[int, dict[str, Any]]]:
        with self._lock:
            return [(eid, event) for eid, event in self._history if eid > last_id]


class AppState:
    def __init__(self) -> None:
        self.hub = EventHub()
        self.lock = threading.Lock()
        self.engine: CrawlEngine | None = None

    def current(self) -> CrawlEngine | None:
        with self.lock:
            return self.engine

    def start(self, config: CrawlConfig) -> CrawlEngine:
        with self.lock:
            if self.engine is not None and self.engine.state in ("running", "paused", "stopping"):
                raise RuntimeError("a crawl is already running")
            engine = CrawlEngine(config)
            engine.on_event = self.hub.publish
            self.engine = engine
        engine.start()
        return engine


class Handler(BaseHTTPRequestHandler):
    server_version = f"CrawlingKitty/{__version__}"
    protocol_version = "HTTP/1.1"
    timeout = 30
    _SECURITY_HEADERS = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        ),
    }

    @property
    def app(self) -> AppState:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        if os.environ.get("WEBCRAWLER_DEBUG"):
            super().log_message(fmt, *args)

    # ------------------------------------------------------------- utilities
    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in self._SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_bytes(self, body: bytes, content_type: str, status: int = 200, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in self._SECURITY_HEADERS.items():
            self.send_header(key, value)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._bad_length = True
            self.close_connection = True
            return b""
        if length < 0:
            self._bad_length = True
            self.close_connection = True
            return b""
        if length <= 0:
            return b""
        if length > 1024 * 1024:
            self._body_too_large = True
            self.close_connection = True
            return b""
        keep = length
        chunks: list[bytes] = []
        remaining = keep
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        excess = length - keep
        while excess > 0:
            chunk = self.rfile.read(min(excess, 65536))
            if not chunk:
                break
            excess -= len(chunk)
        return b"".join(chunks)

    def _read_json(self) -> dict[str, Any]:
        raw = self._read_body()
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _serve_static(self, rel_path: str) -> None:
        try:
            safe = os.path.normpath(rel_path).lstrip(os.sep)
            if not safe or safe.startswith("..") or os.path.isabs(safe) or "\x00" in safe:
                self._send_json({"error": "bad path"}, 400)
                return
            full = os.path.join(WEB_DIR, safe)
            root = os.path.realpath(WEB_DIR)
            real = os.path.realpath(full)
            if not (real == root or real.startswith(root + os.sep)):
                self._send_json({"error": "bad path"}, 400)
                return
            if not os.path.isfile(real):
                self._send_json({"error": "not found"}, 404)
                return
            ext = os.path.splitext(real)[1].lower()
            ctype = CONTENT_TYPES.get(ext, "application/octet-stream")
            with open(real, "rb") as fh:
                body = fh.read()
        except (OSError, ValueError):
            self._send_json({"error": "not found"}, 404)
            return
        self._send_bytes(body, ctype)

    def _allowed_hosts(self) -> set[str]:
        bind = str(getattr(self.server, "bind_host", "127.0.0.1") or "127.0.0.1").lower()
        hosts = {"127.0.0.1", "localhost", "::1"}
        if bind not in ("0.0.0.0", "::", ""):
            hosts.add(bind)
        return hosts

    @staticmethod
    def _host_from_header(value: str) -> str:
        value = (value or "").strip()
        if not value:
            return ""
        try:
            return (urlsplit("//" + value).hostname or "").lower()
        except ValueError:
            return ""

    @staticmethod
    def _host_is_ip_or_localhost(host: str) -> bool:
        host = (host or "").strip().lower().strip("[]")
        if not host:
            return False
        if host in ("localhost", "::1"):
            return True
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _check_request_origin(self) -> bool:
        bind = str(getattr(self.server, "bind_host", "127.0.0.1") or "127.0.0.1").lower()
        wildcard = bind in ("0.0.0.0", "::", "")
        allowed = self._allowed_hosts()
        host_header = self.headers.get("Host")
        host = self._host_from_header(host_header or "")
        if host_header is not None:
            if wildcard:
                if not self._host_is_ip_or_localhost(host):
                    return False
            elif host not in allowed:
                return False
        origin = self.headers.get("Origin")
        if origin:
            if origin.strip().lower() == "null":
                return False
            try:
                oparts = urlsplit(origin)
            except ValueError:
                return False
            ohost = (oparts.hostname or "").lower()
            if wildcard:
                if not self._host_is_ip_or_localhost(ohost):
                    return False
            elif ohost not in allowed:
                return False
            if host:
                try:
                    hparts = urlsplit("//" + (host_header or ""))
                    hport = hparts.port or 80
                except ValueError:
                    return False
                oport = oparts.port or (443 if oparts.scheme.lower() == "https" else 80)
                if ohost != host or oport != hport:
                    return False
        return True

    # ------------------------------------------------------------------ GET
    def do_GET(self) -> None:  # noqa: N802
        if not self._check_request_origin():
            self._send_json({"error": "forbidden"}, 403)
            return
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query)
        if path in ("/", "/index.html"):
            self._serve_static("index.html")
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/") :])
            return
        if path == "/api/health":
            self._send_json({"ok": True, "version": __version__})
            return
        if path == "/api/state":
            engine = self.app.current()
            if engine is None:
                self._send_json({"state": "idle", "stats": {}, "results": [], "logs": [], "config": None})
            else:
                self._send_json(engine.snapshot())
            return
        if path == "/api/results":
            engine = self.app.current()
            if engine is None:
                self._send_json({"total": 0, "items": []})
                return
            try:
                offset = max(0, int((query.get("offset") or ["0"])[0] or 0))
                limit = min(1000, max(1, int((query.get("limit") or ["100"])[0] or 100)))
            except ValueError:
                self._send_json({"error": "bad offset/limit"}, 400)
                return
            q = (query.get("q") or [""])[0]
            self._send_json(engine.get_results(offset, limit, q))
            return
        if path == "/api/result":
            engine = self.app.current()
            url = (query.get("url") or [""])[0]
            if engine is None or not url:
                self._send_json({"error": "not found"}, 404)
                return
            record = engine.get_result(url)
            if record is None:
                self._send_json({"error": "not found"}, 404)
                return
            self._send_json(record)
            return
        if path == "/api/export":
            hits_only = (query.get("hits") or ["0"])[0].lower() in ("1", "true", "yes")
            self._handle_export((query.get("format") or ["jsonl"])[0], hits_only)
            return
        if path == "/api/report":
            engine = self.app.current()
            if engine is None:
                self._send_json({"error": "no crawl yet"}, 404)
                return
            self._send_json(engine.build_report())
            return
        if path == "/api/events":
            self._handle_sse()
            return
        self._send_json({"error": "not found"}, 404)

    # ----------------------------------------------------------------- POST
    def do_POST(self) -> None:  # noqa: N802
        if not self._check_request_origin():
            self.close_connection = True
            self._send_json({"error": "forbidden"}, 403)
            return
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self.close_connection = True
            self._send_json({"ok": False, "error": "Content-Type must be application/json"}, 415)
            return
        self._body_too_large = False
        self._bad_length = False
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._send_json({"ok": False, "error": "Transfer-Encoding is not supported"}, 400)
            return
        parts = urlsplit(self.path)
        path = parts.path
        data = self._read_json()
        if self._body_too_large:
            self._send_json({"ok": False, "error": "request body too large"}, 413)
            return
        if self._bad_length:
            self._send_json({"ok": False, "error": "invalid Content-Length"}, 400)
            return
        if path == "/api/start":
            config_data = data.get("config") if isinstance(data.get("config"), dict) else data
            try:
                config = CrawlConfig.from_dict(config_data or {})
            except (ValueError, TypeError) as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
                return
            problems = config.validate()
            if problems:
                self._send_json({"ok": False, "error": "; ".join(problems)}, 400)
                return
            try:
                engine = self.app.start(config)
            except RuntimeError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 409)
                return
            self._send_json({"ok": True, "state": engine.state})
            return
        if path == "/api/stop":
            engine = self.app.current()
            if engine is not None:
                engine.stop()
            self._send_json({"ok": True})
            return
        if path == "/api/pause":
            engine = self.app.current()
            if engine is not None:
                engine.pause()
            self._send_json({"ok": True})
            return
        if path == "/api/resume":
            engine = self.app.current()
            if engine is not None:
                engine.resume()
            self._send_json({"ok": True})
            return
        if path == "/api/enqueue":
            engine = self.app.current()
            if engine is None:
                self._send_json({"ok": False, "error": "no crawl running"}, 409)
                return
            raw_urls = data.get("urls") or []
            if isinstance(raw_urls, str):
                raw_urls = [u.strip() for u in raw_urls.replace(",", "\n").splitlines() if u.strip()]
            elif not isinstance(raw_urls, (list, tuple)):
                raw_urls = [raw_urls]
            added = engine.enqueue([str(u) for u in raw_urls])
            self._send_json({"ok": True, "added": added})
            return
        if path == "/api/preview":
            self._handle_preview(data)
            return
        self._send_json({"error": "not found"}, 404)

    # --------------------------------------------------------------- preview
    def _handle_preview(self, data: dict[str, Any]) -> None:
        raw_url = str(data.get("url") or "").strip()
        url = normalize_url(raw_url)
        if not url:
            self._send_json({"ok": False, "error": "invalid URL"}, 400)
            return
        raw_extract = data.get("extract") or []
        if isinstance(raw_extract, str):
            raw_extract = [s.strip() for s in raw_extract.splitlines() if s.strip()]
        elif not isinstance(raw_extract, (list, tuple)):
            raw_extract = [raw_extract]
        raw_extract_file = data.get("extract_file")
        if raw_extract_file is not None and not isinstance(raw_extract_file, str):
            self._send_json({"ok": False, "error": "extract_file must be a string path"}, 400)
            return
        try:
            rules = parse_extract_specs(
                [str(s) for s in raw_extract],
                raw_extract_file or None,
            )
        except ValueError as exc:
            self._send_json({"ok": False, "error": str(exc)}, 400)
            return
        raw_proxies = data.get("proxies") or []
        if isinstance(raw_proxies, str):
            raw_proxies = [p.strip() for p in raw_proxies.replace(",", "\n").splitlines() if p.strip()]
        elif not isinstance(raw_proxies, (list, tuple)):
            raw_proxies = [raw_proxies]
        try:
            raw_timeout = float(data.get("timeout") or 15.0)
            if raw_timeout != raw_timeout or raw_timeout in (float("inf"), float("-inf")):
                raw_timeout = 15.0
            preview_timeout = min(120.0, max(0.5, raw_timeout))
            cfg = CrawlConfig.from_dict(
                {
                    "seeds": [url],
                    "mode": "manual",
                    "max_pages": 1,
                    "max_depth": 0,
                    "max_retries": 0,
                    "respect_robots": False,
                    "discover_sitemaps": False,
                    "timeout": preview_timeout,
                    "impersonate": data.get("impersonate") or None,
                    "proxies": [p for p in raw_proxies if p],
                }
            )
        except (ValueError, TypeError) as exc:
            self._send_json({"ok": False, "error": str(exc)}, 400)
            return

        async def run() -> dict[str, Any]:
            fetcher = Fetcher(cfg)
            try:
                res = await fetcher.fetch(url, gate=False)
            finally:
                await fetcher.close()
            if res.error is not None or res.status is None:
                return {"ok": False, "error": res.error or f"http_{res.status}", "status": res.status}
            page = parse_html(
                res.body,
                res.content_type,
                res.final_url,
                extract_rules=rules or None,
                jsonld=True,
                js_crawl=True,
                assets=True,
                main_content=True,
                markdown=True,
                feeds=True,
            )
            return {
                "ok": True,
                "url": res.url,
                "final_url": res.final_url,
                "status": res.status,
                "content_type": res.content_type,
                "elapsed_ms": round(res.elapsed_ms, 1),
                "size_bytes": len(res.body),
                "title": page.title,
                "meta_description": page.meta_description,
                "lang": page.lang,
                "canonical": page.canonical,
                "word_count": page.word_count,
                "links_count": len(page.links),
                "links": page.links[:50],
                "js_endpoints": page.js_endpoints[:50],
                "jsonld": page.jsonld,
                "extracted": page.extracted,
                "js_required": page.js_required,
                "text_excerpt": page.text_excerpt,
                "content_text": page.content_text[:4000],
                "content_markdown": page.content_markdown[:4000],
                "feed_links": page.feed_links,
            }

        try:
            result = asyncio.run(run())
        except Exception as exc:  # noqa: BLE001
            self._send_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, 500)
            return
        self._send_json(result, 200 if result.get("ok") else 502)

    # --------------------------------------------------------------- export
    def _handle_export(self, fmt: str, hits_only: bool = False) -> None:
        engine = self.app.current()
        if engine is None:
            self._send_json({"error": "no crawl yet"}, 404)
            return
        fmt = fmt.lower()
        if fmt not in ("jsonl", "json", "csv"):
            self._send_json({"error": "bad format"}, 400)
            return
        records = list(engine.results)
        if hits_only:
            records = [r for r in records if r.get("success") is True]
        if fmt == "jsonl":
            body = "".join(json.dumps(r, ensure_ascii=False, default=str) + "\n" for r in records).encode("utf-8")
            ctype = "application/x-ndjson; charset=utf-8"
            ext = "jsonl"
        elif fmt == "json":
            body = json.dumps(records, ensure_ascii=False, indent=2, default=str).encode("utf-8")
            ctype = "application/json; charset=utf-8"
            ext = "json"
        else:
            import csv
            import io

            from .storage import CSV_FIELDS

            fieldnames = list(CSV_FIELDS)
            for rec in records:
                extracted = rec.get("extracted")
                if isinstance(extracted, dict):
                    for name in extracted:
                        column = f"extracted.{name}"
                        if column not in fieldnames:
                            fieldnames.append(column)
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            for rec in records:
                row = dict(rec)
                row["links"] = " ".join(rec.get("links") or [])
                row["redirect_chain"] = " ".join(rec.get("redirect_chain") or [])
                if isinstance(row.get("json_keys"), (list, tuple)):
                    row["json_keys"] = " ".join(str(k) for k in row["json_keys"])
                for key in ("jsonld", "extracted"):
                    if key in row and not isinstance(row[key], str):
                        row[key] = json.dumps(row[key], ensure_ascii=False, default=str)
                extracted = rec.get("extracted")
                if isinstance(extracted, dict):
                    for name, value in extracted.items():
                        column = f"extracted.{name}"
                        if column in fieldnames:
                            row[column] = "" if value is None else (json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value)
                writer.writerow({key: sanitize_csv_value(value) for key, value in row.items()})
            body = buf.getvalue().encode("utf-8")
            ctype = "text/csv; charset=utf-8"
            ext = "csv"
        filename = f"crawl-export-{time.strftime('%Y%m%d-%H%M%S')}.{ext}"
        self._send_bytes(body, ctype, extra={"Content-Disposition": f'attachment; filename="{filename}"'})

    # ------------------------------------------------------------------ SSE
    def _handle_sse(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        for key, value in self._SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        q = self.app.hub.subscribe()
        last_id = 0
        has_last_id = False
        header = self.headers.get("Last-Event-ID")
        if header is not None and header.strip():
            try:
                last_id = max(0, int(header.strip()))
                has_last_id = True
            except ValueError:
                last_id = 0

        def send_event(eid: int, event: dict[str, Any]) -> None:
            payload = json.dumps(event, default=str)
            self.wfile.write(f"id: {eid}\ndata: {payload}\n\n".encode("utf-8"))
            self.wfile.flush()

        try:
            engine = self.app.current()
            if engine is not None:
                initial = {"type": "snapshot", "data": engine.snapshot()}
            else:
                initial = {"type": "snapshot", "data": {"state": "idle", "stats": {}, "results": [], "logs": [], "config": None}}
            self.wfile.write(f"data: {json.dumps(initial, default=str)}\n\n".encode("utf-8"))
            self.wfile.flush()
            if has_last_id:
                for eid, event in self.app.hub.replay(last_id):
                    send_event(eid, event)
                    last_id = max(last_id, eid)
            while True:
                try:
                    eid, event = q.get(timeout=15.0)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                if eid <= last_id:
                    continue
                last_id = eid
                send_event(eid, event)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.app.hub.unsubscribe(q)


class CrawlHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], app: AppState) -> None:
        super().__init__(addr, Handler)
        self.app = app
        self.bind_host = str(addr[0])


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = False) -> None:
    app = AppState()
    httpd = CrawlHTTPServer((host, port), app)
    url = f"http://{host}:{port}/"
    print(f"CrawlingKitty GUI listening on {url}")
    print("Press Ctrl+C to stop.")
    if open_browser:
        try:
            import webbrowser

            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nshutting down...")
    finally:
        engine = app.current()
        if engine is not None and engine.state in ("running", "paused"):
            engine.stop()
            engine.join(timeout=5)
        httpd.server_close()
