"""Security regression tests: GUI/API hardening, CSV/report/WARC injection, SSRF."""

from __future__ import annotations

import asyncio
import gzip
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.config import CrawlConfig  # noqa: E402
from crawler.fetcher import Fetcher  # noqa: E402
from crawler.report_html import build_html_report  # noqa: E402
from crawler.robots import parse_robots  # noqa: E402
from crawler.server import AppState, CrawlHTTPServer  # noqa: E402
from crawler.storage import ResultWriter, sanitize_csv_value  # noqa: E402
from crawler.warc import WarcWriter, _http_block  # noqa: E402


class ServerSecurityTests(unittest.TestCase):
    def setUp(self):
        self.app = AppState()
        self.httpd = CrawlHTTPServer(("127.0.0.1", 0), self.app)
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)

    def _request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = dict(resp.getheaders())
        conn.close()
        return resp.status, data, hdrs

    def test_host_origin_and_content_type_checks(self):
        status, _, _ = self._request("GET", "/api/health", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = self._request("GET", "/api/health", headers={"Origin": "http://evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = self._request("GET", "/api/health", headers={"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(status, 200)
        status, _, _ = self._request("GET", "/api/health", headers={"Origin": "http://127.0.0.1:9999"})
        self.assertEqual(status, 403)
        status, _, _ = self._request(
            "POST", "/api/pause", body=b"{}", headers={"Content-Type": "text/plain"}
        )
        self.assertEqual(status, 415)
        status, _, _ = self._request(
            "POST",
            "/api/pause",
            body=b"{}",
            headers={"Content-Type": "application/json", "Origin": "http://evil.example"},
        )
        self.assertEqual(status, 403)
        status, _, _ = self._request(
            "POST",
            "/api/pause",
            body=b"{}",
            headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(status, 200)

    def test_security_headers_and_static_traversal(self):
        status, body, headers = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"CrawlingKitty", body)
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy", ""))
        for path in ("/static/../../etc/passwd", "/static/%2e%2e/%2e%2e/etc/passwd", "/static/%00"):
            status, body, _ = self._request("GET", path)
            self.assertIn(status, (400, 404))
            self.assertNotIn(b"root:", body)

    def test_oversized_body_rejected(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(
                b"POST /api/start HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\nContent-Length: 2000000\r\n\r\n"
            )
            data = sock.recv(4096)
            self.assertIn(b"413", data)
        finally:
            sock.close()


class InjectionSecurityTests(unittest.TestCase):
    def test_csv_formula_injection_neutralized(self):
        self.assertEqual(sanitize_csv_value("=1+1"), "'=1+1")
        self.assertEqual(sanitize_csv_value("+cmd"), "'+cmd")
        self.assertEqual(sanitize_csv_value("-2"), "'-2")
        self.assertEqual(sanitize_csv_value("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(sanitize_csv_value("normal"), "normal")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.csv")
            writer = ResultWriter(path, "csv")
            writer.open()
            writer.write(
                {
                    "url": "https://e.test/",
                    "title": "=HYPERLINK(\"http://evil\")",
                    "text_excerpt": "+cmd|' /C calc'!A0",
                    "extracted": {"price": "-2"},
                }
            )
            writer.close()
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("'=HYPERLINK", text)
            self.assertIn("'+cmd", text)
            self.assertIn("'-2", text)

    def test_report_html_blocks_javascript_href(self):
        html = build_html_report(
            [
                {"url": "javascript:alert(1)", "status": 200, "title": "<img src=x onerror=alert(1)>"},
                {"url": "https://e.test/", "status": 200, "title": "ok"},
            ]
        )
        self.assertNotIn('href="javascript:', html)
        self.assertIn("javascript:alert(1)", html)
        self.assertNotIn("<img src=x onerror=alert(1)>", html)

    def test_warc_sanitizes_crlf(self):
        block = _http_block(200, {"X-Test": "a\r\nInjected: yes"}, b"body")
        self.assertNotIn(b"\r\nInjected:", block)
        self.assertIn(b"Injected: yes", block)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.warc")
            writer = WarcWriter(path)
            writer.open()
            writer.write_exchange(
                "https://e.test/a\r\nWARC-Type: injected",
                200,
                {"content-type": "text/html", "x-bad": "v\r\nEvil: 1"},
                b"ok",
                request_headers={"X-Req": "r\r\nBad: 1"},
            )
            writer.close()
            with gzip.open(path, "rb") as fh:
                raw = fh.read()
            self.assertNotIn(b"\r\nWARC-Type: injected", raw)
            self.assertNotIn(b"\r\nEvil:", raw)
            self.assertNotIn(b"\r\nBad:", raw)


class SsrfAndRobotsSecurityTests(unittest.TestCase):
    def test_auto_private_only_allows_seed_hosts(self):
        cfg = CrawlConfig(seeds=["http://127.0.0.1:8080/"])
        fetcher = Fetcher(cfg)
        try:
            self.assertFalse(asyncio.run(fetcher._private_blocked("http://127.0.0.1:8080/x")))
            self.assertTrue(asyncio.run(fetcher._private_blocked("http://169.254.169.254/latest/meta-data/")))
            self.assertTrue(asyncio.run(fetcher._private_blocked("http://100.100.100.200/")))
            self.assertTrue(asyncio.run(fetcher._private_blocked("http://10.0.0.5/")))
        finally:
            asyncio.run(fetcher.close())
        explicit = Fetcher(CrawlConfig(seeds=["http://127.0.0.1:8080/"], allow_private=True))
        try:
            self.assertFalse(asyncio.run(explicit._private_blocked("http://169.254.169.254/")))
        finally:
            asyncio.run(explicit.close())
        forced = Fetcher(CrawlConfig(seeds=["http://127.0.0.1:8080/"], allow_private=True, block_private=True))
        try:
            self.assertTrue(asyncio.run(forced._private_blocked("http://127.0.0.1:8080/")))
        finally:
            asyncio.run(forced.close())

    def test_robots_wildcard_matching_is_linear_and_correct(self):
        rules = parse_robots(
            "User-agent: *\nDisallow: /*a*a*a*a*a*a*a*a*b$\nDisallow: /private\nAllow: /private/ok\n",
            "CrawlingKitty/1.0",
        )
        self.assertFalse(rules.can_fetch("https://e.test/private/x"))
        self.assertTrue(rules.can_fetch("https://e.test/private/ok"))
        self.assertTrue(rules.can_fetch("https://e.test/public"))
        self.assertFalse(rules.can_fetch("https://e.test/aaaaaaaab"))
        target = "https://e.test/" + "a" * 2000 + "c"
        started = time.monotonic()
        self.assertTrue(rules.can_fetch(target))
        self.assertLess(time.monotonic() - started, 1.0)


class ConfigAndSecretHygieneTests(unittest.TestCase):
    def test_config_rejects_header_injection_values(self):
        for kwargs in (
            {"user_agent": "x\r\nEvil: 1"},
            {"user_agent": "caf\u00e9"},
            {"cookie": "a=b\r\nEvil: 1"},
            {"cookie": "a=caf\u00e9"},
            {"stealth_accept_language": "en-US\r\nEvil: 1"},
            {"stealth_accept_language": "de-DE,de;q=0.9\u00e9"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    CrawlConfig(seeds=["https://e.test/"], **kwargs)

    def test_config_string_booleans_do_not_enable_private_access(self):
        cfg = CrawlConfig.from_dict(
            {
                "seeds": ["https://e.test/"],
                "allow_private": "false",
                "block_private": "true",
                "same_domain": "false",
                "respect_robots": "false",
            }
        )
        self.assertFalse(cfg.allow_private)
        self.assertTrue(cfg.block_private)
        self.assertFalse(cfg.same_domain)
        self.assertFalse(cfg.respect_robots)

    def test_dry_run_masks_secrets(self):
        import subprocess

        proc = subprocess.run(
            [
                sys.executable,
                os.path.join(ROOT, "crawl.py"),
                "cli",
                "https://e.test/",
                "--dry-run",
                "--cookie",
                "sid=supersecret",
                "--header",
                "Authorization: Bearer topsecret",
                "--proxy",
                "http://user:pass@127.0.0.1:8080",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("supersecret", proc.stdout)
        self.assertNotIn("topsecret", proc.stdout)
        self.assertNotIn("user:pass", proc.stdout)
        data = json.loads(proc.stdout)
        self.assertEqual(data["cookie"], "***")
        self.assertIn("Authorization: ***", data["headers"])
        self.assertEqual(data["proxies"], ["http://***@127.0.0.1:8080"])

    def test_proxies_command_masks_credentials(self):
        from crawler.devtools import cmd_proxies
        from types import SimpleNamespace
        import contextlib
        import io

        args = SimpleNamespace(
            proxy=["http://user:pass@127.0.0.1:1"],
            proxy_file=None,
            url="https://e.test/",
            timeout=0.5,
            json=True,
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_proxies(args)
        out = buf.getvalue()
        self.assertNotIn("user:pass", out)
        self.assertIn("http://***@127.0.0.1:1", out)

    def test_csv_leading_whitespace_formula_neutralized(self):
        self.assertEqual(sanitize_csv_value("  =1+1"), "'  =1+1")
        self.assertEqual(sanitize_csv_value("\t=cmd"), "'\t=cmd")

    def test_warc_warcinfo_and_ip_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.warc")
            writer = WarcWriter(path, user_agent="UA\r\nEvil: 1")
            writer.open()
            writer.write_exchange("https://e.test/", 200, {}, b"ok", ip="1.2.3.4\r\nEvil: 2")
            writer.close()
            with gzip.open(path, "rb") as fh:
                raw = fh.read()
            self.assertNotIn(b"\r\nEvil: 1", raw)
            self.assertNotIn(b"\r\nEvil: 2", raw)

    def test_session_snapshot_masks_proxy_credentials(self):
        from crawler.stealth_session_realism import SessionPool

        pool = SessionPool(proxy_allocator=lambda: "http://user:pass@proxy.test:8080")
        pool.session_for("https://e.test/")
        snap = pool.snapshot()
        self.assertEqual(snap["sessions"][0]["proxy"], "http://***@proxy.test:8080")

    def test_proxy_pool_last_error_masks_credentials(self):
        from crawler.stealth_proxy_sessions import ProxySessionPool

        pool = ProxySessionPool(["http://user:pass@proxy.test:8080"], failure_threshold=1)
        pool.report("http://user:pass@proxy.test:8080", error="connect failed via http://user:pass@proxy.test:8080")
        snap = pool.snapshot()
        entry = next(iter(snap.values()))
        self.assertNotIn("user:pass", entry["last_error"])
        self.assertIn("http://***@proxy.test:8080", entry["last_error"])

    def test_deep_jsonld_does_not_crash(self):
        from crawler.extract import parse_jsonld

        class FakeEl:
            text = "[" * 5000 + "]" * 5000

        class FakeTree:
            def xpath(self, _):
                return [FakeEl()]

        self.assertEqual(parse_jsonld(FakeTree()), [])


class AdditionalHardeningTests(unittest.TestCase):
    def test_wildcard_bind_rejects_dns_rebinding_hosts(self):
        app = AppState()
        httpd = CrawlHTTPServer(("127.0.0.1", 0), app)
        httpd.bind_host = "0.0.0.0"
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        port = httpd.server_address[1]
        try:
            def req(host, origin=None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                headers = {"Host": host}
                if origin:
                    headers["Origin"] = origin
                conn.request("GET", "/api/health", headers=headers)
                resp = conn.getresponse()
                resp.read()
                conn.close()
                return resp.status

            self.assertEqual(req("evil.example"), 403)
            self.assertEqual(req("evil.example", "http://evil.example"), 403)
            self.assertEqual(req(f"127.0.0.1:{port}"), 200)
            self.assertEqual(req(f"127.0.0.1:{port}", f"http://127.0.0.1:{port}"), 200)
            self.assertEqual(req(f"localhost:{port}"), 200)
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)

    def test_transfer_encoding_and_bad_content_length_rejected(self):
        app = AppState()
        httpd = CrawlHTTPServer(("127.0.0.1", 0), app)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        port = httpd.server_address[1]
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.sendall(
                b"POST /api/pause HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
            data = sock.recv(4096)
            self.assertIn(b"400", data)
            sock.close()
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.sendall(
                b"POST /api/pause HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\nContent-Length: nope\r\n\r\n"
            )
            data = sock.recv(4096)
            self.assertIn(b"400", data)
            sock.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)

    def test_warc_redacts_sensitive_headers_and_cdx_urlkey(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.warc")
            cdx = os.path.join(tmp, "x.cdx")
            writer = WarcWriter(path, cdx_path=cdx)
            writer.open()
            writer.write_exchange(
                "https://e.test/a\r\nEvil: 1",
                200,
                {"content-type": "text/html", "Set-Cookie": "sid=topsecret"},
                b"ok",
                request_headers={"Cookie": "sid=topsecret", "Authorization": "Bearer topsecret", "X-Ok": "yes"},
            )
            writer.close()
            with gzip.open(path, "rb") as fh:
                raw = fh.read()
            self.assertNotIn(b"topsecret", raw)
            self.assertIn(b"X-Ok: yes", raw)
            with open(cdx, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertNotIn("\r", lines[0])
            self.assertNotIn("\n", lines[0])

    def test_cache_does_not_store_sensitive_headers(self):
        from crawler.cache import ResponseCache

        with tempfile.TemporaryDirectory() as tmp:
            cache = ResponseCache(tmp)
            cache.put(
                "https://e.test/",
                200,
                {"Content-Type": "text/html", "Set-Cookie": "sid=topsecret", "ETag": "abc"},
                b"body",
            )
            hit = cache.get("https://e.test/")
            self.assertIsNotNone(hit)
            self.assertNotIn("set-cookie", hit.headers)
            self.assertEqual(hit.headers.get("etag"), "abc")

    def test_fetcher_error_redacts_proxy_credentials(self):
        from crawler.fetcher import _redact_error

        text = _redact_error("connect failed via http://user:pass@proxy.test:8080")
        self.assertNotIn("user:pass", text)
        self.assertIn("http://***@proxy.test:8080", text)

    def test_deep_json_feed_does_not_crash(self):
        from crawler.feeds import is_feed, parse_feed

        body = b'{"version":"https://jsonfeed.org/version/1.1","items":' + b"[" * 5000 + b"]" * 5000 + b"}"
        self.assertIsInstance(is_feed("application/json", body), bool)
        result = parse_feed(body, "application/json", "https://e.test/feed.json")
        self.assertIsInstance(result.entries, list)

    def test_proxy_session_for_error_masks_credentials(self):
        from crawler.stealth_proxy_sessions import ProxySessionPool

        pool = ProxySessionPool(["http://a:1"])
        with self.assertRaises(KeyError) as ctx:
            pool.session_for("http://user:pass@missing:1")
        self.assertNotIn("user:pass", str(ctx.exception))

    def test_robots_from_dict_rejects_non_dict(self):
        from crawler.robots import RobotsRules

        with self.assertRaises(ValueError):
            RobotsRules.from_dict([])  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
