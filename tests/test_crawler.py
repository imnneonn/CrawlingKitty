"""Unit and integration tests for CrawlingKitty (stdlib unittest only)."""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.config import CrawlConfig  # noqa: E402
from crawler.dedup import ContentDeduper  # noqa: E402
from crawler.engine import CrawlEngine  # noqa: E402
from crawler.parser import parse_html, simhash64, hamming_distance  # noqa: E402
from crawler.robots import parse_robots  # noqa: E402
from crawler.sitemaps import parse_sitemap  # noqa: E402
from crawler.urls import normalize_url, registrable_domain  # noqa: E402

PAGES = {
    "/": """<!doctype html><html lang="en"><head><title>Home</title>
        <meta name="description" content="Test home page">
        <link rel="canonical" href="/"></head><body>
        <h1>Welcome</h1>
        <a href="/a">A</a> <a href="/b">B</a> <a href="/dup1">Dup1</a>
        <a href="/dup2">Dup2</a> <a href="/redirect">Redirect</a>
        <a href="/private/secret">Private</a> <a href="/missing">Missing</a>
        <a href="/assets/style.css">CSS</a> <a href="mailto:x@example.com">mail</a>
        <a href="javascript:void(0)">js</a>
        <a rel="nofollow" href="/nofollow-target">Nofollow</a>
        <p>Hello crawler world, this is the home page text.</p>
        </body></html>""",
    "/a": """<html><head><title>Page A</title></head><body>
        <p>Page A content with unique words alpha beta gamma.</p>
        <a href="/b">B</a> <a href="/c">C</a></body></html>""",
    "/b": """<html><head><title>Page B</title></head><body>
        <p>Page B content with unique words delta epsilon zeta.</p></body></html>""",
    "/c": """<html><head><title>Page C</title></head><body>
        <p>Page C content with unique words eta theta iota.</p></body></html>""",
    "/dup1": """<html><head><title>Dup One</title></head><body>
        <p>This is duplicated content that appears on two different URLs.</p></body></html>""",
    "/dup2": """<html><head><title>Dup Two</title></head><body>
        <p>This is duplicated content that appears on two different URLs.</p></body></html>""",
    "/private/secret": """<html><head><title>Secret</title></head><body><p>secret</p></body></html>""",
    "/nofollow-target": """<html><head><title>Nofollow target</title></head><body><p>nofollow</p></body></html>""",
    "/sitemap-page": """<html><head><title>Sitemap page</title></head><body><p>only in sitemap</p></body></html>""",
    "/robots.txt": "User-agent: *\nDisallow: /private/\nCrawl-delay: 0\nSitemap: {base}/sitemap.xml\n",
    "/sitemap.xml": """<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>{base}/sitemap-page</loc></url>
          <url><loc>{base}/a</loc></url>
        </urlset>""",
}


class TestSiteHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def do_GET(self):  # noqa: N802
        base = f"http://{self.server.server_address[0]}:{self.server.server_address[1]}"
        path = self.path.split("?", 1)[0]
        if path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/a")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/assets/style.css":
            body = b"body { color: red; }"
            self.send_response(200)
            self.send_header("Content-Type", "text/css")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        template = PAGES.get(path)
        if template is None:
            body = b"<html><head><title>Not found</title></head><body>404</body></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = template.format(base=base).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestSite:
    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), TestSiteHandler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    @property
    def base(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> "TestSite":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


class UrlTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_url("HTTP://Example.COM:80/a/./b/../c?utm_source=x&q=1#frag"), "http://example.com/a/c?q=1")
        self.assertEqual(normalize_url("https://example.com:443"), "https://example.com/")
        self.assertEqual(normalize_url("https://example.com/a//b/"), "https://example.com/a/b/")
        self.assertEqual(normalize_url("/x", "https://example.com/dir/page"), "https://example.com/x")
        self.assertEqual(normalize_url("https://example.com/%7euser"), "https://example.com/~user")
        self.assertIsNone(normalize_url("mailto:a@b.c"))
        self.assertIsNone(normalize_url("javascript:alert(1)"))
        self.assertEqual(registrable_domain("www.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("a.b.example.com"), "example.com")


class RobotsTests(unittest.TestCase):
    def test_parse_and_match(self):
        text = """
        # comment
        User-agent: *
        Disallow: /private/
        Allow: /private/public
        Disallow: /*.pdf$
        Crawl-delay: 1.5
        Sitemap: https://example.com/sitemap.xml

        User-agent: OtherBot
        Disallow: /
        """
        rules = parse_robots(text, "CrawlingKitty/1.0")
        self.assertTrue(rules.can_fetch("https://example.com/"))
        self.assertFalse(rules.can_fetch("https://example.com/private/x"))
        self.assertTrue(rules.can_fetch("https://example.com/private/public/x"))
        self.assertFalse(rules.can_fetch("https://example.com/file.pdf"))
        self.assertTrue(rules.can_fetch("https://example.com/file.pdf?x=1"))
        self.assertEqual(rules.crawl_delay, 1.5)
        self.assertEqual(rules.sitemaps, ["https://example.com/sitemap.xml"])

    def test_specific_agent(self):
        text = "User-agent: CrawlingKitty\nDisallow: /secret\n\nUser-agent: *\nDisallow: /\n"
        rules = parse_robots(text, "CrawlingKitty/1.0 (+url)")
        self.assertTrue(rules.can_fetch("https://example.com/public"))
        self.assertFalse(rules.can_fetch("https://example.com/secret/x"))


class SitemapTests(unittest.TestCase):
    def test_urlset(self):
        data = b"""<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
            <url><loc>https://example.com/a</loc></url><url><loc>https://example.com/b</loc></url></urlset>"""
        urls, children = parse_sitemap(data)
        self.assertEqual(urls, ["https://example.com/a", "https://example.com/b"])
        self.assertEqual(children, [])

    def test_index_and_gzip(self):
        data = gzip.compress(b"""<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
            <sitemap><loc>https://example.com/s1.xml</loc></sitemap></sitemapindex>""")
        urls, children = parse_sitemap(data)
        self.assertEqual(urls, [])
        self.assertEqual(children, ["https://example.com/s1.xml"])


class ParserTests(unittest.TestCase):
    def test_links_and_meta(self):
        html = b"""<html lang="en"><head><title>T</title><base href="https://example.com/dir/">
            <meta name="description" content="Desc"><meta name="robots" content="noindex,nofollow">
            <link rel="canonical" href="/canon"></head><body>
            <a href="a">A</a><a href="/b#frag">B</a><a rel="nofollow" href="/nf">NF</a>
            <iframe src="/frame"></iframe><meta http-equiv="refresh" content="0;url=/refresh">
            <script>var x = 1;</script><p>Hello   world</p></body></html>"""
        page = parse_html(html, "text/html; charset=utf-8", "https://example.com/dir/page")
        self.assertEqual(page.title, "T")
        self.assertEqual(page.meta_description, "Desc")
        self.assertTrue(page.noindex and page.nofollow)
        self.assertEqual(page.canonical, "https://example.com/canon")
        self.assertIn("https://example.com/dir/a", page.links)
        self.assertIn("https://example.com/b", page.links)
        self.assertIn("https://example.com/frame", page.links)
        self.assertIn("https://example.com/refresh", page.links)
        self.assertNotIn("https://example.com/nf", page.links)
        self.assertEqual(page.text, "ABNF Hello world")
        self.assertEqual(page.word_count, 3)

    def test_simhash(self):
        a = simhash64("the quick brown fox jumps over the lazy dog".split())
        b = simhash64("the quick brown fox jumps over the lazy dog".split())
        c = simhash64("completely different words about databases".split())
        self.assertEqual(hamming_distance(a, b), 0)
        self.assertGreater(hamming_distance(a, c), 3)

    def test_link_classification_and_refresh_variants(self):
        html = b"""<html><head>
            <link rel="canonical" href="/canon">
            <link rel="next" href="/page2">
            <link rel="stylesheet" href="/style.css">
            <link rel="alternate,amphtml" href="/amp">
            <meta http-equiv="refresh" content="5; /timed">
            </head><body>
            <a href=" /spaced\turl ">S</a>
            <a href="mailto:x@example.com">M</a>
            <img src="/img.png"><script src="/app.js"></script>
            </body></html>"""
        page = parse_html(html, "text/html", "https://example.com/")
        self.assertEqual(page.canonical, "https://example.com/canon")
        self.assertNotIn("https://example.com/canon", page.links)
        self.assertNotIn("https://example.com/style.css", page.links)
        self.assertIn("https://example.com/page2", page.links)
        self.assertIn("https://example.com/amp", page.links)
        self.assertIn("https://example.com/timed", page.links)
        self.assertIn("https://example.com/spacedurl", page.links)

    def test_deep_nesting_falls_back(self):
        deep = "<html><head><title>Deep</title></head><body>" + "<div>" * 400
        deep += '<a href="/deep-link">x</a>' + "</div>" * 400 + "</body></html>"
        page = parse_html(deep.encode("utf-8"), "text/html", "https://example.com/")
        self.assertEqual(page.title, "Deep")
        self.assertIn("https://example.com/deep-link", page.links)

    def test_bom_beats_header_charset(self):
        from crawler.parser import detect_charset

        body = "\ufeff<html><body>héllo</body></html>".encode("utf-8")
        self.assertEqual(detect_charset("text/html; charset=iso-8859-1", body), "utf-8-sig")

    def test_x_robots_tag_bot_prefix(self):
        page = parse_html(b"<html><body>x</body></html>", "text/html", "https://example.com/", x_robots_tag="googlebot: noindex, nofollow")
        self.assertTrue(page.noindex and page.nofollow)


class DedupTests(unittest.TestCase):
    def test_exact_and_near(self):
        d = ContentDeduper(near_dup=True)
        h1 = "a" * 40
        h2 = "b" * 40
        self.assertIsNone(d.check(h1, 123, "u1"))
        d.add(h1, 123, "u1")
        self.assertEqual(d.check(h1, 123, "u2"), "u1")
        self.assertIsNone(d.check(h2, 0, "u3"))
        d.add(h2, 0, "u3")
        self.assertIsNone(d.check("c" * 40, 0, "u4"))


class CrawlTests(unittest.TestCase):
    def _run(self, config: CrawlConfig) -> CrawlEngine:
        engine = CrawlEngine(config)
        asyncio.run(engine.run())
        return engine

    def test_manual_crawl(self):
        with TestSite() as site:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out.jsonl")
                config = CrawlConfig(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=50,
                    max_depth=2,
                    concurrency=4,
                    per_host_concurrency=2,
                    adaptive=False,
                    discover_sitemaps=False,
                    respect_robots=True,
                    near_dup=False,
                    output=out,
                    output_format="jsonl",
                )
                engine = self._run(config)
                self.assertEqual(engine.state, "finished")
                urls = {r["url"] for r in engine.results}
                self.assertIn(site.base + "/", urls)
                self.assertIn(site.base + "/a", urls)
                self.assertIn(site.base + "/b", urls)
                self.assertIn(site.base + "/c", urls)
                self.assertIn(site.base + "/dup1", urls)
                self.assertIn(site.base + "/dup2", urls)
                self.assertIn(site.base + "/missing", urls)
                self.assertNotIn(site.base + "/nofollow-target", urls)
                self.assertNotIn(site.base + "/sitemap-page", urls)
                self.assertNotIn(site.base + "/assets/style.css", urls)
                by_url = {r["url"]: r for r in engine.results}
                self.assertEqual(by_url[site.base + "/private/secret"]["error"], "robots_disallowed")
                self.assertIsNone(by_url[site.base + "/private/secret"]["status"])
                self.assertEqual(by_url[site.base + "/missing"]["status"], 404)
                self.assertEqual(by_url[site.base + "/redirect"]["final_url"], site.base + "/a")
                self.assertIsNotNone(by_url[site.base + "/dup2"]["duplicate_of"])
                self.assertEqual(by_url[site.base + "/"]["title"], "Home")
                self.assertIn("Hello crawler world", by_url[site.base + "/"]["text"])
                self.assertTrue(os.path.exists(out))
                with open(out, "r", encoding="utf-8") as fh:
                    lines = [json.loads(line) for line in fh if line.strip()]
                self.assertEqual(len(lines), len(engine.results))

    def test_auto_crawl_discovers_sitemap(self):
        with TestSite() as site:
            config = CrawlConfig(
                seeds=[site.base + "/"],
                mode="auto",
                max_pages=50,
                concurrency=4,
                per_host_concurrency=2,
                adaptive=True,
                discover_sitemaps=True,
                respect_robots=True,
                near_dup=True,
            )
            engine = self._run(config)
            self.assertEqual(engine.state, "finished")
            urls = {r["url"] for r in engine.results}
            self.assertIn(site.base + "/sitemap-page", urls)
            by_url = {r["url"]: r for r in engine.results}
            self.assertEqual(by_url[site.base + "/private/secret"]["error"], "robots_disallowed")
            self.assertGreaterEqual(engine.stats.duplicates, 1)

    def test_robots_disabled(self):
        with TestSite() as site:
            config = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=30,
                max_depth=1,
                concurrency=4,
                per_host_concurrency=2,
                respect_robots=False,
                discover_sitemaps=False,
                near_dup=False,
            )
            engine = self._run(config)
            urls = {r["url"] for r in engine.results}
            self.assertIn(site.base + "/private/secret", urls)


class CliTests(unittest.TestCase):
    def test_cli_json_summary(self):
        with TestSite() as site:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "cli.json")
                cmd = [
                    sys.executable, os.path.join(ROOT, "crawl.py"), "cli", site.base + "/",
                    "--mode", "manual", "--max-pages", "8", "--depth", "1",
                    "--format", "json", "--output", out, "--json", "--quiet",
                ]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                summary = json.loads(proc.stdout)
                self.assertIn("pages_fetched", summary)
                self.assertGreaterEqual(summary["pages_fetched"], 1)
                self.assertTrue(os.path.exists(out))
                with open(out, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                self.assertIsInstance(data, list)
                self.assertGreaterEqual(len(data), 1)

    def test_cli_reads_seeds_from_stdin(self):
        with TestSite() as site:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "stdin.jsonl")
                cmd = [
                    sys.executable, os.path.join(ROOT, "crawl.py"), "cli",
                    "--mode", "manual", "--max-pages", "2", "--depth", "0",
                    "--output", out, "--json", "--quiet",
                ]
                proc = subprocess.run(cmd, input=site.base + "/\n", capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                summary = json.loads(proc.stdout)
                self.assertEqual(summary["seeds"], [site.base + "/"])
                self.assertGreaterEqual(summary["pages_fetched"], 1)


class FetcherTests(unittest.TestCase):
    def test_truncates_large_body_and_advertises_zstd(self):
        from crawler.fetcher import Fetcher, parse_retry_after

        seen = {"accept_encoding": "", "sent": 0}

        class BigHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):  # noqa: A003
                pass

            def do_GET(self):  # noqa: N802
                seen["accept_encoding"] = self.headers.get("Accept-Encoding", "")
                total = 8 * 1024 * 1024
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(total))
                self.end_headers()
                chunk = b"x" * 65536
                try:
                    for _ in range(total // len(chunk)):
                        self.wfile.write(chunk)
                        seen["sent"] += len(chunk)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), BigHandler)
        httpd.daemon_threads = True
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            async def run():
                cfg = CrawlConfig(seeds=[base + "/"], mode="manual", max_pages=1, max_body_bytes=64 * 1024)
                fetcher = Fetcher(cfg)
                try:
                    return await fetcher.fetch(base + "/big")
                finally:
                    await fetcher.close()

            result = asyncio.run(run())
            self.assertEqual(result.status, 200)
            self.assertTrue(result.truncated)
            self.assertEqual(len(result.body), 64 * 1024)
            self.assertIn("zstd", seen["accept_encoding"])
            time.sleep(0.2)
            self.assertLess(seen["sent"], 8 * 1024 * 1024)
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)
        self.assertEqual(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), 0.0)
        self.assertEqual(parse_retry_after("120"), 120.0)


class EventHubTests(unittest.TestCase):
    def test_publish_and_replay(self):
        from crawler.server import EventHub

        hub = EventHub(history=3)
        q = hub.subscribe()
        for i in range(5):
            hub.publish({"type": "log", "data": {"i": i}})
        first = q.get_nowait()
        self.assertEqual(first[0], 1)
        self.assertEqual(first[1]["data"]["i"], 0)
        replayed = hub.replay(2)
        self.assertEqual([eid for eid, _ in replayed], [3, 4, 5])
        self.assertEqual(hub.replay(5), [])
        hub.unsubscribe(q)


class GuiTests(unittest.TestCase):
    def test_server_api(self):
        from crawler.server import AppState, CrawlHTTPServer

        app = AppState()
        httpd = CrawlHTTPServer(("127.0.0.1", 0), app)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            with urlopen(base + "/api/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read())["ok"])
            with urlopen(base + "/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn(b"CrawlingKitty", resp.read())
            with urlopen(base + "/static/app.js", timeout=5) as resp:
                self.assertEqual(resp.status, 200)

            with TestSite() as site:
                payload = json.dumps({
                    "config": {
                        "seeds": [site.base + "/"],
                        "mode": "manual",
                        "max_pages": 10,
                        "max_depth": 1,
                        "concurrency": 4,
                        "per_host_concurrency": 2,
                        "near_dup": False,
                    }
                }).encode("utf-8")
                req = Request(base + "/api/start", data=payload, headers={"Content-Type": "application/json"}, method="POST")
                with urlopen(req, timeout=10) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(json.loads(resp.read())["ok"])

                deadline = time.time() + 30
                state = {}
                while time.time() < deadline:
                    with urlopen(base + "/api/state", timeout=5) as resp:
                        state = json.loads(resp.read())
                    if state.get("state") in ("finished", "stopped", "error"):
                        break
                    time.sleep(0.2)
                self.assertEqual(state.get("state"), "finished", state)
                self.assertGreaterEqual(state["stats"]["pages_fetched"], 1)
                self.assertTrue(state["results"])

                with urlopen(base + "/api/results?limit=5", timeout=5) as resp:
                    results = json.loads(resp.read())
                self.assertGreaterEqual(results["total"], 1)
                self.assertLessEqual(len(results["items"]), 5)

                with urlopen(base + "/api/export?format=jsonl", timeout=5) as resp:
                    body = resp.read().decode("utf-8")
                self.assertGreaterEqual(len([l for l in body.splitlines() if l.strip()]), 1)

                with urlopen(base + "/api/export?format=csv", timeout=5) as resp:
                    csv_body = resp.read().decode("utf-8")
                self.assertIn("url,", csv_body.splitlines()[0])
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)



class IdSiteHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def _send(self, status, body, ctype="text/html; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path.startswith("/item/"):
            id_value = path[len("/item/"):]
            with self.server.lock:
                self.server.counter += 1
                n = self.server.counter
            if n % 2 == 0:
                self._send(200, f"<html><head><title>Found</title></head><body>FOUND id={id_value}</body></html>".encode("utf-8"))
            else:
                self._send(200, b"<html><head><title>Missing</title></head><body>not found</body></html>")
            return
        if path == "/json":
            self._send(200, b'{"ok":true,"email":"a@b.c"}', "application/json")
            return
        if path.startswith("/missing/"):
            self._send(404, b"nope", "text/plain")
            return
        self._send(200, b"<html><body>home</body></html>")


class IdSite:
    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), IdSiteHandler)
        self.httpd.daemon_threads = True
        self.httpd.counter = 0
        self.httpd.lock = threading.Lock()
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    @property
    def base(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> "IdSite":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


class IdModeTests(unittest.TestCase):
    def test_generate_ids(self):
        from crawler.idmode import generate_ids

        numeric = generate_ids("numeric", 4, 25)
        self.assertEqual(len(numeric), 25)
        self.assertEqual(len(set(numeric)), 25)
        self.assertTrue(all(len(v) == 4 and v.isdigit() for v in numeric))
        hexes = generate_ids("hex", 6, 20)
        self.assertTrue(all(len(v) == 6 and all(c in "0123456789abcdef" for c in v) for v in hexes))
        upper = generate_ids("alpha", 5, 10, case="upper")
        self.assertTrue(all(len(v) == 5 and v.isalpha() and v.isupper() for v in upper))
        alnum = generate_ids("alphanumeric", 8, 10)
        self.assertTrue(all(len(v) == 8 and v.isalnum() for v in alnum))
        self.assertEqual(len(generate_ids("numeric", 1, 100)), 10)

    def test_match_rules(self):
        from crawler.idmode import MatchRules

        rules = MatchRules(success_string="FOUND", fail_string="not found")
        self.assertEqual(rules.evaluate(200, "FOUND id=1"), (True, "success_string"))
        self.assertEqual(rules.evaluate(200, "not found"), (False, "fail_string"))
        self.assertEqual(rules.evaluate(200, "nothing here"), (False, "no_match"))
        self.assertEqual(rules.evaluate(404, "FOUND"), (False, "http_error"))
        regex = MatchRules(success_regex=re.compile(r'"email":"[^"]+"'))
        self.assertEqual(regex.evaluate(200, '{"email":"a@b.c"}'), (True, "success_regex"))
        self.assertEqual(regex.evaluate(200, '{"email":null}'), (False, "no_match"))
        default = MatchRules()
        self.assertEqual(default.evaluate(200, "anything"), (True, "http_ok"))
        self.assertEqual(default.evaluate(500, "anything"), (False, "http_error"))
        fail_regex = MatchRules(fail_regex=re.compile(r"error|denied"))
        self.assertEqual(fail_regex.evaluate(200, "access denied"), (False, "fail_regex"))

    def test_ids_crawl_and_hits_file(self):
        with IdSite() as site:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "ids.jsonl")
                cfg = CrawlConfig(
                    mode="ids",
                    url_template=site.base + "/item/{id}",
                    id_type="numeric",
                    id_length=3,
                    id_count=12,
                    success_string="FOUND",
                    fail_string="not found",
                    output=out,
                    concurrency=4,
                    per_host_concurrency=2,
                    respect_robots=False,
                )
                engine = CrawlEngine(cfg)
                asyncio.run(engine.run())
                self.assertEqual(engine.state, "finished")
                self.assertEqual(engine.stats.pages_fetched, 12)
                self.assertEqual(engine.stats.hits, 6)
                hits = [r for r in engine.results if r.get("success") is True]
                misses = [r for r in engine.results if r.get("success") is False]
                self.assertEqual(len(hits), 6)
                self.assertEqual(len(misses), 6)
                for rec in hits:
                    self.assertEqual(rec["match"], "success_string")
                    self.assertIn(rec["id"], rec["url"])
                for rec in misses:
                    self.assertEqual(rec["match"], "fail_string")
                hits_path = os.path.join(tmp, "ids.hits.jsonl")
                self.assertTrue(os.path.exists(hits_path))
                with open(hits_path, "r", encoding="utf-8") as fh:
                    lines = [json.loads(line) for line in fh if line.strip()]
                self.assertEqual(len(lines), 6)
                self.assertTrue(all(rec["success"] is True for rec in lines))
                self.assertTrue(any(entry["level"] == "hit" for entry in engine.logs))
                self.assertEqual(engine.snapshot_stats()["hits_output"], hits_path)

    def test_ids_regex_json_and_http_error(self):
        with IdSite() as site:
            with tempfile.TemporaryDirectory() as tmp:
                cfg = CrawlConfig(
                    mode="ids",
                    url_template=site.base + "/json?id={id}",
                    id_type="hex",
                    id_length=4,
                    id_count=4,
                    success_regex=r'"email":"[^"]+"',
                    output=os.path.join(tmp, "json.jsonl"),
                    respect_robots=False,
                )
                engine = CrawlEngine(cfg)
                asyncio.run(engine.run())
                self.assertEqual(engine.state, "finished")
                self.assertEqual(engine.stats.hits, 4)
                self.assertTrue(all(r["match"] == "success_regex" for r in engine.results))
                self.assertTrue(all(r["content_type"].startswith("application/json") for r in engine.results))

                cfg2 = CrawlConfig(
                    mode="ids",
                    url_template=site.base + "/missing/{id}",
                    id_type="alpha",
                    id_length=3,
                    id_count=3,
                    success_string="FOUND",
                    output=os.path.join(tmp, "missing.jsonl"),
                    respect_robots=False,
                )
                engine2 = CrawlEngine(cfg2)
                asyncio.run(engine2.run())
                self.assertEqual(engine2.stats.hits, 0)
                self.assertTrue(all(r["success"] is False and r["match"] == "http_404" for r in engine2.results))

    def test_config_validation(self):
        cfg = CrawlConfig(mode="ids", url_template="https://example.com/item/{id}", id_count=800)
        self.assertEqual(cfg.validate(), [])
        self.assertEqual(cfg.max_pages, 800)
        self.assertEqual(cfg.seeds, ["https://example.com/item/000000"])
        self.assertTrue(CrawlConfig(mode="ids").validate())
        self.assertTrue(CrawlConfig(mode="ids", url_template="https://example.com/item/").validate())
        self.assertTrue(CrawlConfig(mode="ids", url_template="https://example.com/{id}", success_regex="(").validate())
        with self.assertRaises(ValueError):
            CrawlConfig(mode="ids", url_template="https://example.com/{id}", id_type="bogus")
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], proxies=["ftp://host:21"])
        parsed = CrawlConfig.from_dict({
            "mode": "ids",
            "url_template": "https://example.com/{id}",
            "proxies": "http://a:1\nsocks5://b:2",
            "id_count": 5,
        })
        self.assertEqual(parsed.proxies, ["http://a:1", "socks5://b:2"])
        self.assertEqual(parsed.id_count, 5)

    def test_gui_ids_mode(self):
        from crawler.server import AppState, CrawlHTTPServer

        app = AppState()
        httpd = CrawlHTTPServer(("127.0.0.1", 0), app)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            with IdSite() as site:
                payload = json.dumps({
                    "config": {
                        "mode": "ids",
                        "url_template": site.base + "/item/{id}",
                        "id_type": "numeric",
                        "id_length": 3,
                        "id_count": 6,
                        "success_string": "FOUND",
                        "fail_string": "not found",
                        "respect_robots": False,
                        "output": os.path.join(tempfile.gettempdir(), "gui-ids-test.jsonl"),
                    }
                }).encode("utf-8")
                req = Request(base + "/api/start", data=payload, headers={"Content-Type": "application/json"}, method="POST")
                with urlopen(req, timeout=10) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(json.loads(resp.read())["ok"])
                deadline = time.time() + 30
                state = {}
                while time.time() < deadline:
                    with urlopen(base + "/api/state", timeout=5) as resp:
                        state = json.loads(resp.read())
                    if state.get("state") in ("finished", "stopped", "error"):
                        break
                    time.sleep(0.2)
                self.assertEqual(state.get("state"), "finished", state)
                self.assertEqual(state["stats"]["hits"], 3)
                self.assertTrue(any(r.get("success") is True for r in state["results"]))
                with urlopen(base + "/api/export?format=jsonl&hits=1", timeout=5) as resp:
                    body = resp.read().decode("utf-8")
                lines = [json.loads(line) for line in body.splitlines() if line.strip()]
                self.assertEqual(len(lines), 3)
                self.assertTrue(all(rec["success"] is True for rec in lines))
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)


class ProxyTests(unittest.TestCase):
    def test_proxy_pool(self):
        from crawler.proxies import ProxyPool, normalize_proxy

        self.assertEqual(normalize_proxy("127.0.0.1:8080"), "http://127.0.0.1:8080")
        self.assertEqual(normalize_proxy("socks5://u:p@host:1080"), "socks5://u:p@host:1080")
        self.assertIsNone(normalize_proxy(""))
        self.assertIsNone(normalize_proxy("# comment"))
        self.assertIsNone(normalize_proxy("ftp://host:21"))
        pool = ProxyPool(["http://a:1", "http://b:2"], cooldown=60, max_failures=2)
        self.assertEqual([pool.acquire(), pool.acquire(), pool.acquire()], ["http://a:1", "http://b:2", "http://a:1"])
        pool.report("http://a:1", False)
        pool.report("http://a:1", False)
        self.assertEqual(pool.acquire(), "http://b:2")
        self.assertEqual(pool.acquire(), "http://b:2")
        self.assertGreater(pool.snapshot()["http://a:1"]["cooldown"], 0)
        pool.report("http://b:2", True)
        self.assertEqual(pool.snapshot()["http://b:2"]["failures"], 0)

    def test_crawl_through_proxy(self):
        seen = []

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):  # noqa: A003
                pass

            def do_GET(self):  # noqa: N802
                seen.append(self.path)
                try:
                    with urlopen(self.path, timeout=5) as resp:
                        body = resp.read()
                        self.send_response(resp.status)
                        self.send_header("Content-Type", resp.headers.get("Content-Type", "text/html"))
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                except Exception:
                    self.send_response(502)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        proxy = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        proxy.daemon_threads = True
        pt = threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        pt.start()
        proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"
        try:
            with TestSite() as site:
                cfg = CrawlConfig(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=3,
                    max_depth=1,
                    concurrency=2,
                    per_host_concurrency=1,
                    near_dup=False,
                    respect_robots=False,
                    proxies=[proxy_url],
                )
                engine = CrawlEngine(cfg)
                asyncio.run(engine.run())
                self.assertEqual(engine.state, "finished")
                self.assertGreaterEqual(engine.stats.pages_fetched, 1)
                self.assertGreaterEqual(engine.stats.pages_ok, 1)
                self.assertTrue(seen)
                self.assertTrue(all(u.startswith(site.base) for u in seen))
                self.assertIn(proxy_url, engine.snapshot_stats().get("proxies", {}))
        finally:
            proxy.shutdown()
            proxy.server_close()
            pt.join(timeout=2)

    def test_cli_ids_mode(self):
        with IdSite() as site:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "cli-ids.jsonl")
                cmd = [
                    sys.executable, os.path.join(ROOT, "crawl.py"), "cli",
                    "--mode", "ids",
                    "--url-template", site.base + "/item/{id}",
                    "--id-type", "numeric", "--id-length", "3", "--id-count", "6",
                    "--success-string", "FOUND", "--fail-string", "not found",
                    "--no-robots", "--output", out, "--json", "--quiet",
                ]
                proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                summary = json.loads(proc.stdout)
                self.assertEqual(summary["pages_fetched"], 6)
                self.assertEqual(summary["hits"], 3)
                self.assertTrue(os.path.exists(os.path.join(tmp, "cli-ids.hits.jsonl")))
                with open(out, "r", encoding="utf-8") as fh:
                    records = [json.loads(line) for line in fh if line.strip()]
                self.assertEqual(len(records), 6)
                self.assertTrue(all("id" in rec and "success" in rec for rec in records))

if __name__ == "__main__":
    unittest.main(verbosity=2)
