"""Tests for the features incorporated from crawler research and stealth modules."""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.cache import ResponseCache  # noqa: E402
from crawler.config import CrawlConfig  # noqa: E402
from crawler.engine import CrawlEngine  # noqa: E402
from crawler.extract import extract_fields, normalize_rule, parse_extract_specs, parse_jsonld, parse_shorthand  # noqa: E402
from crawler.frontier import Frontier, seed_scope  # noqa: E402
from crawler.parser import parse_html  # noqa: E402
from crawler.robots import RobotsCache, parse_robots  # noqa: E402
from crawler.sitemaps import discover_sitemaps, parse_sitemap, parse_sitemap_entries  # noqa: E402
from crawler.state import StateStore  # noqa: E402
from crawler.urlshape import UrlShapeFilter  # noqa: E402
from crawler.warc import WarcWriter, sha1_digest, surt  # noqa: E402


class FeatureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def _send(self, status, body=b"", ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_GET(self):  # noqa: N802
        srv = self.server
        srv.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
        path = urlsplit(self.path).path
        route = srv.routes.get(self.path) or srv.routes.get(path)
        if route is None:
            self._send(404, "<html><head><title>Not Found</title></head><body>not found</body></html>")
            return
        if callable(route):
            route(self)
            return
        status, body, ctype, extra = route
        self._send(status, body, ctype, extra)


class FeatureSite:
    def __init__(self, routes=None):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), FeatureHandler)
        self.httpd.daemon_threads = True
        self.httpd.routes = dict(routes or {})
        self.httpd.requests = []
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    @property
    def routes(self):
        return self.httpd.routes

    @property
    def requests(self):
        return self.httpd.requests

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def run_engine(cfg: CrawlConfig) -> CrawlEngine:
    engine = CrawlEngine(cfg)
    asyncio.run(engine.run())
    return engine


def html_page(title: str, body: str, links: list[str] | None = None) -> str:
    anchors = "".join(f'<a href="{href}">{href}</a>' for href in (links or []))
    return f"<html><head><title>{title}</title></head><body><h1>{title}</h1><p>{body}</p>{anchors}</body></html>"


# --------------------------------------------------------------------------- extraction
class ExtractTests(unittest.TestCase):
    FIXTURE = """<!doctype html><html><head><title>Widget</title>
    <script type="application/ld+json">{"@context":"https://schema.org","@type":"Product","name":"Widget","offers":{"price":"19.99"},"@graph":[{"@type":"BreadcrumbList","name":"Home"}]}</script>
    </head><body>
    <div class="card" data-id="42"><h2 class="title">Widget Pro</h2><span class="price">$19.99</span>
    <a class="link" href="/p/42">Details</a></div>
    <div class="card" data-id="43"><h2 class="title">Widget Mini</h2><span class="price">$9.99</span>
    <a class="link" href="/p/43">Details</a></div>
    <p>Contact sales@example.com or call 555-1234.</p>
    </body></html>"""

    def test_xpath_css_attr_all_regex_jsonld(self):
        rules = parse_extract_specs(
            [
                "title=//title",
                "first_card=css:.card .title",
                "data_id=css:.card@data-id",
                "href=css:a.link@href",
                "email=regex:[\\w.+-]+@[\\w-]+\\.[\\w.]+",
                "ld_name=jsonld:name",
                "ld_price=jsonld:offers.price",
                "ld_graph=jsonld:@graph.name",
                "missing=//span[@class='nope']",
            ]
        )
        rules.append(normalize_rule({"name": "all_titles", "kind": "css", "selector": ".card .title", "all": True}))
        page = parse_html(
            self.FIXTURE.encode(),
            "text/html",
            "https://example.com/products",
            extract_rules=rules,
            jsonld=True,
        )
        ex = page.extracted
        self.assertEqual(ex["title"], "Widget")
        self.assertEqual(ex["first_card"], "Widget Pro")
        self.assertEqual(ex["all_titles"], ["Widget Pro", "Widget Mini"])
        self.assertEqual(ex["data_id"], "42")
        self.assertEqual(ex["href"], "/p/42")
        self.assertEqual(ex["email"], "sales@example.com")
        self.assertEqual(ex["ld_name"], "Widget")
        self.assertEqual(ex["ld_price"], "19.99")
        self.assertEqual(ex["ld_graph"], "Home")
        self.assertIsNone(ex["missing"])
        self.assertEqual(len(page.jsonld), 1)

    def test_shorthand_pseudo_elements_and_file(self):
        rule = parse_shorthand("link=a::attr(href)")
        self.assertEqual(rule["attr"], "href")
        self.assertEqual(rule["selector"], "a")
        rule2 = parse_shorthand("text=h1::text")
        self.assertEqual(rule2["attr"], "text")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "rules.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "title": {"selector": "title"},
                        "price": {"selector": ".price", "all": True},
                        "price_num": {"selector": ".price", "regex": r"[\d.]+", "type": "float"},
                        "json_name": {"kind": "json", "selector": "user.name"},
                    },
                    fh,
                )
            rules = parse_extract_specs(["extra=css:.card@data-id"], path)
            page = parse_html(self.FIXTURE.encode(), "text/html", "https://example.com/", extract_rules=rules)
            self.assertEqual(page.extracted["title"], "Widget")
            self.assertEqual(page.extracted["price"], ["$19.99", "$9.99"])
            self.assertEqual(page.extracted["price_num"], 19.99)
            self.assertEqual(page.extracted["extra"], "42")
            self.assertIsNone(page.extracted["json_name"])

    def test_json_path_and_invalid_rule(self):
        rules = parse_extract_specs(["name=json:user.name", "first=json:items[0].id", "all=json:items[*].id"])
        data = {"user": {"name": "ada"}, "items": [{"id": 1}, {"id": 2}]}
        out = extract_fields(None, rules, json_data=data)
        self.assertEqual(out, {"name": "ada", "first": 1, "all": [1, 2]})
        with self.assertRaises(ValueError):
            parse_extract_specs(["bad=regex:("])
        with self.assertRaises(ValueError):
            parse_extract_specs(["no_equals"])


# --------------------------------------------------------------------------- url shape
class UrlShapeTests(unittest.TestCase):
    def test_wildcard_collapse(self):
        f = UrlShapeFilter(threshold=10)
        allowed = [f.check(f"https://example.com/users/{i}") for i in range(1, 31)]
        self.assertEqual(sum(allowed), 10)
        self.assertEqual(f.skipped, 20)
        self.assertEqual(f.snapshot()["wildcards"], [1])

    def test_static_paths_and_posts(self):
        f = UrlShapeFilter(threshold=5)
        self.assertTrue(f.check("https://example.com/about"))
        self.assertTrue(f.check("https://example.com/contact"))
        self.assertFalse(f.check("https://example.com/about"))
        g = UrlShapeFilter(threshold=5)
        for i in range(1, 6):
            g.check(f"https://example.com/users/{i}")
        self.assertTrue(g.check("https://example.com/users/1/posts"))
        self.assertFalse(g.check("https://example.com/users/2/posts"))


# --------------------------------------------------------------------------- frontier
class FrontierTests(unittest.TestCase):
    def _frontier(self, **kwargs):
        cfg = CrawlConfig(seeds=["https://example.com/"], mode="manual", **kwargs)
        hosts, domains = seed_scope(cfg.seeds)
        return Frontier(cfg, hosts, domains)

    def test_traps_and_reasons(self):
        f = self._frontier(max_url_length=60, max_path_segments=5, max_query_params=3)
        self.assertFalse(f.should_visit("https://example.com/" + "a" * 80, 0))
        self.assertFalse(f.should_visit("https://example.com/a/a/a/a/b", 0))
        self.assertFalse(f.should_visit("https://example.com/search?a=1&b=2&c=3&d=4", 0))
        self.assertTrue(f.should_visit("https://example.com/ok/page", 0))
        self.assertFalse(f.should_visit("https://other.example/x", 0))
        rejected = []
        f.on_reject = lambda url, parent, reason, depth: rejected.append((url, reason))
        self.assertFalse(f.add("https://example.com/" + "a" * 80, 0))
        self.assertFalse(f.add("https://example.com/a/a/a/a/b", 0))
        self.assertFalse(f.add("https://example.com/search?a=1&b=2&c=3&d=4", 0))
        self.assertFalse(f.add("https://other.example/x", 0))
        reasons = {r for _, r in rejected}
        self.assertIn("url_length", reasons)
        self.assertIn("trap", reasons)
        self.assertIn("scope", reasons)
        self.assertEqual(f.rejections.get("url_length"), 1)

    def test_similar_filter_and_strategies(self):
        f = self._frontier(filter_similar=True, filter_similar_threshold=3, max_depth=-1)
        added = [f.add(f"https://example.com/item/{i}", 0) for i in range(1, 8)]
        self.assertEqual(sum(added), 3)
        self.assertEqual(f.rejections.get("similar"), 4)

        cfg = CrawlConfig(seeds=["https://example.com/"], mode="manual", strategy="dfs")
        hosts, domains = seed_scope(cfg.seeds)
        dfs = Frontier(cfg, hosts, domains)
        dfs.add("https://example.com/a", 1)
        dfs.add("https://example.com/b", 1)
        dfs.add("https://example.com/c", 1)

        class AlwaysReady:
            def can_acquire(self, host):
                return True

        order = []
        while not dfs.empty():
            item = dfs.pop_ready(AlwaysReady())
            order.append(item.url)
        self.assertEqual(order, ["https://example.com/c", "https://example.com/b", "https://example.com/a"])

        cfg2 = CrawlConfig(seeds=["https://example.com/"], mode="manual", strategy="priority")
        hosts2, domains2 = seed_scope(cfg2.seeds)
        pf = Frontier(cfg2, hosts2, domains2)
        pf.add("https://example.com/low", 0, priority=0.1)
        pf.add("https://example.com/high", 0, priority=0.9)
        first = pf.pop_ready(AlwaysReady())
        self.assertEqual(first.url, "https://example.com/high")


# --------------------------------------------------------------------------- cache
class CacheTests(unittest.TestCase):
    def test_replay_ttl_corrupt_and_no_store(self):
        routes = {
            "/page": (200, html_page("Cached", "hello cached page"), "text/html", {"Cache-Control": "max-age=60"}),
            "/nostore": (200, html_page("NoStore", "no store"), "text/html", {"Cache-Control": "no-store"}),
            "/err": (500, "boom", "text/plain", {}),
        }
        with FeatureSite(routes) as site, tempfile.TemporaryDirectory() as tmp:
            cfg = CrawlConfig(
                seeds=[site.base + "/page"],
                mode="manual",
                max_pages=1,
                respect_robots=False,
                cache_dir=tmp,
                cache_ttl=3600,
            )
            e1 = run_engine(cfg)
            self.assertEqual(e1.stats.pages_ok, 1)
            self.assertEqual(len(site.requests), 1)
            e2 = run_engine(cfg)
            self.assertEqual(e2.stats.cached, 1)
            self.assertEqual(len(site.requests), 1)
            self.assertTrue(e2.results[0]["cached"])
            self.assertEqual(e2.results[0]["title"], "Cached")

            cache = ResponseCache(tmp, ttl=3600)
            cache.put(site.base + "/nostore", 200, {"cache-control": "no-store"}, b"x")
            self.assertIsNone(cache.get(site.base + "/nostore"))
            cache.put(site.base + "/err", 500, {}, b"x")
            self.assertIsNone(cache.get(site.base + "/err"))
            cache.put(site.base + "/good", 200, {"content-type": "text/html"}, b"ok")
            self.assertIsNotNone(cache.get(site.base + "/good"))
            key = ResponseCache._key(site.base + "/good")
            with open(os.path.join(tmp, key + ".json"), "w", encoding="utf-8") as fh:
                fh.write("{corrupt")
            self.assertIsNone(cache.get(site.base + "/good"))
            self.assertGreaterEqual(cache.corrupt, 1)
            expired = ResponseCache(tmp, ttl=0.001)
            expired.put(site.base + "/ttl", 200, {}, b"x")
            time.sleep(0.01)
            self.assertIsNone(expired.get(site.base + "/ttl"))


# --------------------------------------------------------------------------- state / resume
class StateResumeTests(unittest.TestCase):
    def test_true_resume_and_robots_cache(self):
        routes = {"/robots.txt": (200, "User-agent: *\nAllow: /\n", "text/plain", {})}
        for i in range(20):
            links = [f"/p{i + 1}"] if i < 19 else []
            routes[f"/p{i}"] = (200, html_page(f"Page {i}", f"unique content number {i} " * 5, links), "text/html", {})
        routes["/"] = (200, html_page("Home", "home page", ["/p0"]), "text/html", {})
        with FeatureSite(routes) as site, tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "crawl.state.db")
            out = os.path.join(tmp, "out.jsonl")
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=8,
                max_depth=-1,
                concurrency=1,
                per_host_concurrency=1,
                respect_robots=True,
                state_file=state,
                output=out,
                output_format="jsonl",
            )
            e1 = run_engine(cfg)
            self.assertEqual(e1.state, "finished")
            self.assertEqual(e1.stats.pages_fetched, 8)
            self.assertTrue(os.path.exists(state))

            cfg2 = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=100,
                max_depth=-1,
                concurrency=1,
                per_host_concurrency=1,
                respect_robots=True,
                state_file=state,
                output=out,
                output_format="jsonl",
                resume=True,
            )
            e2 = run_engine(cfg2)
            self.assertEqual(e2.state, "finished")
            urls = [r["url"] for r in e1.results] + [r["url"] for r in e2.results]
            self.assertEqual(len(urls), 21)
            self.assertEqual(len(set(urls)), 21)
            robots_hits = [r for r in site.requests if r["path"] == "/robots.txt"]
            self.assertEqual(len(robots_hits), 1)
            self.assertGreaterEqual(e2.stats.pages_fetched, 21)

    def test_state_store_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(os.path.join(tmp, "s.db"))
            cfg = CrawlConfig(seeds=["https://example.com/"], mode="manual")
            hosts, domains = seed_scope(cfg.seeds)
            f = Frontier(cfg, hosts, domains)
            f.add("https://example.com/a", 0, None, force=True)
            f.add("https://example.com/b", 1, "https://example.com/a", force=True)
            store.save_frontier(f)
            f2 = Frontier(cfg, hosts, domains)
            restored = store.load_frontier(f2)
            self.assertEqual(restored, 2)
            self.assertEqual(f2.total, 2)
            self.assertIn("https://example.com/a", f2.seen)
            store.close()


# --------------------------------------------------------------------------- WARC / CDX
class WarcTests(unittest.TestCase):
    def test_surt_and_digest(self):
        self.assertEqual(surt("https://www.commoncrawl.org/get-started"), "org,commoncrawl)/get-started")
        self.assertEqual(surt("http://example.com/a/b?x=1"), "com,example)/a/b?x=1")
        self.assertTrue(sha1_digest(b"hello").startswith("sha1:"))

    def test_warc_and_cdx_output(self):
        routes = {
            "/": (200, html_page("Home", "warc home", ["/a"]), "text/html", {}),
            "/a": (200, html_page("A", "warc page a"), "text/html", {}),
        }
        with FeatureSite(routes) as site, tempfile.TemporaryDirectory() as tmp:
            warc_path = os.path.join(tmp, "crawl.warc.gz")
            cdx_path = os.path.join(tmp, "crawl.cdxj")
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=2,
                respect_robots=False,
                warc=warc_path,
                cdx=cdx_path,
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.state, "finished")
            self.assertTrue(os.path.exists(warc_path))
            with open(warc_path, "rb") as fh:
                raw = fh.read()
            self.assertTrue(raw.startswith(b"\x1f\x8b"))
            records = []
            pos = 0
            while pos < len(raw):
                import zlib

                dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                chunk = dec.decompress(raw[pos:])
                records.append(chunk)
                consumed = len(raw) - pos - len(dec.unused_data)
                pos += consumed
            types = [r.split(b"\r\n", 2)[1].decode() for r in records]
            self.assertTrue(any("warcinfo" in t for t in types))
            self.assertTrue(any("response" in t for t in types))
            responses = [r for r in records if b"WARC-Type: response" in r]
            self.assertEqual(len(responses), 2)
            self.assertIn(b"WARC-Target-URI: " + site.base.encode() + b"/", responses[0])
            self.assertIn(b"HTTP/1.1 200 OK", responses[0])
            self.assertIn(b"warc home", responses[0])
            with open(cdx_path, "r", encoding="utf-8") as fh:
                lines = [line for line in fh if line.strip()]
            self.assertEqual(len(lines), 2)
            first = json.loads(lines[0].split(" ", 2)[2])
            self.assertEqual(first["status"], 200)
            self.assertTrue(first["digest"].startswith("sha1:"))
            self.assertGreater(first["length"], 0)
            self.assertEqual(first["filename"], "crawl.warc.gz")

    def test_cdx_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            cdx = os.path.join(tmp, "only.cdxj")
            w = WarcWriter(None, cdx_path=cdx)
            w.open()
            w.write_exchange("https://example.com/x", 200, {"content-type": "text/html"}, b"hi")
            w.close()
            with open(cdx, "r", encoding="utf-8") as fh:
                line = fh.read().strip()
            self.assertTrue(line.startswith("com,example)/x "))
            data = json.loads(line.split(" ", 2)[2])
            self.assertEqual(data["url"], "https://example.com/x")
            self.assertEqual(data["mime"], "text/html")


# --------------------------------------------------------------------------- stealth integration
class StealthIntegrationTests(unittest.TestCase):
    def test_headers_referer_and_cookies(self):
        def root(handler):
            handler._send(
                200,
                html_page("Root", "root page", ["/child"]),
                extra={"Set-Cookie": "sid=abc123; Path=/"},
            )

        def child(handler):
            cookie = handler.headers.get("Cookie", "")
            if "sid=abc123" in cookie:
                handler._send(200, html_page("Child", "child with cookie"))
            else:
                handler._send(403, html_page("Denied", "missing cookie"))

        routes = {"/": root, "/child": child}
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=2,
                max_depth=1,
                respect_robots=False,
                headers=["X-Test: hello"],
                cookie="pref=dark",
                impersonate="chrome",
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.state, "finished")
            by_url = {r["url"]: r for r in engine.results}
            self.assertEqual(by_url[site.base + "/child"]["status"], 200)
            root_req = [r for r in site.requests if r["path"] == "/"][0]
            child_req = [r for r in site.requests if r["path"] == "/child"][0]
            self.assertEqual(root_req["headers"].get("x-test"), "hello")
            self.assertIn("pref=dark", root_req["headers"].get("cookie", ""))
            self.assertEqual(root_req["headers"].get("sec-fetch-site"), "none")
            self.assertEqual(root_req["headers"].get("sec-fetch-mode"), "navigate")
            self.assertIn("Chrome/", root_req["headers"].get("user-agent", ""))
            self.assertIn("sid=abc123", child_req["headers"].get("cookie", ""))
            self.assertEqual(child_req["headers"].get("sec-fetch-site"), "same-origin")
            self.assertEqual(child_req["headers"].get("referer"), site.base + "/")

    def test_conditional_recheck_304(self):
        def page(handler):
            if handler.headers.get("If-None-Match") == '"v1"':
                handler._send(304, b"", "text/html", {"ETag": '"v1"'})
            else:
                handler._send(200, html_page("Versioned", "version one"), "text/html", {"ETag": '"v1"'})

        with FeatureSite({"/page": page}) as site, tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "s.db")
            out = os.path.join(tmp, "out.jsonl")
            cfg = CrawlConfig(
                seeds=[site.base + "/page"],
                mode="manual",
                max_pages=1,
                respect_robots=False,
                state_file=state,
                output=out,
                output_format="jsonl",
            )
            e1 = run_engine(cfg)
            self.assertEqual(e1.results[0]["status"], 200)
            cfg2 = CrawlConfig(
                seeds=[site.base + "/page"],
                mode="manual",
                max_pages=1,
                respect_robots=False,
                state_file=state,
                output=out,
                output_format="jsonl",
                resume=True,
                recheck=True,
            )
            e2 = run_engine(cfg2)
            self.assertEqual(e2.results[0]["status"], 304)
            self.assertTrue(e2.results[0]["not_modified"])
            self.assertEqual(e2.stats.not_modified, 1)
            second = [r for r in site.requests if r["path"] == "/page"][1]
            self.assertEqual(second["headers"].get("if-none-match"), '"v1"')

    def test_pacing_rate_spacing(self):
        routes = {f"/p{i}": (200, html_page(f"P{i}", f"page {i}"), "text/html", {}) for i in range(4)}
        routes["/"] = (200, html_page("Home", "home", ["/p0", "/p1", "/p2", "/p3"]), "text/html", {})
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=5,
                max_depth=1,
                concurrency=4,
                per_host_concurrency=4,
                respect_robots=False,
                pacing_rate=5.0,
                pacing_burst=1.0,
                pacing_jitter=0.0,
            )
            started = time.monotonic()
            engine = run_engine(cfg)
            elapsed = time.monotonic() - started
            self.assertEqual(engine.state, "finished")
            self.assertEqual(engine.stats.pages_fetched, 5)
            self.assertGreaterEqual(elapsed, 0.6)

    def test_block_detection_and_soft_404(self):
        routes = {
            "/": (200, html_page("Home", "home page", ["/cf", "/soft"]), "text/html", {}),
            "/cf": (
                403,
                "<html><head><title>Just a moment...</title></head><body>Checking your browser before accessing</body></html>",
                "text/html",
                {"cf-mitigated": "challenge"},
            ),
            "/soft": (
                200,
                "<html><head><title>Page not found</title></head><body><h1>Sorry</h1><p>This page could not be found.</p></body></html>",
                "text/html",
                {},
            ),
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=3,
                max_depth=1,
                respect_robots=False,
            )
            engine = run_engine(cfg)
            by_url = {r["url"]: r for r in engine.results}
            cf = by_url[site.base + "/cf"]
            self.assertEqual(cf["bot_block"], "challenge")
            self.assertEqual(cf["error"], "blocked_challenge")
            self.assertEqual(cf["links_count"], 0)
            soft = by_url[site.base + "/soft"]
            self.assertTrue(soft["soft_404"])
            self.assertTrue(soft["skipped"])
            self.assertEqual(soft["skip_reason"], "soft_404")
            self.assertGreaterEqual(engine.stats.blocked, 1)
            self.assertGreaterEqual(engine.stats.soft_404, 1)
            hosts = engine.snapshot_stats()["hosts"]
            self.assertGreater(hosts[site.base.split("//")[1].split(":")[0]]["cooldown"], 0)

    def test_early_content_type_abort(self):
        big = b"\x89PNG\r\n\x1a\n" + b"x" * (2 * 1024 * 1024)

        class ImageHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            sent = 0

            def log_message(self, fmt, *args):  # noqa: A003
                pass

            def do_GET(self):  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(big)))
                self.end_headers()
                try:
                    for i in range(0, len(big), 65536):
                        self.wfile.write(big[i : i + 65536])
                        ImageHandler.sent += 65536
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), ImageHandler)
        httpd.daemon_threads = True
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        try:
            cfg = CrawlConfig(seeds=[base + "/img.png"], mode="manual", max_pages=1, respect_robots=False)
            engine = run_engine(cfg)
            rec = engine.results[0]
            self.assertTrue(rec["skipped"])
            self.assertEqual(rec["skip_reason"], "content_type:image/png")
            self.assertEqual(rec["size_bytes"], 0)
            self.assertLess(engine.stats.bytes_downloaded, 1024)
            time.sleep(0.1)
            self.assertLess(ImageHandler.sent, len(big))
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)


# --------------------------------------------------------------------------- ID mode errors
class IdMatchErrorsTests(unittest.TestCase):
    def test_match_on_error_status(self):
        routes = {}
        for digit in range(10):
            body = "<html><body>account found here</body></html>" if digit == 1 else "<html><body>nothing</body></html>"
            routes[f"/item/{digit}"] = (404, body, "text/html", {})
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                mode="ids",
                url_template=site.base + "/item/{id}",
                id_type="numeric",
                id_length=1,
                id_count=10,
                success_string="account found",
                respect_robots=False,
                id_match_errors=True,
            )
            engine = run_engine(cfg)
            by_id = {r["id"]: r for r in engine.results}
            self.assertEqual(len(by_id), 10)
            self.assertTrue(by_id["1"]["success"])
            self.assertEqual(by_id["1"]["match"], "success_string")
            self.assertFalse(by_id["2"]["success"])
            self.assertEqual(engine.stats.hits, 1)

            cfg2 = CrawlConfig(
                mode="ids",
                url_template=site.base + "/item/{id}",
                id_type="numeric",
                id_length=1,
                id_count=10,
                success_string="account found",
                respect_robots=False,
            )
            engine2 = run_engine(cfg2)
            self.assertEqual(engine2.stats.hits, 0)
            self.assertTrue(all(r["match"] == "http_404" for r in engine2.results))


# --------------------------------------------------------------------------- budgets
class BudgetTests(unittest.TestCase):
    def test_duration_and_domain_budget(self):
        def slow(handler):
            time.sleep(0.15)
            handler._send(200, html_page("Slow", "slow page"))

        routes = {f"/s{i}": slow for i in range(10)}
        routes["/"] = (200, html_page("Home", "home", [f"/s{i}" for i in range(10)]), "text/html", {})
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=100,
                max_depth=1,
                concurrency=1,
                per_host_concurrency=1,
                respect_robots=False,
                max_duration=0.4,
            )
            started = time.monotonic()
            engine = run_engine(cfg)
            self.assertEqual(engine.state, "finished")
            self.assertEqual(engine.stats.stop_reason, "duration")
            self.assertLess(time.monotonic() - started, 2.0)

            cfg2 = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=100,
                max_depth=1,
                concurrency=2,
                per_host_concurrency=2,
                respect_robots=False,
                max_pages_per_domain=3,
            )
            engine2 = run_engine(cfg2)
            self.assertEqual(engine2.stats.pages_fetched, 3)

    def test_stale_pages_and_max_bytes(self):
        routes = {"/": (200, html_page("Home", "home", ["/a", "/b", "/c"]), "text/html", {})}
        for name in ("a", "b", "c"):
            routes[f"/{name}"] = (200, html_page(name.upper(), f"page {name}", ["/"]), "text/html", {})
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=100,
                max_depth=5,
                concurrency=1,
                per_host_concurrency=1,
                respect_robots=False,
                stale_pages=2,
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.stats.stop_reason, "stale")
            self.assertLessEqual(engine.stats.pages_fetched, 3)

            cfg2 = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=100,
                max_depth=5,
                respect_robots=False,
                max_bytes=10,
            )
            engine2 = run_engine(cfg2)
            self.assertEqual(engine2.stats.stop_reason, "max_bytes")
            self.assertEqual(engine2.stats.pages_fetched, 1)


# --------------------------------------------------------------------------- JS crawl / JSON
class JsCrawlTests(unittest.TestCase):
    def test_inline_and_linked_js_endpoints(self):
        routes = {
            "/": (
                200,
                """<html><head><title>App</title></head><body>
                <script>fetch("/api/v1/users"); const x = "/api/v2/orders";</script>
                <script src="/static/app.js"></script></body></html>""",
                "text/html",
                {},
            ),
            "/static/app.js": (
                200,
                'const a = "/api/v3/items"; //# sourceMappingURL=app.js.map\n',
                "application/javascript",
                {},
            ),
            "/api/v1/users": (200, '{"users":[1,2]}', "application/json", {}),
            "/api/v2/orders": (200, '{"orders":[]}', "application/json", {}),
            "/api/v3/items": (200, '{"items":[]}', "application/json", {}),
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=20,
                max_depth=2,
                respect_robots=False,
                js_crawl=True,
            )
            engine = run_engine(cfg)
            urls = {r["url"] for r in engine.results}
            self.assertIn(site.base + "/api/v1/users", urls)
            self.assertIn(site.base + "/api/v2/orders", urls)
            self.assertIn(site.base + "/static/app.js", urls)
            self.assertIn(site.base + "/api/v3/items", urls)
            js_rec = [r for r in engine.results if r["url"].endswith("/static/app.js")][0]
            self.assertTrue(js_rec.get("js_asset"))
            api_rec = [r for r in engine.results if r["url"].endswith("/api/v1/users")][0]
            self.assertEqual(api_rec["json_keys"], ["users"])

    def test_json_content_type_recorded(self):
        routes = {"/data.json": (200, '{"alpha": 1, "beta": [2, 3]}', "application/json", {})}
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(seeds=[site.base + "/data.json"], mode="manual", max_pages=1, respect_robots=False)
            engine = run_engine(cfg)
            rec = engine.results[0]
            self.assertFalse(rec.get("skipped", False))
            self.assertEqual(rec["json_keys"], ["alpha", "beta"])
            self.assertEqual(rec["mime_detected"], "application/json")


# --------------------------------------------------------------------------- render
class RenderTests(unittest.TestCase):
    def test_render_always_with_fake_chrome(self):
        with tempfile.TemporaryDirectory() as tmp:
            chrome = os.path.join(tmp, "fake-chrome")
            with open(chrome, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nprintf '%s' '<html><head><title>Rendered</title></head><body><p>rendered by js</p><a href=\"/rendered-child\">child</a></body></html>'\n")
            os.chmod(chrome, os.stat(chrome).st_mode | stat.S_IEXEC)
            routes = {
                "/": (200, "<html><body>static shell</body></html>", "text/html", {}),
                "/rendered-child": (200, html_page("Child", "child page"), "text/html", {}),
            }
            with FeatureSite(routes) as site:
                cfg = CrawlConfig(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=2,
                    max_depth=1,
                    respect_robots=False,
                    render="always",
                    chrome_path=chrome,
                )
                engine = run_engine(cfg)
                by_url = {r["url"]: r for r in engine.results}
                root = by_url[site.base + "/"]
                self.assertTrue(root["rendered"])
                self.assertEqual(root["title"], "Rendered")
                self.assertIn(site.base + "/rendered-child", by_url)
                self.assertEqual(engine.stats.rendered, 2)

    def test_find_chrome_detects_flatpak_ungoogled(self):
        from unittest import mock

        from crawler import render

        with tempfile.TemporaryDirectory() as tmp:
            chrome = os.path.join(tmp, "io.github.ungoogled_software.ungoogled_chromium")
            with open(chrome, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(chrome, os.stat(chrome).st_mode | stat.S_IEXEC)
            with mock.patch.object(render, "_FLATPAK_EXPORT_DIRS", (tmp,)), \
                    mock.patch.object(render, "_FLATPAK_APPS", ("io.github.ungoogled_software.ungoogled_chromium",)), \
                    mock.patch.object(render, "CHROME_CANDIDATES", ()), \
                    mock.patch.object(render.shutil, "which", return_value=None):
                self.assertEqual(render.find_chrome(), chrome)

    def test_missing_chrome_falls_back_to_http(self):
        routes = {"/": (200, html_page("Static", "static page"), "text/html", {})}
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=1,
                respect_robots=False,
                render="always",
                chrome_path="/nonexistent/chrome-binary",
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.results[0]["title"], "Static")
            self.assertFalse(engine.results[0]["rendered"])
            self.assertTrue(any("no Chrome" in entry["msg"] for entry in engine.logs))


# --------------------------------------------------------------------------- redirect scope
class RedirectScopeTests(unittest.TestCase):
    def test_out_of_scope_redirect_stops(self):
        with FeatureSite() as site:
            other = f"http://localhost:{site.port}/other"
            site.routes["/go"] = (302, "", "text/html", {"Location": other})
            site.routes["/other"] = (200, html_page("Other", "other host page", ["/leak"]), "text/html", {})
            site.routes["/leak"] = (200, html_page("Leak", "leak"), "text/html", {})
            site.routes["/in"] = (302, "", "text/html", {"Location": "/final"})
            site.routes["/final"] = (200, html_page("Final", "final page"), "text/html", {})
            cfg = CrawlConfig(
                seeds=[site.base + "/go", site.base + "/in"],
                mode="manual",
                max_pages=10,
                max_depth=1,
                respect_robots=False,
            )
            engine = run_engine(cfg)
            by_url = {r["url"]: r for r in engine.results}
            self.assertEqual(by_url[site.base + "/go"]["error"], "redirect_out_of_scope")
            self.assertEqual(by_url[site.base + "/in"]["status"], 200)
            self.assertEqual(by_url[site.base + "/in"]["final_url"], site.base + "/final")
            self.assertNotIn(site.base + "/leak", by_url)
            self.assertFalse(any(r["path"] == "/leak" for r in site.requests))


# --------------------------------------------------------------------------- robots / sitemaps
class RobotsSitemapTests(unittest.TestCase):
    def test_robots_hardening(self):
        async def run():
            async def fetch_403(url, max_bytes):
                return 403, b""

            cache = RobotsCache(fetch_403, "CrawlingKitty/1.0", allow_403=True)
            rules = await cache.get("https://example.com")
            self.assertEqual(rules.status, "http_403")
            self.assertTrue(rules.can_fetch("https://example.com/anything"))

            async def fetch_ok(url, max_bytes):
                return 200, b"User-agent: *\nCrawl-delay: 120\nDisallow: /private\n"

            cache2 = RobotsCache(fetch_ok, "CrawlingKitty/1.0", max_crawl_delay=10.0)
            rules2 = await cache2.get("https://example.com")
            self.assertEqual(rules2.crawl_delay, 10.0)

            async def fetch_agents(url, max_bytes):
                return 200, b"User-agent: CrawlingKitty\nDisallow: /a\n\nUser-agent: OtherBot\nDisallow: /b\n"

            cache3 = RobotsCache(fetch_agents, "CrawlingKitty/1.0", extra_agents=["OtherBot"])
            rules3 = await cache3.get("https://example.com")
            self.assertFalse(rules3.can_fetch("https://example.com/a"))
            self.assertFalse(rules3.can_fetch("https://example.com/b"))

        asyncio.run(run())

    def test_sitemap_metadata_and_since(self):
        xml = b"""<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://example.com/new</loc><lastmod>2026-12-01</lastmod><priority>0.9</priority></url>
          <url><loc>https://example.com/old</loc><lastmod>2020-01-01</lastmod><priority>0.1</priority></url>
          <url><loc>https://example.com/nodate</loc><priority>0.5</priority></url>
        </urlset>"""
        entries, children = parse_sitemap_entries(xml)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["priority"], "0.9")
        urls, _ = parse_sitemap(xml)
        self.assertEqual(len(urls), 3)

        async def run():
            async def fetch(url, max_bytes):
                if url.endswith("/robots.txt"):
                    return 200, b"User-agent: *\nSitemap: https://example.com/sitemap.xml\n"
                if url.endswith("/sitemap.xml"):
                    return 200, xml
                return 404, b""

            cache = RobotsCache(fetch, "CrawlingKitty/1.0")
            await cache.get("https://example.com")
            result = await discover_sitemaps(fetch, cache, ["https://example.com"], since="2026-01-01", with_meta=True)
            locs = [e["loc"] for e in result]
            self.assertIn("https://example.com/new", locs)
            self.assertIn("https://example.com/nodate", locs)
            self.assertNotIn("https://example.com/old", locs)

        asyncio.run(run())


# --------------------------------------------------------------------------- config / CLI
class ConfigFeatureTests(unittest.TestCase):
    def test_roundtrip_and_validation(self):
        cfg = CrawlConfig(
            seeds=["https://example.com"],
            headers=["X-A: 1", "X-B: two"],
            host_rules=["*.example.com:2.0:1"],
            extract=["title=h1"],
            strategy="priority",
            render="auto",
            proxy_strategy="round_robin",
            pacing_jitter_mode="lognormal",
            output_mode="append",
        )
        data = cfg.to_dict()
        cfg2 = CrawlConfig.from_dict(data)
        self.assertEqual(cfg2.headers, ["X-A: 1", "X-B: two"])
        self.assertEqual(cfg2.host_rules, ["*.example.com:2.0:1"])
        self.assertEqual(cfg2.extract, ["title=h1"])
        self.assertEqual(cfg2.strategy, "priority")
        self.assertEqual(cfg2.render, "auto")
        self.assertEqual(cfg2.proxy_strategy, "round_robin")
        self.assertEqual(cfg2.parsed_headers(), {"X-A": "1", "X-B": "two"})
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], headers=["Bad Header"])
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], headers=["X: a\r\nInjected: b"])
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], host_rules=["nope"])
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], proxy_strategy="bogus")
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], render="sometimes")
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], strategy="random")
        self.assertTrue(CrawlConfig(seeds=["https://example.com"], extract=["bad"]).validate())

    def test_config_file_and_set_precedence(self):
        from crawler.cli import config_from_args
        from crawl import build_parser

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ck.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"max_pages": 42, "delay": 0.5, "user_agent": "FromFile/1.0", "extract": ["title=h1"]}, fh)
            parser = build_parser()
            args = parser.parse_args(["cli", "https://example.com", "--config", path, "--delay", "0.1", "--set", "max_pages=7", "--quiet"])
            cfg = config_from_args(args)
            self.assertEqual(cfg.max_pages, 7)
            self.assertEqual(cfg.delay, 0.1)
            self.assertEqual(cfg.user_agent, "FromFile/1.0")
            self.assertEqual(cfg.extract, ["title=h1"])
            self.assertEqual(cfg.seeds, ["https://example.com"])
            bad = parser.parse_args(["cli", "https://example.com", "--set", "nope=1", "--quiet"])
            with self.assertRaises(SystemExit):
                config_from_args(bad)


# --------------------------------------------------------------------------- devtools / GUI
class DevtoolsTests(unittest.TestCase):
    def test_fetch_parse_robots_check_normalize(self):
        routes = {
            "/robots.txt": (200, "User-agent: *\nDisallow: /private\nSitemap: {base}/sitemap.xml\n", "text/plain", {}),
            "/": (
                200,
                """<html><head><title>Dev Home</title><meta name="description" content="dev page"></head>
                <body><h1>Dev Home</h1><p>hello devtools</p><a href="/a">A</a></body></html>""",
                "text/html",
                {},
            ),
            "/a": (200, html_page("A", "page a"), "text/html", {}),
        }
        with FeatureSite(routes) as site:
            def run(*argv):
                cmd = [sys.executable, os.path.join(ROOT, "crawl.py"), *argv]
                return subprocess.run(cmd, capture_output=True, text=True, timeout=60)

            proc = run("fetch", site.base + "/", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["status"], 200)
            self.assertIn("Dev Home", data["body_excerpt"])

            proc = run("parse", site.base + "/", "--extract", "title=h1", "--extract", "link=a@href", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["title"], "Dev Home")
            self.assertEqual(data["extracted"]["title"], "Dev Home")
            self.assertEqual(data["extracted"]["link"], "/a")
            self.assertIn(site.base + "/a", data["links"])

            proc = run("robots", site.base + "/private/x", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["status"], 200)
            self.assertFalse(data["can_fetch"])
            self.assertTrue(data["sitemaps"])

            proc = run("check", site.base + "/", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["robots_allowed"])
            self.assertEqual(data["title"], "Dev Home")

            proc = run("normalize", "https://Example.com/a/../b?utm_source=x&k=1", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["normalized"], "https://example.com/b?k=1")

            proc = run("doctor", "--json")
            self.assertIn(proc.returncode, (0, 1))
            self.assertIn("checks", json.loads(proc.stdout))


class GuiFeatureTests(unittest.TestCase):
    def test_preview_report_enqueue_and_csv_extract(self):
        from crawler.server import AppState, CrawlHTTPServer

        routes = {
            "/": (
                200,
                """<html><head><title>Gui Home</title></head><body><h1>Gui Home</h1>
                <span class="price">$5</span><a href="/next">Next</a></body></html>""",
                "text/html",
                {},
            ),
            "/next": (200, html_page("Next", "next page"), "text/html", {}),
            "/extra": (200, html_page("Extra", "extra page"), "text/html", {}),
        }
        with FeatureSite(routes) as site:
            app = AppState()
            httpd = CrawlHTTPServer(("127.0.0.1", 0), app)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                payload = json.dumps({"url": site.base + "/", "extract": ["title=h1", "price=css:.price"]}).encode()
                req = Request(base + "/api/preview", data=payload, headers={"Content-Type": "application/json"}, method="POST")
                with urlopen(req, timeout=20) as resp:
                    preview = json.loads(resp.read())
                self.assertTrue(preview["ok"])
                self.assertEqual(preview["title"], "Gui Home")
                self.assertEqual(preview["extracted"]["title"], "Gui Home")
                self.assertEqual(preview["extracted"]["price"], "$5")

                start = json.dumps(
                    {
                        "config": {
                            "seeds": [site.base + "/"],
                            "mode": "manual",
                            "max_pages": 1,
                            "max_depth": 1,
                            "respect_robots": False,
                            "extract": ["title=h1", "price=css:.price"],
                        }
                    }
                ).encode()
                req = Request(base + "/api/start", data=start, headers={"Content-Type": "application/json"}, method="POST")
                with urlopen(req, timeout=10) as resp:
                    self.assertTrue(json.loads(resp.read())["ok"])
                deadline = time.time() + 20
                state = {}
                while time.time() < deadline:
                    with urlopen(base + "/api/state", timeout=5) as resp:
                        state = json.loads(resp.read())
                    if state.get("state") in ("finished", "stopped", "error"):
                        break
                    time.sleep(0.1)
                self.assertEqual(state.get("state"), "finished", state)
                self.assertEqual(state["results"][0]["extracted"]["price"], "$5")

                with urlopen(base + "/api/export?format=csv", timeout=5) as resp:
                    csv_body = resp.read().decode("utf-8")
                header = csv_body.splitlines()[0]
                self.assertIn("extracted.title", header)
                self.assertIn("extracted.price", header)
                self.assertIn("Gui Home", csv_body)

                with urlopen(base + "/api/report", timeout=5) as resp:
                    report = json.loads(resp.read())
                self.assertEqual(report["state"], "finished")
                self.assertIn("hosts", report)
                self.assertIn("mime_types", report)

                enqueue = json.dumps({"urls": [site.base + "/extra"]}).encode()
                req = Request(base + "/api/enqueue", data=enqueue, headers={"Content-Type": "application/json"}, method="POST")
                with urlopen(req, timeout=5) as resp:
                    result = json.loads(resp.read())
                self.assertTrue(result["ok"])
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=2)


class ReportAndRejectedTests(unittest.TestCase):
    def test_report_and_rejected_log(self):
        routes = {
            "/": (200, html_page("Home", "home page", ["/a", "/skip.png", "/private/x"]), "text/html", {}),
            "/a": (200, html_page("A", "page a"), "text/html", {}),
            "/skip.png": (200, b"\x89PNG", "image/png", {}),
            "/private/x": (200, html_page("Private", "private"), "text/html", {}),
        }
        with FeatureSite(routes) as site, tempfile.TemporaryDirectory() as tmp:
            report_path = os.path.join(tmp, "report.json")
            rejected_path = os.path.join(tmp, "rejected.jsonl")
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=1,
                respect_robots=False,
                report=report_path,
                rejected_log=rejected_path,
            )
            engine = run_engine(cfg)
            self.assertTrue(os.path.exists(report_path))
            with open(report_path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual(report["state"], "finished")
            self.assertIn("text/html", report["mime_types"])
            self.assertEqual(report["stats"]["pages_fetched"], engine.stats.pages_fetched)
            with open(rejected_path, "r", encoding="utf-8") as fh:
                rows = [json.loads(line) for line in fh if line.strip()]
            reasons = {row["reason"] for row in rows}
            self.assertIn("extension", reasons)
            self.assertTrue(all("url" in row and "depth" in row for row in rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
