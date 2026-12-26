"""Regression tests for the bug-hunt fixes (subagents 35-38)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import gzip
import http.client
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler import engine as engine_mod  # noqa: E402
from crawler.cache import ResponseCache  # noqa: E402
from crawler.cli import add_cli_arguments, config_from_args  # noqa: E402
from crawler.config import CrawlConfig  # noqa: E402
from crawler.content import node_to_markdown, pick_main_node  # noqa: E402
from crawler.devtools import cmd_content, cmd_report  # noqa: E402
from crawler.diff import diff_records  # noqa: E402
from crawler.engine import CrawlEngine  # noqa: E402
from crawler.extract import extract_fields, normalize_rule  # noqa: E402
from crawler.feeds import is_feed, parse_feed  # noqa: E402
from crawler.fetcher import Fetcher, FetchResult, HostLimiter  # noqa: E402
from crawler.frontier import Frontier, seed_scope  # noqa: E402
from crawler.idmode import generate_ids  # noqa: E402
from crawler.parser import parse_html  # noqa: E402
from crawler.render import capture_screenshot, render_url  # noqa: E402
from crawler.report_html import build_html_report  # noqa: E402
from crawler.robots import parse_robots  # noqa: E402
from crawler.safety import is_private_ip, resolves_private  # noqa: E402
from crawler.server import AppState, CrawlHTTPServer, EventHub  # noqa: E402
from crawler.sitemaps import parse_sitemap  # noqa: E402
from crawler.stealth_session_realism import CookieJar, warmup_steps  # noqa: E402
from crawler.storage import ResultWriter, load_resume_urls, load_resume_validators  # noqa: E402
from crawler.urls import host_of, normalize_url  # noqa: E402
from crawler.warc import WarcWriter, surt  # noqa: E402
from tests.test_features import FeatureSite, html_page, run_engine  # noqa: E402


class ParserAndContentBugTests(unittest.TestCase):
    def test_js_required_and_script_extraction(self):
        html = b'<html><body><div id="app"></div><script id="data">var secret = "x";</script></body></html>'
        page = parse_html(html, "text/html", "https://e.test/")
        self.assertTrue(page.js_required)
        rules = [normalize_rule({"name": "js", "xpath": "//script[@id='data']"})]
        page2 = parse_html(html, "text/html", "https://e.test/", extract_rules=rules)
        self.assertIn("secret", page2.extracted["js"])

    def test_markdown_inline_links_lists_tables_and_wrapper(self):
        from lxml import html as lxml_html

        tree = lxml_html.fromstring(
            '<div id="page"><nav><a href="/a">Home</a> <a href="/b">About</a></nav>'
            "<article><h1>Title</h1>"
            '<p>Some <a href="/x"><img src="/i.png" alt="pic"></a> text</p>'
            '<div>Some <a href="/l">link</a> text</div>'
            "<ul><li>one</li><li></li><li><div>two<ul><li>nested</li></ul></div></li></ul>"
            "<table><tr><th>A|B</th></tr><tr><td>1</td></tr></table>"
            "</article><footer>foot</footer></div>"
        )
        md = node_to_markdown(tree, "https://e.test/")
        self.assertIn("Some [![pic](https://e.test/i.png)](https://e.test/x) text", md)
        self.assertIn("Some [link](https://e.test/l) text", md)
        self.assertIn("- two\n  - nested", md)
        self.assertIn("A\\|B", md)
        self.assertNotIn("Some\n\n[link]", md)

        long_article = (
            '<div id="page"><nav>'
            + " ".join(f'<a href="/n{i}">Nav {i}</a>' for i in range(20))
            + "</nav><article><h1>Title</h1><p>"
            + ("Long article paragraph text here. " * 10)
            + "</p></article><footer>"
            + ("Footer junk text. " * 10)
            + "</footer></div>"
        )
        picked = pick_main_node(lxml_html.fromstring(long_article))
        self.assertEqual(picked.tag, "article")


class RenderFallbackBugTests(unittest.TestCase):
    def test_render_timeout_kills_process_group(self):
        import time as _time

        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "fakechrome.sh")
            with open(script, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nsleep 30 &\nsleep 30\n")
            os.chmod(script, 0o755)
            started = _time.monotonic()
            result = asyncio.run(render_url("https://e.test/", chrome_path=script, timeout=1.0))
            self.assertEqual(result.error, "render_timeout")
            self.assertLess(_time.monotonic() - started, 5.0)
            started = _time.monotonic()
            ok, err = asyncio.run(
                capture_screenshot("https://e.test/", os.path.join(tmp, "s.png"), chrome_path=script, timeout=1.0)
            )
            self.assertFalse(ok)
            self.assertEqual(err, "screenshot_timeout")
            self.assertLess(_time.monotonic() - started, 5.0)

    def test_fallback_parser_extras(self):
        html = (
            b'<html lang="en"><head><base href="https://cdn.e.test/">'
            b'<link rel="alternate" type="application/rss+xml" href="/feed.xml">'
            b'<script type="application/ld+json">{"@type":"Thing","name":"X"}</script></head>'
            b'<body><div id="app"></div><img src="a.png"><script src="app.js"></script></body></html>'
        )
        with mock.patch("crawler.parser._parse_tree", return_value=(None, None)):
            page = parse_html(html, "text/html", "https://e.test/", js_crawl=True, assets=True, feeds=True, jsonld=True)
        self.assertEqual(page.base_href, "https://cdn.e.test/")
        self.assertIn("https://cdn.e.test/feed.xml", page.feed_links)
        self.assertIn("https://cdn.e.test/a.png", page.assets)
        self.assertIn("https://cdn.e.test/app.js", page.assets)
        self.assertTrue(page.js_required)
        self.assertEqual(page.jsonld[0]["name"], "X")
        self.assertEqual(page.lang, "en")

    def test_fallback_parser_main_content_without_text(self):
        with mock.patch("crawler.parser._parse_tree", return_value=(None, None)):
            page = parse_html(
                b"<html><body><p>hello fallback content</p></body></html>",
                "text/html",
                "https://e.test/",
                extract_text=False,
                main_content=True,
                markdown=True,
            )
        self.assertEqual(page.content_text, "hello fallback content")
        self.assertEqual(page.content_markdown, "hello fallback content")


class FeedSitemapWarcBugTests(unittest.TestCase):
    def test_feed_entities_bom_doctype_and_prefixed_atom(self):
        rss = (
            b"\xef\xbb\xbf<?xml version=\"1.0\"?><!DOCTYPE rss>"
            b"<rss><channel><item><title>A&nbsp;B &amp; C</title>"
            b"<link>https://e.test/1</link><description>x &mdash; y</description></item></channel></rss>"
        )
        self.assertTrue(is_feed("application/xml", rss))
        parsed = parse_feed(rss, "application/xml", "https://e.test/")
        self.assertEqual(parsed.entries[0].title, "A B C")
        self.assertEqual(parsed.entries[0].summary, "x — y")

        atom = (
            b'<atom:feed xmlns:atom="http://www.w3.org/2005/Atom"><atom:title>T</atom:title>'
            b'<atom:entry><atom:title>E</atom:title><atom:link href="/p"/></atom:entry></atom:feed>'
        )
        self.assertTrue(is_feed("text/xml", atom))
        parsed_atom = parse_feed(atom, "text/xml", "https://e.test/")
        self.assertEqual(parsed_atom.kind, "feed")
        self.assertEqual(parsed_atom.entries[0].link, "https://e.test/p")

        jf = b'\xef\xbb\xbf{"version":"https://jsonfeed.org/version/1.1","title":"J","items":[{"title":"I","url":"/x"}]}'
        self.assertTrue(is_feed("application/json", jf))
        parsed_json = parse_feed(jf, "application/json", "https://e.test/")
        self.assertEqual(parsed_json.entries[0].link, "https://e.test/x")

    def test_sitemap_comments_and_corrupt_gzip(self):
        xml = b'<?xml version="1.0"?><urlset><!-- comment --><url><loc>https://e.test/a</loc></url></urlset>'
        self.assertEqual(parse_sitemap(xml), (["https://e.test/a"], []))
        self.assertEqual(parse_sitemap(gzip.compress(xml)), (["https://e.test/a"], []))
        self.assertEqual(parse_sitemap(b"\x1f\x8b\x08\x00garbage"), ([], []))

    def test_warc_rotation_and_surt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.warc")
            writer = WarcWriter(path, max_size=400)
            writer.open()
            for i in range(6):
                writer.write_exchange(f"https://e.test/{i}", 200, {"content-type": "text/html"}, b"x" * 200)
            writer.close()
            names = sorted(os.listdir(tmp))
            self.assertTrue(all("-00002-00003" not in name for name in names), names)
            self.assertTrue(any(name.startswith("x-00002") for name in names), names)
        self.assertEqual(surt("http://example.com:8080/a"), "com,example:8080)/a")
        self.assertEqual(surt("http://[::1]:8080/a"), "[::1]:8080)/a")


class UrlRobotsDiffExtractBugTests(unittest.TestCase):
    def test_url_percent_plus_and_ipv6(self):
        self.assertEqual(normalize_url("http://e.test/a?x=%2B&y=a+b"), "http://e.test/a?x=%2B&y=a+b")
        self.assertEqual(normalize_url("http://[::1]:8080/a"), "http://[::1]:8080/a")
        self.assertEqual(host_of("http://[::1]:8080/a"), "::1")

    def test_robots_empty_user_agent(self):
        rules = parse_robots("User-agent:\nDisallow: /\n\nUser-agent: *\nAllow: /\n", "CrawlingKitty/1.0")
        self.assertTrue(rules.can_fetch("https://e.test/x"))

    def test_diff_missing_digest(self):
        diff = diff_records(
            [{"url": "https://e.test/", "status": 200, "content_digest": "abc"}],
            [{"url": "https://e.test/", "status": 500, "error": "http_500"}],
        )
        self.assertEqual(len(diff["changed"]), 1)
        self.assertEqual(diff["unchanged"], 0)

    def test_extract_inner_outer_html_and_path(self):
        from lxml import html as lxml_html

        tree = lxml_html.fromstring("<div><p id='x'>Hello <b>world</b> tail</p> after</div>")
        rules = [
            normalize_rule({"name": "inner", "selector": "#x", "attr": "innerHTML"}),
            normalize_rule({"name": "outer", "selector": "#x", "attr": "outerHTML"}),
            normalize_rule({"name": "j", "path": "a.b"}),
        ]
        self.assertEqual(rules[2]["kind"], "json")
        out = extract_fields(tree, rules, json_data={"a": {"b": 1}})
        self.assertEqual(out["inner"], "Hello <b>world</b> tail")
        self.assertEqual(out["outer"], '<p id="x">Hello <b>world</b> tail</p>')
        self.assertEqual(out["j"], 1)


class ReportAndStorageBugTests(unittest.TestCase):
    def test_report_non_numeric_and_skipped(self):
        html = build_html_report(
            [
                {"url": "https://e.test/", "status": "abc", "size_bytes": "x", "word_count": "y", "error": "robots_disallowed"},
                {"url": "https://e.test/2", "status": "200", "size_bytes": "12", "word_count": "3"},
            ]
        )
        self.assertIn("https://e.test/", html)
        self.assertIn("Skipped", html)

    def test_csv_dynamic_columns_append_and_json_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = os.path.join(tmp, "o.csv")
            writer = ResultWriter(csv_path, "csv")
            writer.open()
            writer.write({"url": "a", "extracted": {}})
            writer.write({"url": "b", "extracted": {"price": "9.99"}})
            writer.close()
            with open(csv_path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("extracted.price", text)
            self.assertIn("9.99", text)

            writer2 = ResultWriter(csv_path, "csv", mode="append")
            writer2.open()
            writer2.write({"url": "c", "extracted": {"price": "1", "x": "y"}})
            writer2.close()
            with open(csv_path, encoding="utf-8") as fh:
                text2 = fh.read()
            self.assertIn("extracted.x", text2)
            self.assertIn("c", text2)

            json_path = os.path.join(tmp, "o.json")
            w = ResultWriter(json_path, "json")
            w.open()
            w.write({"url": "a"})
            w.close()
            w = ResultWriter(json_path, "json", mode="append")
            w.open()
            w.write({"url": "b"})
            w.close()
            with open(json_path, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual([r["url"] for r in data], ["a", "b"])

    def test_resume_loaders_ignore_non_dict_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "o.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('null\n[]\n{"url": "https://e.test/", "headers": ["bad"]}\n')
            self.assertEqual(load_resume_urls(path), {"https://e.test/"})
            self.assertEqual(load_resume_validators(path), {})


class ConfigSafetyCacheBugTests(unittest.TestCase):
    def test_config_resume_append_zero_values_and_validation(self):
        cfg = CrawlConfig(seeds=["https://e.test/"], resume=True)
        self.assertEqual(cfg.output_mode, "append")
        zero = CrawlConfig(
            seeds=["https://e.test/"],
            pacing_ramp_start_fraction=0,
            backoff_cap=0,
            max_retry_after=0,
        )
        self.assertEqual(zero.pacing_ramp_start_fraction, 0.0)
        self.assertEqual(zero.backoff_cap, 0.0)
        self.assertEqual(zero.max_retry_after, 0.0)
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://e.test/"], proxies=["http://:8080"])
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://e.test/"], headers=["X-Test: café"])
        direct = CrawlConfig(seeds="https://e.test/", proxies="http://127.0.0.1:8080")
        self.assertEqual(direct.seeds, ["https://e.test/"])
        self.assertEqual(direct.proxies, ["http://127.0.0.1:8080"])
        mixed = CrawlConfig(seeds=["http://127.0.0.1:8080/", "https://example.com/"])
        self.assertFalse(mixed.allow_private)
        local = CrawlConfig(seeds=["http://127.0.0.1:8080/"])
        self.assertTrue(local.allow_private)
        forced = CrawlConfig(seeds=["http://127.0.0.1:8080/"], allow_private=True, block_private=True)
        self.assertTrue(forced.block_private)

    def test_ids_max_pages_default_and_explicit(self):
        cfg = CrawlConfig(mode="ids", url_template="https://example.com/item/{id}", id_count=800)
        self.assertEqual(cfg.max_pages, 800)
        explicit = CrawlConfig(mode="ids", url_template="https://example.com/item/{id}", id_count=800, max_pages=10)
        self.assertEqual(explicit.max_pages, 10)

    def test_safety_cgnat_and_dns_fail_closed(self):
        self.assertTrue(is_private_ip("100.100.100.200"))
        self.assertTrue(is_private_ip("::ffff:127.0.0.1"))
        self.assertFalse(is_private_ip("93.184.216.34"))
        with mock.patch("socket.getaddrinfo", side_effect=OSError("dns down")):
            self.assertTrue(asyncio.run(resolves_private("nonexistent.invalid")))

    def test_cache_rejects_304_and_corrupt_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = ResponseCache(tmp)
            cache.put("https://e.test/", 304, {}, b"")
            self.assertIsNone(cache.get("https://e.test/"))
            cache.put("https://e.test/", 200, {"content-type": "text/html"}, b"x")
            key = cache._key("https://e.test/")
            meta_path, _ = cache._paths(key)
            with open(meta_path, encoding="utf-8") as fh:
                meta = json.load(fh)
            meta["headers"] = ["a", "b"]
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
            self.assertIsNone(cache.get("https://e.test/"))
            self.assertGreaterEqual(cache.corrupt, 1)

    def test_cookie_public_suffix_and_warmup_relative_base(self):
        jar = CookieJar()
        self.assertEqual(jar.update_from_set_cookie("a=b; Domain=com", "https://example.com/"), 0)
        self.assertEqual(jar.cookie_header("https://other.com/"), "")
        steps = warmup_steps(
            "https://example.com/a/b/page.html",
            html=b'<link rel="stylesheet" href="style.css">',
            include_subresources=True,
            rng=__import__("random").Random(1),
        )
        self.assertEqual(steps[1].url, "https://example.com/a/b/style.css")
        self.assertEqual(steps[1].referer, "https://example.com/")

    def test_netscape_httponly_cookie_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cookies.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("#HttpOnly_.example.com\tTRUE\t/\tFALSE\t0\tsid\tsecret\n")
            cfg = CrawlConfig(seeds=["https://example.com/"], cookie_file=path)
            self.assertIn("sid=secret", cfg.cookie_header())

    def test_idmode_mixed_case_space(self):
        self.assertEqual(len(generate_ids("alpha", 1, 52, "mixed")), 52)
        self.assertEqual(len(generate_ids("alpha", 2, 1000, "mixed")), 1000)
        self.assertEqual(len(generate_ids("hex", 2, 500, "mixed")), 484)


class FetcherBugTests(unittest.TestCase):
    def test_private_blocked_precedence(self):
        cfg = CrawlConfig(seeds=["http://127.0.0.1/"], allow_private=True, block_private=True)
        fetcher = Fetcher(cfg)
        try:
            self.assertTrue(asyncio.run(fetcher._private_blocked("http://127.0.0.1/")))
        finally:
            asyncio.run(fetcher.close())

    def test_retryable_200_is_retried(self):
        cfg = CrawlConfig(seeds=["https://e.test/"], max_retries=1, backoff_base=0, backoff_cap=0)
        fetcher = Fetcher(cfg)
        calls = {"n": 0}

        async def fake_once(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                return FetchResult(url="https://e.test/", status=200, retryable=True)
            return FetchResult(url="https://e.test/", status=200, retryable=False)

        fetcher._request_once = fake_once  # type: ignore[method-assign]
        try:
            result = asyncio.run(fetcher._request_with_retries("https://e.test/", 1024, "GET"))
            self.assertEqual(calls["n"], 2)
            self.assertEqual(result.retries, 1)
        finally:
            asyncio.run(fetcher.close())

    def test_max_rpm_host_min_with_pacing_rate(self):
        cfg = CrawlConfig(seeds=["https://e.test/"], pacing_rate=10, max_rpm_host=60)
        fetcher = Fetcher(cfg)
        try:
            self.assertAlmostEqual(fetcher.pacing.policy.rate, 1.0)
        finally:
            asyncio.run(fetcher.close())

    def test_adaptive_limit_respects_host_rule_cap(self):
        limiter = HostLimiter(4, 0.0, True, host_rules=["example.com:0:1"])

        async def run():
            await limiter.acquire("example.com")
            await limiter.release("example.com", 200, 0.01)

        asyncio.run(run())
        self.assertEqual(limiter.hosts["example.com"].limit, 1)

    def test_rpm_wait_outside_request_timeout(self):
        with FeatureSite({"/": (200, html_page("Home", "home"), "text/html", {})}) as site:
            cfg = CrawlConfig(seeds=[site.base + "/"], timeout=0.5, max_retries=0)
            fetcher = Fetcher(cfg)
            fetcher.rpm_bucket = SimpleNamespace(reserve=lambda: 0.6)
            try:
                result = asyncio.run(fetcher.fetch(site.base + "/", gate=False))
                self.assertEqual(result.status, 200)
                self.assertIsNone(result.error)
            finally:
                asyncio.run(fetcher.close())

    def test_redirect_target_host_uses_limiter(self):
        with FeatureSite({"/": (200, html_page("B", "target"), "text/html", {})}) as target:
            with FeatureSite({"/": (302, "", "text/html", {"Location": target.base + "/"})}) as origin:
                cfg = CrawlConfig(
                    seeds=[origin.base + "/"],
                    mode="manual",
                    max_pages=1,
                    max_depth=0,
                    respect_robots=False,
                    discover_sitemaps=False,
                    same_domain=False,
                )
                engine = run_engine(cfg)
                self.assertIn(host_of(target.base), engine.fetcher.limiter.hosts)


class EngineBugTests(unittest.TestCase):
    def test_resume_appends_output(self):
        routes = {
            "/": (200, html_page("Home", "home", ["/a"]), "text/html", {}),
            "/a": (200, html_page("A", "page a"), "text/html", {}),
        }
        with FeatureSite(routes) as site:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out.jsonl")
                state = os.path.join(tmp, "state.db")
                base = dict(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=1,
                    max_depth=1,
                    concurrency=1,
                    per_host_concurrency=1,
                    respect_robots=False,
                    discover_sitemaps=False,
                    output=out,
                    state_file=state,
                )
                run_engine(CrawlConfig(**base))
                run_engine(CrawlConfig(**base, resume=True))
                with open(out, encoding="utf-8") as fh:
                    lines = [json.loads(line) for line in fh if line.strip()]
                urls = {rec["url"] for rec in lines}
                self.assertIn(site.base + "/", urls)
                self.assertIn(site.base + "/a", urls)

    def test_max_pages_does_not_overshoot(self):
        routes = {"/": (200, html_page("Home", "home", [f"/s{i}" for i in range(4)]), "text/html", {})}
        for i in range(4):
            routes[f"/s{i}"] = (200, html_page(f"S{i}", "page"), "text/html", {})
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=3,
                max_depth=1,
                concurrency=4,
                per_host_concurrency=4,
                respect_robots=False,
                discover_sitemaps=False,
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.stats.pages_fetched, 3)

    def test_feed_document_respects_content_filter(self):
        feed = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>Kitty Feed</title>'
            "<item><title>Post</title><link>https://e.test/post</link></item></channel></rss>"
        )
        with FeatureSite({"/feed.xml": (200, feed, "application/rss+xml", {})}) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/feed.xml"],
                mode="manual",
                max_pages=1,
                max_depth=0,
                respect_robots=False,
                discover_sitemaps=False,
                feeds=True,
                content_exclude="Kitty",
            )
            engine = run_engine(cfg)
            rec = engine.results[0]
            self.assertTrue(rec.get("skipped"))
            self.assertEqual(rec.get("skip_reason"), "content_filter:content_exclude")
            self.assertEqual(engine.stats.filtered_content, 1)

    def test_application_xml_is_parsed(self):
        with FeatureSite({"/data.xml": (200, "<root>hello xml world</root>", "application/xml", {})}) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/data.xml"],
                mode="manual",
                max_pages=1,
                max_depth=0,
                respect_robots=False,
                discover_sitemaps=False,
            )
            engine = run_engine(cfg)
            rec = engine.results[0]
            self.assertGreaterEqual(rec["word_count"], 3)
            self.assertIn("hello", rec["text"])

    def test_cached_bytes_not_counted(self):
        engine = CrawlEngine(CrawlConfig(seeds=["https://e.test/"]))
        item = SimpleNamespace(url="https://e.test/", depth=0, parent=None)
        record = engine._make_record(item, None)
        record["cached"] = True
        record["size_bytes"] = 100
        engine._finish_record(record)
        self.assertEqual(engine.stats.bytes_downloaded, 0)

    def test_by_url_drop_keeps_newer_record(self):
        engine = CrawlEngine(CrawlConfig(seeds=["https://e.test/"]))
        root = "https://e.test/"
        newer = None
        for i in range(engine_mod.MAX_IN_MEMORY_RESULTS + 1):
            url = root if i in (0, engine_mod.MAX_IN_MEMORY_RESULTS) else f"https://e.test/{i}"
            item = SimpleNamespace(url=url, depth=0, parent=None)
            record = engine._make_record(item, None)
            engine._finish_record(record)
            if i == engine_mod.MAX_IN_MEMORY_RESULTS:
                newer = record
        self.assertIs(engine.get_result(root), newer)

    def test_restore_stats_fields(self):
        engine = CrawlEngine(CrawlConfig(seeds=["https://e.test/"]))
        engine._restore_stats(
            {
                "id_by_url": {"https://e.test/1": "1"},
                "domain_pages": {"e.test": 2},
                "stale_pages": 3,
            }
        )
        self.assertEqual(engine._id_by_url, {"https://e.test/1": "1"})
        self.assertEqual(engine._domain_pages, {"e.test": 2})
        self.assertEqual(engine._stale_pages, 3)

    def test_compile_rules_error_does_not_open_resources(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = CrawlConfig(
                mode="ids",
                url_template="https://e.test/{id}",
                id_count=1,
                success_regex="(",
                output=os.path.join(tmp, "out.jsonl"),
                state_file=os.path.join(tmp, "state.db"),
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.state, "error")
            self.assertIsNone(engine.writer)
            self.assertIsNone(engine.state_store)
            self.assertIsNone(engine.fetcher)

    def test_stop_requeues_inflight_item(self):
        import time as _time

        def slow(handler):
            _time.sleep(0.5)
            handler._send(200, html_page("Slow", "slow page"))

        routes = {
            "/": (200, html_page("Home", "home", ["/slow"]), "text/html", {}),
            "/slow": slow,
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=1,
                concurrency=1,
                per_host_concurrency=1,
                respect_robots=False,
                discover_sitemaps=False,
            )
            engine = CrawlEngine(cfg)
            engine.start()
            try:
                for _ in range(100):
                    if any(req["path"] == "/slow" for req in site.requests):
                        break
                    _time.sleep(0.02)
                engine.stop()
                engine.join(5)
            finally:
                if engine._thread is not None:
                    engine.join(5)
            self.assertEqual(engine.state, "stopped")
            self.assertEqual(engine.frontier.total, 1)
            self.assertIn(site.base + "/slow", [it.url for it in engine.frontier.pending_items()])

    def test_feed_links_reset_stale_pages(self):
        feed = (
            '<?xml version="1.0"?><rss version="2.0"><channel><title>F</title>'
            "<item><title>P</title><link>{base}/post</link></item></channel></rss>"
        )
        with FeatureSite() as site:
            site.routes.update(
                {
                    "/": (200, html_page("Home", "home", ["/feed.xml"]), "text/html", {}),
                    "/feed.xml": (200, feed.format(base=site.base), "application/rss+xml", {}),
                    "/post": (200, html_page("Post", "post body"), "text/html", {}),
                }
            )
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=2,
                concurrency=1,
                per_host_concurrency=1,
                respect_robots=False,
                discover_sitemaps=False,
                feeds=True,
                stale_pages=1,
            )
            engine = run_engine(cfg)
            urls = {rec["url"] for rec in engine.results}
            self.assertIn(site.base + "/feed.xml", urls)
            self.assertIn(site.base + "/post", urls)

    def test_stopped_host_queue_is_drained(self):
        import time as _time

        routes = {"/": (200, html_page("Home", "home", [f"/{p}" for p in "abcdef"]), "text/html", {})}
        for p in "abcdef":
            routes["/" + p] = (429, "slow down", "text/html", {"Retry-After": "30"})
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=1,
                concurrency=4,
                per_host_concurrency=4,
                max_retries=0,
                respect_robots=False,
                discover_sitemaps=False,
                detect_blocks=True,
            )
            started = _time.monotonic()
            engine = run_engine(cfg)
            self.assertLess(_time.monotonic() - started, 5.0)
            self.assertGreaterEqual(engine.frontier.rejections.get("host_blocked", 0), 1)

    def test_407_does_not_pause_host(self):
        with FeatureSite({"/": (407, "proxy auth required", "text/html", {})}) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=1,
                max_depth=0,
                max_retries=0,
                respect_robots=False,
                discover_sitemaps=False,
                detect_blocks=True,
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.results[0]["error"], "http_407")
            host = host_of(site.base)
            self.assertFalse(engine.guard.is_stopped(host))
            self.assertEqual(engine.guard.snapshot().get(host, {}).get("paused_for", 0), 0)

    def test_frontier_drop_host(self):
        cfg = CrawlConfig(seeds=["https://e.test/"], mode="manual")
        hosts, domains = seed_scope(["https://e.test/"])
        frontier = Frontier(cfg, hosts, domains)
        frontier.add("https://e.test/a", 0)
        frontier.add("https://e.test/b", 0)
        self.assertEqual(frontier.drop_host("e.test", "host_blocked"), 2)
        self.assertEqual(frontier.total, 0)
        self.assertEqual(frontier.rejections.get("host_blocked"), 2)


class CliDevtoolsServerBugTests(unittest.TestCase):
    def test_cli_config_precedence_and_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "cfg.json")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "mode": "manual",
                        "output_format": "csv",
                        "discover_sitemaps": False,
                        "allowed_domains": ["a.test"],
                        "robots_agents": ["Foo"],
                    },
                    fh,
                )
            parser = argparse.ArgumentParser()
            add_cli_arguments(parser)
            args = parser.parse_args(["cli", "https://e.test", "--config", cfg_path])
            cfg = config_from_args(args)
            self.assertEqual(cfg.mode, "manual")
            self.assertEqual(cfg.output_format, "csv")
            self.assertTrue(cfg.output.endswith(".csv"))
            self.assertFalse(cfg.discover_sitemaps)

            args2 = parser.parse_args(
                [
                    "cli", "https://e.test", "--config", cfg_path,
                    "--sitemaps", "--allow-domain", "b.test", "--robots-agent", "Bar",
                ]
            )
            cfg2 = config_from_args(args2)
            self.assertTrue(cfg2.discover_sitemaps)
            self.assertEqual(cfg2.allowed_domains, ["a.test", "b.test"])
            self.assertEqual(cfg2.robots_agents, ["Foo", "Bar"])

            args3 = parser.parse_args(["cli", "https://e.test", "--set", "mode=manual"])
            cfg3 = config_from_args(args3)
            self.assertEqual(cfg3.mode, "manual")
            self.assertEqual(cfg3.max_depth, 2)
            self.assertFalse(cfg3.discover_sitemaps)

            seed_path = os.path.join(tmp, "seeds.txt")
            with open(seed_path, "w", encoding="utf-8") as fh:
                fh.write("  # indented comment\nhttps://e.test/\n")
            args4 = parser.parse_args(["--seed-file", seed_path])
            cfg4 = config_from_args(args4)
            self.assertEqual(cfg4.seeds, ["https://e.test/"])

    def test_devtools_report_stats_list_and_content_no_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            records = os.path.join(tmp, "r.jsonl")
            stats = os.path.join(tmp, "s.json")
            out = os.path.join(tmp, "r.html")
            with open(records, "w", encoding="utf-8") as fh:
                fh.write('{"url": "https://e.test/", "status": 200}\n')
            with open(stats, "w", encoding="utf-8") as fh:
                json.dump([1, 2], fh)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = cmd_report(SimpleNamespace(input=records, stats=stats, output=out, title=None))
            self.assertEqual(code, 2)
            self.assertIn("JSON object", err.getvalue())

        with FeatureSite({"/": (200, html_page("Home", "Hello content world"), "text/html", {})}) as site:
            args = SimpleNamespace(
                url=site.base + "/",
                json=True,
                no_markdown=True,
                limit=100,
                timeout=5,
                max_body=2 * 1024 * 1024,
                impersonate=None,
                proxy=[],
                header=[],
                cookie="",
                stealth_randomize=None,
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = cmd_content(args)
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertIn("content_text", payload)
            self.assertNotIn("content_markdown", payload)

    def test_server_keepalive_and_secret_redaction(self):
        app = AppState()
        httpd = CrawlHTTPServer(("127.0.0.1", 0), app)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        port = httpd.server_address[1]
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/api/pause", body=b"{}", headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
            conn.request("GET", "/api/health")
            resp2 = conn.getresponse()
            body = resp2.read()
            self.assertEqual(resp2.status, 200)
            self.assertTrue(json.loads(body)["ok"])
            conn.close()

            engine = CrawlEngine(
                CrawlConfig(
                    seeds=["https://e.test/"],
                    cookie="sid=secret",
                    headers=["Authorization: Bearer secret"],
                    proxies=["http://user:pass@127.0.0.1:8080"],
                )
            )
            app.engine = engine
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/api/state")
            resp = conn.getresponse()
            data = json.loads(resp.read())
            cfg = data["config"]
            self.assertEqual(cfg["cookie"], "***")
            self.assertIn("Authorization: ***", cfg["headers"])
            self.assertEqual(cfg["proxies"], ["http://***@127.0.0.1:8080"])
            conn.request("POST", "/api/enqueue", body=json.dumps({"urls": 123}), headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)

    def test_server_preview_non_iterable_extract_and_hub_replay(self):
        hub = EventHub()
        hub.publish({"type": "log", "data": {"msg": "x"}})
        self.assertEqual(len(hub.replay(0)), 1)

        app = AppState()
        httpd = CrawlHTTPServer(("127.0.0.1", 0), app)
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        port = httpd.server_address[1]
        try:
            with FeatureSite({"/": (200, html_page("Home", "home"), "text/html", {})}) as site:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                body = json.dumps({"url": site.base + "/", "extract": 123})
                conn.request("POST", "/api/preview", body=body, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                data = json.loads(resp.read())
                self.assertEqual(resp.status, 400)
                self.assertIn("error", data)
                conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
