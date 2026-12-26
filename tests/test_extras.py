"""Tests for content extraction, feeds, SSRF guard, screenshots, edges, change detection, diff, reports and new settings."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.config import CrawlConfig  # noqa: E402
from crawler.content import extract_main_content, node_to_markdown  # noqa: E402
from crawler.diff import diff_records, format_diff, load_records  # noqa: E402
from crawler.feeds import discover_feed_links, is_feed, parse_feed  # noqa: E402
from crawler.parser import parse_html  # noqa: E402
from crawler.render import capture_screenshot  # noqa: E402
from crawler.report_html import build_html_report, write_html_report  # noqa: E402
from crawler.safety import host_is_private, is_private_ip, resolves_private, seed_is_private  # noqa: E402
from crawler.storage import CSV_FIELDS, ResultWriter  # noqa: E402
from tests.test_features import FeatureSite, html_page, run_engine  # noqa: E402

ARTICLE_HTML = """<!doctype html><html lang="en"><head><title>Article</title>
<link rel="alternate" type="application/rss+xml" href="/feed.xml"></head><body>
<nav><a href="/home">Home</a> <a href="/about">About</a> <a href="/contact">Contact</a></nav>
<article class="post-content">
  <h1>Kitty Journal</h1>
  <p>This is the first paragraph of the article and it has enough words to be scored as real content by the extractor.</p>
  <p>Second paragraph with a <a href="/source">source link</a> and <strong>bold text</strong>.</p>
  <ul><li>First item</li><li>Second item</li></ul>
  <pre><code>print("hello")</code></pre>
</article>
<footer>Copyright footer text that should not be part of the main content at all.</footer>
</body></html>"""

RSS_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Kitty Feed</title>
<item><title>Post One</title><link>/post/1</link><pubDate>Mon, 01 Jan 2026 00:00:00 GMT</pubDate><description>First post</description></item>
<item><title>Post Two</title><link>/post/2</link><description>Second post</description></item>
</channel></rss>"""

ATOM_FEED = """<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>Atom Kitty</title>
<entry><title>Entry A</title><link rel="alternate" href="/a"/><updated>2026-01-01T00:00:00Z</updated><summary>Summary A</summary></entry>
</feed>"""

JSON_FEED = json.dumps(
    {
        "version": "https://jsonfeed.org/version/1.1",
        "title": "JSON Kitty",
        "items": [{"title": "Item J", "url": "/j", "date_published": "2026-01-01", "summary": "Summary J"}],
    }
)


class ContentTests(unittest.TestCase):
    def test_main_content_and_markdown(self):
        page = parse_html(ARTICLE_HTML.encode("utf-8"), "text/html", "https://example.com/post", main_content=True, markdown=True)
        self.assertIn("Kitty Journal", page.content_text)
        self.assertIn("first paragraph", page.content_text)
        self.assertNotIn("Copyright footer", page.content_text)
        self.assertNotIn("Contact", page.content_text)
        md = page.content_markdown
        self.assertIn("# Kitty Journal", md)
        self.assertIn("[source link](https://example.com/source)", md)
        self.assertIn("**bold text**", md)
        self.assertIn("- First item", md)
        self.assertIn("```", md)

    def test_markdown_implies_main_content(self):
        cfg = CrawlConfig(seeds=["https://example.com"], markdown=True)
        self.assertTrue(cfg.main_content)

    def test_engine_main_content_and_markdown(self):
        routes = {"/": (200, ARTICLE_HTML, "text/html", {})}
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=1,
                max_depth=0,
                respect_robots=False,
                discover_sitemaps=False,
                main_content=True,
                markdown=True,
            )
            engine = run_engine(cfg)
            rec = engine.results[0]
            self.assertIn("Kitty Journal", rec["content_text"])
            self.assertIn("# Kitty Journal", rec["content_markdown"])

    def test_content_filters(self):
        routes = {
            "/": (200, html_page("Home", "welcome to the site with several words here", ["/de", "/short"]), "text/html", {}),
            "/de": (200, '<html lang="de"><head><title>Deutsch</title></head><body><p>Hallo Welt und noch mehr Text fuer den Filter.</p></body></html>', "text/html", {}),
            "/short": (200, "<html><head><title>Short</title></head><body><p>tiny</p></body></html>", "text/html", {}),
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=1,
                respect_robots=False,
                discover_sitemaps=False,
                lang_filter=["en"],
                min_words=5,
            )
            engine = run_engine(cfg)
            by_url = {r["url"]: r for r in engine.results}
            self.assertFalse(by_url[site.base + "/"].get("skipped"))
            self.assertTrue(by_url[site.base + "/de"].get("skipped"))
            self.assertEqual(by_url[site.base + "/de"].get("skip_reason"), "content_filter:lang")
            self.assertTrue(by_url[site.base + "/short"].get("skipped"))
            self.assertEqual(by_url[site.base + "/short"].get("skip_reason"), "content_filter:min_words")
            self.assertEqual(engine.stats.filtered_content, 2)

    def test_content_include_and_exclude(self):
        routes = {
            "/": (200, html_page("Home", "home alpha beta gamma delta epsilon", ["/keep", "/drop"]), "text/html", {}),
            "/keep": (200, html_page("Keep", "this page mentions kitty and many other words", []), "text/html", {}),
            "/drop": (200, html_page("Drop", "home page mentions puppy and many other words", []), "text/html", {}),
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=1,
                respect_robots=False,
                discover_sitemaps=False,
                content_include="kitty|home",
                content_exclude="puppy",
            )
            engine = run_engine(cfg)
            by_url = {r["url"]: r for r in engine.results}
            self.assertFalse(by_url[site.base + "/keep"].get("skipped"))
            self.assertEqual(by_url[site.base + "/drop"].get("skip_reason"), "content_filter:content_exclude")

    def test_invalid_content_regex(self):
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], content_include="[")

    def test_max_words_validation(self):
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], min_words=10, max_words=5)


class FeedTests(unittest.TestCase):
    def test_parse_rss_atom_json(self):
        rss = parse_feed(RSS_FEED.encode("utf-8"), "application/rss+xml", "https://example.com/feed.xml")
        self.assertEqual(rss.kind, "rss")
        self.assertEqual(rss.title, "Kitty Feed")
        self.assertEqual(len(rss.entries), 2)
        self.assertEqual(rss.entries[0].link, "https://example.com/post/1")
        self.assertEqual(rss.entries[0].title, "Post One")
        atom = parse_feed(ATOM_FEED.encode("utf-8"), "application/atom+xml", "https://example.com/atom.xml")
        self.assertEqual(atom.kind, "feed")
        self.assertEqual(atom.entries[0].link, "https://example.com/a")
        jf = parse_feed(JSON_FEED.encode("utf-8"), "application/feed+json", "https://example.com/feed.json")
        self.assertEqual(jf.kind, "json")
        self.assertEqual(jf.entries[0].link, "https://example.com/j")

    def test_is_feed(self):
        self.assertTrue(is_feed("application/rss+xml", b""))
        self.assertTrue(is_feed("application/xml", RSS_FEED.encode("utf-8")))
        self.assertTrue(is_feed("application/json", JSON_FEED.encode("utf-8")))
        self.assertFalse(is_feed("text/html", b"<html></html>"))
        self.assertFalse(is_feed("application/json", b'{"a": 1}'))

    def test_discover_feed_links(self):
        html = (
            '<html><head><link rel="alternate" type="application/rss+xml" href="/feed.xml">'
            '<link rel="stylesheet" href="/style.css"></head>'
            '<body><a href="/rss">RSS</a><a href="/about">About</a></body></html>'
        )
        page = parse_html(html.encode("utf-8"), "text/html", "https://example.com/", feeds=True)
        self.assertIn("https://example.com/feed.xml", page.feed_links)
        self.assertIn("https://example.com/rss", page.feed_links)
        self.assertNotIn("https://example.com/style.css", page.feed_links)

    def test_engine_feeds_crawl(self):
        routes = {
            "/": (
                200,
                '<html><head><title>Home</title><link rel="alternate" type="application/rss+xml" href="/feed.xml"></head>'
                "<body><p>home page</p></body></html>",
                "text/html",
                {},
            ),
            "/feed.xml": (200, RSS_FEED, "application/rss+xml", {}),
            "/post/1": (200, html_page("Post One", "first post body text", []), "text/html", {}),
            "/post/2": (200, html_page("Post Two", "second post body text", []), "text/html", {}),
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=2,
                respect_robots=False,
                discover_sitemaps=False,
                feeds=True,
            )
            engine = run_engine(cfg)
            by_url = {r["url"]: r for r in engine.results}
            self.assertIn(site.base + "/feed.xml", by_url)
            self.assertEqual(by_url[site.base + "/feed.xml"]["feed_entries"], 2)
            self.assertEqual(by_url[site.base + "/feed.xml"]["title"], "Kitty Feed")
            self.assertIn(site.base + "/post/1", by_url)
            self.assertIn(site.base + "/post/2", by_url)
            self.assertEqual(engine.stats.feeds_parsed, 1)
            self.assertEqual(engine.stats.feed_entries, 2)

    def test_common_feed_paths_probed(self):
        routes = {
            "/": (200, html_page("Home", "no feed links here at all", []), "text/html", {}),
            "/feed.xml": (200, RSS_FEED, "application/rss+xml", {}),
            "/post/1": (200, html_page("Post One", "first post body text", []), "text/html", {}),
            "/post/2": (200, html_page("Post Two", "second post body text", []), "text/html", {}),
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=2,
                respect_robots=False,
                discover_sitemaps=False,
                feeds=True,
            )
            engine = run_engine(cfg)
            by_url = {r["url"]: r for r in engine.results}
            self.assertIn(site.base + "/feed.xml", by_url)
            self.assertEqual(engine.stats.feed_entries, 2)


class SafetyTests(unittest.TestCase):
    def test_private_ip_and_host(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.169.254", "::1", "172.16.0.1"):
            self.assertTrue(is_private_ip(ip), ip)
        for ip in ("8.8.8.8", "1.1.1.1", "93.184.216.34"):
            self.assertFalse(is_private_ip(ip), ip)
        self.assertTrue(host_is_private("localhost"))
        self.assertTrue(host_is_private("metadata.google.internal"))
        self.assertTrue(host_is_private("127.0.0.1"))
        self.assertFalse(host_is_private("example.com"))

    def test_resolves_private(self):
        self.assertTrue(asyncio.run(resolves_private("localhost")))
        self.assertTrue(asyncio.run(resolves_private("127.0.0.1")))
        self.assertFalse(asyncio.run(resolves_private("93.184.216.34")))

    def test_config_auto_allows_private_seed(self):
        local = CrawlConfig(seeds=["http://127.0.0.1:8080/"])
        self.assertTrue(local.allow_private)
        public = CrawlConfig(seeds=["https://example.com/"])
        self.assertFalse(public.allow_private)
        forced = CrawlConfig(seeds=["http://127.0.0.1:8080/"], block_private=True)
        self.assertFalse(forced.allow_private)
        self.assertTrue(seed_is_private(["http://localhost:1/"]))

    def test_block_private_skips_local(self):
        routes = {"/": (200, html_page("Home", "local page", []), "text/html", {})}
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=1,
                respect_robots=False,
                discover_sitemaps=False,
                block_private=True,
            )
            engine = run_engine(cfg)
            rec = engine.results[0]
            self.assertEqual(rec["error"], "private_address")
            self.assertEqual(engine.stats.pages_skipped, 1)
            self.assertEqual(len(site.requests), 0)


class ScreenshotTests(unittest.TestCase):
    def _fake_chrome(self, tmp: str) -> str:
        chrome = os.path.join(tmp, "fake-chrome")
        with open(chrome, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/bin/sh\n"
                "for arg in \"$@\"; do\n"
                "  case \"$arg\" in\n"
                "    --screenshot=*) out=\"${arg#--screenshot=}\"; printf 'PNGDATA' > \"$out\" ;;\n"
                "  esac\n"
                "done\n"
                "exit 0\n"
            )
        os.chmod(chrome, os.stat(chrome).st_mode | stat.S_IEXEC)
        return chrome

    def test_capture_screenshot_with_fake_chrome(self):
        with tempfile.TemporaryDirectory() as tmp:
            chrome = self._fake_chrome(tmp)
            out = os.path.join(tmp, "shots", "page.png")
            ok, err = asyncio.run(capture_screenshot("http://127.0.0.1:1/", out, chrome_path=chrome))
            self.assertTrue(ok, err)
            self.assertTrue(os.path.isfile(out))
            self.assertGreater(os.path.getsize(out), 0)

    def test_engine_screenshots(self):
        routes = {"/": (200, html_page("Home", "screenshot me", []), "text/html", {})}
        with tempfile.TemporaryDirectory() as tmp:
            chrome = self._fake_chrome(tmp)
            shots = os.path.join(tmp, "shots")
            with FeatureSite(routes) as site:
                cfg = CrawlConfig(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=1,
                    max_depth=0,
                    respect_robots=False,
                    discover_sitemaps=False,
                    screenshots=shots,
                    chrome_path=chrome,
                )
                engine = run_engine(cfg)
                rec = engine.results[0]
                self.assertTrue(rec["screenshot"])
                self.assertTrue(os.path.isfile(rec["screenshot"]))
                self.assertEqual(engine.stats.screenshots, 1)

    def test_screenshot_no_chrome_warns(self):
        routes = {"/": (200, html_page("Home", "no chrome here", []), "text/html", {})}
        with tempfile.TemporaryDirectory() as tmp:
            with FeatureSite(routes) as site:
                cfg = CrawlConfig(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=1,
                    respect_robots=False,
                    discover_sitemaps=False,
                    screenshots=os.path.join(tmp, "shots"),
                    chrome_path=os.path.join(tmp, "missing-chrome"),
                )
                engine = run_engine(cfg)
                self.assertIsNone(engine.results[0]["screenshot"])
                self.assertEqual(engine.stats.screenshots, 0)
                self.assertTrue(any("no Chrome" in entry["msg"] for entry in engine.logs))


class EdgesTests(unittest.TestCase):
    def test_edges_written(self):
        routes = {
            "/": (200, html_page("Home", "root page", ["/a", "/b"]), "text/html", {}),
            "/a": (200, html_page("A", "page a", []), "text/html", {}),
            "/b": (200, html_page("B", "page b", []), "text/html", {}),
        }
        with tempfile.TemporaryDirectory() as tmp:
            edges = os.path.join(tmp, "edges.jsonl")
            with FeatureSite(routes) as site:
                cfg = CrawlConfig(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=5,
                    max_depth=1,
                    respect_robots=False,
                    discover_sitemaps=False,
                    edges=edges,
                )
                engine = run_engine(cfg)
                self.assertGreaterEqual(engine.stats.edges_written, 2)
            with open(edges, "r", encoding="utf-8") as fh:
                rows = [json.loads(line) for line in fh if line.strip()]
            pairs = {(row["from"], row["to"]) for row in rows}
            self.assertIn((site.base + "/", site.base + "/a"), pairs)
            self.assertIn((site.base + "/", site.base + "/b"), pairs)


class ChangeDetectionTests(unittest.TestCase):
    def test_recheck_marks_changed(self):
        routes = {"/": (200, html_page("Home", "original content here", []), "text/html", {})}
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "crawl.state.db")
            out = os.path.join(tmp, "out.jsonl")
            with FeatureSite(routes) as site:
                base_cfg = dict(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=1,
                    max_depth=0,
                    respect_robots=False,
                    discover_sitemaps=False,
                    state_file=state,
                    output=out,
                )
                first = run_engine(CrawlConfig(**base_cfg))
                self.assertIsNone(first.results[0]["changed"])
                site.routes["/"] = (200, html_page("Home", "updated content here", []), "text/html", {})
                second = run_engine(CrawlConfig(**base_cfg, resume=True, recheck=True))
                rec = second.results[0]
                self.assertTrue(rec["changed"])
                self.assertTrue(rec["previous_digest"])
                self.assertEqual(second.stats.changed_pages, 1)
                third = run_engine(CrawlConfig(**base_cfg, resume=True, recheck=True))
                self.assertFalse(third.results[0]["changed"])
                self.assertEqual(third.results[0]["previous_digest"], rec["content_digest"])
                self.assertEqual(third.stats.changed_pages, 1)


class DiffTests(unittest.TestCase):
    def test_diff_records_and_format(self):
        old = [
            {"url": "https://a/", "status": 200, "content_digest": "sha1:AAA", "title": "A"},
            {"url": "https://b/", "status": 200, "content_digest": "sha1:BBB", "title": "B"},
        ]
        new = [
            {"url": "https://a/", "status": 200, "content_digest": "sha1:AAA", "title": "A"},
            {"url": "https://b/", "status": 200, "content_digest": "sha1:NEW", "title": "B2"},
            {"url": "https://c/", "status": 200, "content_digest": "sha1:CCC", "title": "C"},
        ]
        diff = diff_records(old, new)
        self.assertEqual(diff["added"], ["https://c/"])
        self.assertEqual(diff["removed"], [])
        self.assertEqual(len(diff["changed"]), 1)
        self.assertEqual(diff["changed"][0]["url"], "https://b/")
        self.assertEqual(diff["unchanged"], 1)
        text = format_diff(diff)
        self.assertIn("+ https://c/", text)
        self.assertIn("~ https://b/", text)

    def test_load_records_jsonl_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            jsonl = os.path.join(tmp, "a.jsonl")
            with open(jsonl, "w", encoding="utf-8") as fh:
                fh.write('{"url": "https://a/"}\n\n{"url": "https://b/"}\n')
            self.assertEqual(len(load_records(jsonl)), 2)
            arr = os.path.join(tmp, "a.json")
            with open(arr, "w", encoding="utf-8") as fh:
                json.dump([{"url": "https://a/"}, {"url": "https://b/"}], fh)
            self.assertEqual(len(load_records(arr)), 2)


class ReportHtmlTests(unittest.TestCase):
    def test_build_html_report(self):
        records = [
            {"url": "https://example.com/", "status": 200, "title": "<script>alert(1)</script>", "word_count": 10, "links_count": 2, "size_bytes": 2048, "elapsed_ms": 12.5, "extracted": {"price": "9.99"}},
            {"url": "https://example.com/bad", "status": 404, "error": "http_404", "title": "Missing"},
        ]
        html = build_html_report(records, {"stop_reason": "completed", "retries": 2}, title="Test Report")
        self.assertIn("Test Report", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("price", html)
        self.assertIn("completed", html)
        self.assertIn("https://example.com/bad", html)

    def test_write_html_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.html")
            write_html_report(path, [{"url": "https://example.com/", "status": 200}], None)
            self.assertTrue(os.path.isfile(path))
            with open(path, "r", encoding="utf-8") as fh:
                self.assertIn("https://example.com/", fh.read())


class ConfigExtrasTests(unittest.TestCase):
    def test_new_config_validation(self):
        cfg = CrawlConfig(seeds=["https://example.com"], screenshot_format="jpg", retry_status="429, 503", lang_filter="en, de")
        self.assertEqual(cfg.screenshot_format, "jpeg")
        self.assertEqual(cfg.retry_status, [429, 503])
        self.assertEqual(cfg.lang_filter, ["en", "de"])
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], screenshot_format="bmp")
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], backoff_mode="weird")
        with self.assertRaises(ValueError):
            CrawlConfig(seeds=["https://example.com"], retry_status="abc")
        empty = CrawlConfig(seeds=["https://example.com"], allowed_content_types=[], retry_status=[])
        self.assertIn("text/html", empty.allowed_content_types)
        self.assertIn(429, empty.retry_status)

    def test_backoff_settings_wired(self):
        from crawler.fetcher import Fetcher

        cfg = CrawlConfig(
            seeds=["https://example.com"],
            backoff_base=1.5,
            backoff_cap=12.0,
            backoff_mode="decorrelated",
            max_retry_after=20.0,
            connect_timeout=2.5,
        )
        fetcher = Fetcher(cfg)
        policy = fetcher.pacing.policy
        self.assertEqual(policy.backoff_base, 1.5)
        self.assertEqual(policy.backoff_cap, 12.0)
        self.assertEqual(policy.backoff_mode, "decorrelated")
        self.assertEqual(policy.max_retry_after, 20.0)
        asyncio.run(fetcher.close())

    def test_csv_includes_new_fields(self):
        for field in ("changed", "previous_digest", "screenshot", "feed_entries", "feed_kind", "skip_reason"):
            self.assertIn(field, CSV_FIELDS)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.csv")
            writer = ResultWriter(path, "csv")
            writer.open()
            writer.write(
                {
                    "url": "https://example.com/",
                    "status": 200,
                    "changed": True,
                    "previous_digest": "sha1:OLD",
                    "screenshot": "shots/x.png",
                    "feed_entries": 3,
                    "feed_kind": "rss",
                    "skip_reason": "",
                }
            )
            writer.close()
            with open(path, "r", encoding="utf-8") as fh:
                header = fh.readline()
            self.assertIn("changed", header)
            self.assertIn("screenshot", header)
            self.assertIn("feed_entries", header)

    def test_fields_selection_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.jsonl")
            writer = ResultWriter(path, "jsonl", fields=["url", "title", "extracted.price"])
            writer.open()
            writer.write({"url": "https://example.com/", "title": "Example", "status": 200, "extracted": {"price": "9.99", "other": "x"}})
            writer.close()
            with open(path, "r", encoding="utf-8") as fh:
                row = json.loads(fh.readline())
            self.assertEqual(row, {"url": "https://example.com/", "title": "Example", "extracted.price": "9.99"})


class CliExtrasTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "crawl.py"), *args],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_dry_run(self):
        proc = self._run(
            "cli", "http://127.0.0.1:1/", "--dry-run", "--main-content", "--markdown", "--feeds",
            "--screenshots", "shots", "--edges", "e.jsonl", "--report-html", "r.html",
            "--retry-status", "429,503", "--backoff-base", "1.5", "--max-redirects", "3",
            "--lang", "en", "--min-words", "5", "--content-include", "kitty",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["main_content"])
        self.assertTrue(data["markdown"])
        self.assertTrue(data["feeds"])
        self.assertEqual(data["screenshots"], "shots")
        self.assertEqual(data["edges"], "e.jsonl")
        self.assertEqual(data["report_html"], "r.html")
        self.assertEqual(data["retry_status"], [429, 503])
        self.assertEqual(data["backoff_base"], 1.5)
        self.assertEqual(data["max_redirects"], 3)
        self.assertEqual(data["lang_filter"], ["en"])
        self.assertEqual(data["min_words"], 5)
        self.assertEqual(data["content_include"], "kitty")

    def test_diff_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.path.join(tmp, "old.jsonl")
            new = os.path.join(tmp, "new.jsonl")
            with open(old, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"url": "https://a/", "status": 200, "content_digest": "sha1:A"}) + "\n")
            with open(new, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"url": "https://a/", "status": 200, "content_digest": "sha1:B"}) + "\n")
                fh.write(json.dumps({"url": "https://b/", "status": 200, "content_digest": "sha1:C"}) + "\n")
            proc = self._run("diff", old, new, "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["added"], ["https://b/"])
            self.assertEqual(len(data["changed"]), 1)
            proc2 = self._run("diff", old, new, "--fail-on-diff")
            self.assertEqual(proc2.returncode, 1)

    def test_report_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "res.jsonl")
            out = os.path.join(tmp, "report.html")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"url": "https://example.com/", "status": 200, "title": "Example"}) + "\n")
            proc = self._run("report", src, "-o", out, "--title", "My Report")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(out, "r", encoding="utf-8") as fh:
                html = fh.read()
            self.assertIn("My Report", html)
            self.assertIn("https://example.com/", html)

    def test_content_and_feeds_commands(self):
        routes = {
            "/": (200, ARTICLE_HTML, "text/html", {}),
            "/feed.xml": (200, RSS_FEED, "application/rss+xml", {}),
        }
        with FeatureSite(routes) as site:
            proc = self._run("content", site.base + "/", "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertIn("Kitty Journal", data["content_text"])
            self.assertIn("# Kitty Journal", data["content_markdown"])
            proc2 = self._run("feeds", site.base + "/feed.xml", "--json")
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            feed = json.loads(proc2.stdout)
            self.assertEqual(feed["kind"], "rss")
            self.assertEqual(len(feed["entries"]), 2)
            proc3 = self._run("feeds", site.base + "/", "--json")
            self.assertEqual(proc3.returncode, 0, proc3.stderr)
            page = json.loads(proc3.stdout)
            self.assertIn(site.base + "/feed.xml", page["feeds"])

    def test_proxies_command_invalid_proxy(self):
        proc = self._run("proxies", "--proxy", "not-a-proxy", "--json")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertFalse(data["results"][0]["ok"])


class RegressionTests(unittest.TestCase):
    def test_json_feed_larger_than_4kb(self):
        big = {
            "version": "https://jsonfeed.org/version/1.1",
            "title": "Big Feed",
            "items": [{"title": f"Item {i}", "url": f"/p/{i}", "summary": "x" * 200} for i in range(40)],
        }
        body = json.dumps(big).encode("utf-8")
        self.assertGreater(len(body), 4096)
        self.assertTrue(is_feed("application/json", body))
        feed = parse_feed(body, "application/json", "https://example.com/feed.json")
        self.assertEqual(len(feed.entries), 40)

    def test_js_crawl_respects_scope(self):
        with FeatureSite({"/ext.js": (200, 'fetch("/api/x")', "application/javascript", {})}) as ext:
            ext_url = ext.base.replace("127.0.0.1", "localhost")
            routes = {
                "/": (
                    200,
                    f'<html><head><title>A</title></head><body><p>hello world page</p>'
                    f'<script src="{ext_url}/ext.js"></script></body></html>',
                    "text/html",
                    {},
                )
            }
            with FeatureSite(routes) as site:
                cfg = CrawlConfig(
                    seeds=[site.base + "/"],
                    mode="manual",
                    max_pages=10,
                    max_depth=2,
                    respect_robots=False,
                    discover_sitemaps=False,
                    js_crawl=True,
                    same_domain=True,
                )
                engine = run_engine(cfg)
                self.assertEqual([r["path"] for r in ext.requests], [])
                self.assertEqual([r["url"] for r in engine.results], [site.base + "/"])

    def test_id_mode_ignores_content_filters(self):
        from tests.test_crawler import IdSite

        with IdSite() as site:
            cfg = CrawlConfig(
                mode="ids",
                url_template=site.base + "/item/{id}",
                id_type="numeric",
                id_length=3,
                id_count=12,
                success_string="FOUND",
                fail_string="not found",
                respect_robots=False,
                min_words=1000,
                content_exclude="FOUND",
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.stats.hits, 6)
            self.assertEqual(engine.stats.filtered_content, 0)

    def test_snapshot_compact_includes_new_fields(self):
        routes = {"/": (200, html_page("Home", "tiny", []), "text/html", {})}
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=1,
                max_depth=0,
                respect_robots=False,
                discover_sitemaps=False,
                min_words=50,
            )
            engine = run_engine(cfg)
            snap = engine.snapshot()
            rec = snap["results"][0]
            for key in ("changed", "screenshot", "feed_entries", "skip_reason"):
                self.assertIn(key, rec)
            self.assertEqual(rec["skip_reason"], "content_filter:min_words")

    def test_sitemap_only_skips_feed_links(self):
        routes = {
            "/": (
                200,
                '<html><head><title>Home</title><link rel="alternate" type="application/rss+xml" href="/feed.xml"></head>'
                "<body><p>home page</p></body></html>",
                "text/html",
                {},
            ),
            "/feed.xml": (200, RSS_FEED, "application/rss+xml", {}),
            "/post/1": (200, html_page("Post One", "first post body text", []), "text/html", {}),
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=10,
                max_depth=2,
                respect_robots=False,
                discover_sitemaps=False,
                feeds=True,
                sitemap_only=True,
            )
            engine = run_engine(cfg)
            self.assertEqual([r["url"] for r in engine.results], [site.base + "/"])

    def test_word_filters_skipped_without_text(self):
        routes = {"/": (200, html_page("Home", "tiny", []), "text/html", {})}
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=1,
                max_depth=0,
                respect_robots=False,
                discover_sitemaps=False,
                extract_text=False,
                min_words=50,
            )
            engine = run_engine(cfg)
            self.assertFalse(engine.results[0].get("skipped"))

    def test_main_content_excludes_scripts_and_styles(self):
        html = (
            "<html><body><article><h1>Title</h1>"
            '<script>var secret = "SCRIPTCODE";</script><style>.x{color:red}</style>'
            "<p>This is the real article paragraph with enough words to be scored as content by the extractor.</p>"
            "</article></body></html>"
        )
        page = parse_html(html.encode("utf-8"), "text/html", "https://example.com/", main_content=True, markdown=True)
        self.assertNotIn("SCRIPTCODE", page.content_text)
        self.assertNotIn("color:red", page.content_text)
        self.assertIn("real article paragraph", page.content_text)
        self.assertNotIn("SCRIPTCODE", page.content_markdown)

    def test_soft_404_works_without_block_detection(self):
        routes = {
            "/": (
                200,
                "<html><head><title>Page Not Found</title></head><body>"
                "<p>Sorry, the page you requested could not be found here.</p></body></html>",
                "text/html",
                {},
            )
        }
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=1,
                max_depth=0,
                respect_robots=False,
                discover_sitemaps=False,
                detect_blocks=False,
                soft_404=True,
            )
            engine = run_engine(cfg)
            rec = engine.results[0]
            self.assertTrue(rec["soft_404"])
            self.assertTrue(rec["skipped"])
            self.assertEqual(rec["skip_reason"], "soft_404")
            self.assertEqual(engine.stats.soft_404, 1)

    def test_nested_list_markdown(self):
        html = (
            "<html><body><article><h1>T</h1>"
            "<p>Some long paragraph text that makes this article the main content candidate for scoring purposes.</p>"
            "<ul><li>Parent<ul><li>Child A</li><li>Child B</li></ul></li><li>Second</li></ul>"
            "</article></body></html>"
        )
        page = parse_html(html.encode("utf-8"), "text/html", "https://example.com/", main_content=True, markdown=True)
        self.assertIn("- Parent\n  - Child A\n  - Child B", page.content_markdown)
        self.assertNotIn("ParentChild", page.content_markdown)

    def test_enqueue_after_finish_returns_zero(self):
        routes = {"/": (200, html_page("Home", "home page", []), "text/html", {})}
        with FeatureSite(routes) as site:
            cfg = CrawlConfig(
                seeds=[site.base + "/"],
                mode="manual",
                max_pages=1,
                max_depth=0,
                respect_robots=False,
                discover_sitemaps=False,
            )
            engine = run_engine(cfg)
            self.assertEqual(engine.enqueue([site.base + "/new"]), 0)

    def test_preview_invalid_proxy_returns_400(self):
        import threading
        from urllib.error import HTTPError
        from urllib.request import Request, urlopen

        from crawler.server import AppState, CrawlHTTPServer

        app = AppState()
        httpd = CrawlHTTPServer(("127.0.0.1", 0), app)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            payload = json.dumps({"url": "http://127.0.0.1:1/", "proxies": ["socks9://host:1"]}).encode()
            req = Request(base + "/api/preview", data=payload, headers={"Content-Type": "application/json"}, method="POST")
            with self.assertRaises(HTTPError) as ctx:
                urlopen(req, timeout=10)
            self.assertEqual(ctx.exception.code, 400)
            body = json.loads(ctx.exception.read())
            self.assertFalse(body["ok"])
            self.assertIn("invalid proxy", body["error"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
