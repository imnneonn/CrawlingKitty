"""Tests for crawler.stealth_session_realism (stdlib unittest only)."""

from __future__ import annotations

import asyncio
import os
import random
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.stealth_session_realism import (  # noqa: E402
    DEFAULT_CRAWLER_UA,
    BrowserProfile,
    CachedResponse,
    ConditionalCache,
    CookieJar,
    ResponseDecision,
    SessionPool,
    SessionState,
    accept_for_dest,
    assess_response,
    host_of,
    is_challenge_page,
    navigation_headers,
    origin_of,
    origin_root,
    profile_for,
    referer_for,
    retry_after_seconds,
    set_cookie_values,
    site_relation,
    split_combined_set_cookie,
    subresource_urls,
    warmup_steps,
)


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeCurlHeaders:
    """Mimics curl_cffi's Headers.get_list for multiple Set-Cookie lines."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = pairs

    def get_list(self, key: str) -> list[str]:
        return [value for name, value in self._pairs if name.lower() == key.lower()]

    def items(self):
        return self._pairs


# --------------------------------------------------------------- profiles
class ProfileTests(unittest.TestCase):
    def test_generic_profile_stays_honest(self):
        profile = profile_for(None)
        self.assertEqual(profile.family, "generic")
        self.assertEqual(profile.user_agent, DEFAULT_CRAWLER_UA)
        headers = navigation_headers(
            profile,
            "https://example.com/page",
            referrer="https://example.com/",
            cookie="a=1",
        )
        self.assertEqual(headers["User-Agent"], DEFAULT_CRAWLER_UA)
        self.assertEqual(headers["Referer"], "https://example.com/")
        self.assertEqual(headers["Cookie"], "a=1")
        for name in headers:
            self.assertFalse(name.lower().startswith("sec-"), name)
            self.assertNotEqual(name.lower(), "upgrade-insecure-requests")
        self.assertEqual(
            list(headers),
            ["User-Agent", "Accept", "Accept-Language", "Referer", "Cookie"],
        )

    def test_generic_profile_custom_user_agent(self):
        profile = profile_for(None, user_agent="MyBot/2.0 (+contact)")
        self.assertEqual(profile.user_agent, "MyBot/2.0 (+contact)")

    def test_chrome_profile_headers_and_order(self):
        profile = profile_for("chrome")
        self.assertEqual(profile.family, "chrome")
        self.assertIn("Chrome/150.0.0.0", profile.user_agent)
        self.assertIn('Chromium";v="150"', profile.sec_ch_ua or "")
        headers = navigation_headers(
            profile,
            "https://example.com/page",
            referrer="https://example.com/",
            cookie="sid=1",
        )
        self.assertEqual(headers["sec-ch-ua"], profile.sec_ch_ua)
        self.assertEqual(headers["sec-ch-ua-mobile"], "?0")
        self.assertEqual(headers["sec-ch-ua-platform"], '"macOS"')
        self.assertEqual(headers["Upgrade-Insecure-Requests"], "1")
        self.assertEqual(headers["Sec-Fetch-Site"], "same-origin")
        self.assertEqual(headers["Sec-Fetch-Mode"], "navigate")
        self.assertEqual(headers["Sec-Fetch-User"], "?1")
        self.assertEqual(headers["Sec-Fetch-Dest"], "document")
        names = list(headers)
        self.assertEqual(names[0], "sec-ch-ua")
        self.assertEqual(names[-1], "Cookie")
        self.assertLess(names.index("User-Agent"), names.index("Accept"))
        self.assertLess(names.index("Sec-Fetch-Dest"), names.index("Referer"))
        self.assertLess(names.index("Referer"), names.index("Cookie"))

    def test_client_hints_only_on_https(self):
        profile = profile_for("chrome")
        headers = navigation_headers(profile, "http://example.com/page", direct=True)
        self.assertNotIn("sec-ch-ua", headers)
        self.assertNotIn("sec-ch-ua-platform", headers)
        self.assertEqual(headers["Sec-Fetch-Site"], "none")
        self.assertEqual(headers["Upgrade-Insecure-Requests"], "1")

    def test_chrome_versioned_profile(self):
        profile = profile_for("chrome131")
        self.assertIn("Chrome/131.0.0.0", profile.user_agent)
        self.assertIn('Chromium";v="131"', profile.sec_ch_ua or "")
        self.assertIn('Google Chrome";v="131"', profile.sec_ch_ua or "")

    def test_chrome_android_profile(self):
        profile = profile_for("chrome_android")
        self.assertIn("Android", profile.user_agent)
        self.assertIn("Mobile Safari", profile.user_agent)
        self.assertEqual(profile.sec_ch_ua_mobile, "?1")
        self.assertEqual(profile.sec_ch_ua_platform, '"Android"')

    def test_firefox_profile(self):
        profile = profile_for("firefox")
        self.assertEqual(profile.family, "firefox")
        self.assertIn("Firefox/147.0", profile.user_agent)
        self.assertFalse(profile.send_client_hints)
        headers = navigation_headers(profile, "https://example.com/", direct=True)
        self.assertNotIn("sec-ch-ua", headers)
        self.assertEqual(headers["Priority"], "u=0, i")
        self.assertEqual(headers["Te"], "trailers")
        self.assertEqual(headers["Sec-Fetch-User"], "?1")
        self.assertEqual(headers["Upgrade-Insecure-Requests"], "1")
        self.assertEqual(list(headers)[0], "User-Agent")

    def test_safari_profile(self):
        profile = profile_for("safari")
        self.assertEqual(profile.family, "safari")
        self.assertIn("Version/26.0.1 Safari/605.1.15", profile.user_agent)
        headers = navigation_headers(profile, "https://example.com/", direct=True)
        self.assertNotIn("Sec-Fetch-User", headers)
        self.assertNotIn("Upgrade-Insecure-Requests", headers)
        self.assertNotIn("sec-ch-ua", headers)
        self.assertEqual(headers["sec-fetch-dest"], "document")
        self.assertEqual(headers["sec-fetch-mode"], "navigate")
        self.assertEqual(list(headers)[0], "sec-fetch-dest")
        self.assertEqual(profile.accept_encoding, "gzip, deflate, br")

    def test_safari_version_parsing(self):
        self.assertIn("Version/18.0 Safari", profile_for("safari180").user_agent)
        self.assertIn("Version/15.3 Safari", profile_for("safari153").user_agent)
        self.assertIn("Version/18.4 Safari", profile_for("safari184").user_agent)
        self.assertIn("iPhone", profile_for("safari_ios").user_agent)

    def test_edge_profile(self):
        profile = profile_for("edge")
        self.assertEqual(profile.family, "edge")
        self.assertIn("Edg/101.0.1210.47", profile.user_agent)
        self.assertIn("Microsoft Edge", profile.sec_ch_ua or "")
        self.assertEqual(profile.sec_ch_ua_platform, '"Windows"')

    def test_overrides(self):
        profile = profile_for("chrome", user_agent="Custom/1.0", accept_language="de-DE,de;q=0.9")
        self.assertEqual(profile.user_agent, "Custom/1.0")
        self.assertEqual(profile.accept_language, "de-DE,de;q=0.9")
        headers = navigation_headers(profile, "https://example.com/", direct=True)
        self.assertEqual(headers["User-Agent"], "Custom/1.0")
        self.assertEqual(headers["Accept-Language"], "de-DE,de;q=0.9")

    def test_accept_for_dest(self):
        profile = profile_for("chrome")
        self.assertEqual(accept_for_dest(profile, "document"), profile.accept)
        self.assertEqual(accept_for_dest(profile, "style"), "text/css,*/*;q=0.1")
        self.assertEqual(accept_for_dest(profile, "script"), "*/*")
        self.assertIn("image/webp", accept_for_dest(profile, "image"))

    def test_navigation_headers_rejects_non_http(self):
        profile = profile_for("chrome")
        with self.assertRaises(ValueError):
            navigation_headers(profile, "ftp://example.com/file")
        with self.assertRaises(ValueError):
            navigation_headers(profile, "not a url")

    def test_extra_headers_override(self):
        profile = profile_for("chrome")
        headers = navigation_headers(
            profile,
            "https://example.com/",
            direct=True,
            extra={"Accept-Language": "fr-FR,fr;q=0.9", "X-Test": "1"},
        )
        self.assertEqual(headers["Accept-Language"], "fr-FR,fr;q=0.9")
        self.assertEqual(headers["X-Test"], "1")


# ------------------------------------------------- referer / navigation
class RefererAndNavigationTests(unittest.TestCase):
    def test_referer_same_origin_full_path(self):
        self.assertEqual(
            referer_for("https://example.com/a/b?x=1#frag", "https://example.com/c"),
            "https://example.com/a/b?x=1",
        )

    def test_referer_cross_origin_origin_only(self):
        self.assertEqual(
            referer_for("https://example.com/a/b?x=1", "https://other.com/c"),
            "https://example.com/",
        )

    def test_referer_downgrade_is_dropped(self):
        self.assertIsNone(referer_for("https://example.com/a", "http://example.com/b"))
        self.assertEqual(
            referer_for("http://example.com/a", "https://other.com/b"),
            "http://example.com/",
        )

    def test_referer_policies(self):
        ref, tgt = "https://example.com/a/b", "https://other.com/c"
        self.assertIsNone(referer_for(ref, tgt, "no-referrer"))
        self.assertEqual(referer_for(ref, tgt, "origin"), "https://example.com/")
        self.assertEqual(referer_for(ref, tgt, "unsafe-url"), "https://example.com/a/b")
        self.assertIsNone(referer_for(ref, tgt, "same-origin"))
        self.assertEqual(referer_for(ref, tgt, "origin-when-cross-origin"), "https://example.com/")
        self.assertEqual(
            referer_for("https://example.com/a/b", "https://example.com/c", "same-origin"),
            "https://example.com/a/b",
        )

    def test_referer_invalid(self):
        self.assertIsNone(referer_for(None, "https://example.com/"))
        self.assertIsNone(referer_for("javascript:alert(1)", "https://example.com/"))
        self.assertIsNone(referer_for("https://example.com/", "mailto:x@example.com"))

    def test_site_relation(self):
        self.assertEqual(site_relation(None, "https://example.com/"), "none")
        self.assertEqual(site_relation("https://example.com/a", "https://example.com/b"), "same-origin")
        self.assertEqual(site_relation("https://www.example.com/a", "https://api.example.com/b"), "same-site")
        self.assertEqual(site_relation("https://example.com/a", "https://example.org/b"), "cross-site")
        self.assertEqual(site_relation("http://example.com/a", "https://example.com/b"), "cross-site")
        self.assertEqual(site_relation("https://a.example.co.uk/", "https://b.example.co.uk/"), "same-site")
        self.assertEqual(site_relation("https://a.example.co.uk/", "https://b.other.co.uk/"), "cross-site")

    def test_navigation_headers_referer_chain(self):
        profile = profile_for("chrome")
        same = navigation_headers(profile, "https://example.com/b", referrer="https://example.com/a")
        self.assertEqual(same["Referer"], "https://example.com/a")
        self.assertEqual(same["Sec-Fetch-Site"], "same-origin")
        cross = navigation_headers(profile, "https://other.com/b", referrer="https://example.com/a")
        self.assertEqual(cross["Referer"], "https://example.com/")
        self.assertEqual(cross["Sec-Fetch-Site"], "cross-site")
        direct = navigation_headers(profile, "https://example.com/b", referrer="https://example.com/a", direct=True)
        self.assertNotIn("Referer", direct)
        self.assertEqual(direct["Sec-Fetch-Site"], "none")

    def test_referer_header_pinned_across_redirect_hops(self):
        profile = profile_for("chrome")
        hop = navigation_headers(
            profile,
            "https://other.com/final",
            referrer="https://example.com/a",
            referer_header="https://example.com/a",
        )
        self.assertEqual(hop["Referer"], "https://example.com/a")
        self.assertEqual(hop["Sec-Fetch-Site"], "cross-site")
        pool = SessionPool(profile=profile, clock=FakeClock())
        session = pool.session_for("https://example.com/")
        headers = pool.headers_for(
            session,
            "https://other.com/final",
            referrer="https://example.com/a",
            referer_header="https://example.com/a",
        )
        self.assertEqual(headers["Referer"], "https://example.com/a")
        self.assertEqual(headers["Sec-Fetch-Site"], "cross-site")

    def test_subresource_headers(self):
        profile = profile_for("chrome")
        headers = navigation_headers(
            profile,
            "https://example.com/style.css",
            referrer="https://example.com/",
            dest="style",
            user_initiated=False,
        )
        self.assertEqual(headers["Sec-Fetch-Mode"], "no-cors")
        self.assertEqual(headers["Sec-Fetch-Dest"], "style")
        self.assertNotIn("Sec-Fetch-User", headers)
        self.assertNotIn("Upgrade-Insecure-Requests", headers)
        self.assertEqual(headers["Accept"], "text/css,*/*;q=0.1")
        self.assertEqual(headers["Referer"], "https://example.com/")

    def test_conditional_headers_only_for_get_head(self):
        profile = profile_for("chrome")
        cond = {"If-None-Match": '"v1"', "If-Modified-Since": "Wed, 21 Oct 2015 07:28:00 GMT"}
        get = navigation_headers(profile, "https://example.com/", direct=True, conditional=cond)
        self.assertEqual(get["If-None-Match"], '"v1"')
        self.assertEqual(get["If-Modified-Since"], "Wed, 21 Oct 2015 07:28:00 GMT")
        post = navigation_headers(profile, "https://example.com/", direct=True, method="POST", conditional=cond)
        self.assertNotIn("If-None-Match", post)
        self.assertNotIn("If-Modified-Since", post)

    def test_url_helpers(self):
        self.assertEqual(origin_of("https://Example.COM:443/a?b=1"), "https://example.com")
        self.assertEqual(origin_of("http://127.0.0.1:8080/a"), "http://127.0.0.1:8080")
        self.assertEqual(origin_root("http://127.0.0.1:8080/a/b"), "http://127.0.0.1:8080/")
        self.assertEqual(origin_root("https://example.com:443/x"), "https://example.com/")
        self.assertEqual(host_of("https://Example.com/x"), "example.com")
        self.assertEqual(origin_of("ftp://example.com/"), "")


# ------------------------------------------------------------- cookie jar
class CookieJarTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.jar = CookieJar(clock=self.clock)

    def test_basic_set_and_send(self):
        self.assertEqual(self.jar.update_from_set_cookie(["a=1; Path=/"], "https://example.com/x"), 1)
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "a=1")
        self.assertEqual(self.jar.cookie_header("https://example.com/deep/page"), "a=1")
        self.assertEqual(self.jar.cookie_header("https://other.com/"), "")
        self.assertEqual(self.jar.cookie_header("http://example.com/"), "a=1")

    def test_path_scoping_and_default_path(self):
        self.jar.update_from_set_cookie(["p=1; Path=/admin"], "https://example.com/admin/login")
        self.assertEqual(self.jar.cookie_header("https://example.com/admin/x"), "p=1")
        self.assertEqual(self.jar.cookie_header("https://example.com/admin"), "p=1")
        self.assertEqual(self.jar.cookie_header("https://example.com/administrator"), "")
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "")
        self.jar.update_from_set_cookie(["d=1"], "https://example.com/a/b/c")
        self.assertEqual(self.jar.cookie_header("https://example.com/a/b/d"), "d=1")
        self.assertEqual(self.jar.cookie_header("https://example.com/a/x"), "")
        self.jar.update_from_set_cookie(["root=1"], "https://example.com/only")
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "root=1")

    def test_domain_scoping(self):
        self.jar.update_from_set_cookie(["dom=1; Domain=.example.com; Path=/"], "https://www.example.com/")
        self.assertEqual(self.jar.cookie_header("https://api.example.com/"), "dom=1")
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "dom=1")
        self.assertEqual(self.jar.cookie_header("https://badexample.com/"), "")
        self.jar.update_from_set_cookie(["host=1; Path=/"], "https://www.example.com/")
        self.assertEqual(self.jar.cookie_header("https://api.example.com/"), "dom=1")
        self.assertIn("host=1", self.jar.cookie_header("https://www.example.com/"))

    def test_domain_mismatch_rejected(self):
        self.assertEqual(self.jar.update_from_set_cookie(["x=1; Domain=other.com"], "https://example.com/"), 0)
        self.assertEqual(len(self.jar), 0)

    def test_secure_cookie(self):
        self.assertEqual(self.jar.update_from_set_cookie(["s=1; Secure; Path=/"], "http://example.com/"), 0)
        self.assertEqual(len(self.jar), 0)
        self.assertEqual(self.jar.update_from_set_cookie(["s=1; Secure; Path=/"], "https://example.com/"), 1)
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "s=1")
        self.assertEqual(self.jar.cookie_header("http://example.com/"), "")

    def test_max_age_and_expires(self):
        self.jar.update_from_set_cookie(["m=1; Max-Age=60; Path=/"], "https://example.com/")
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "m=1")
        self.clock.advance(61)
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "")
        self.assertEqual(len(self.jar), 0)
        self.jar.update_from_set_cookie(["m=1; Max-Age=60; Path=/"], "https://example.com/")
        self.jar.update_from_set_cookie(["m=1; Max-Age=0; Path=/"], "https://example.com/")
        self.assertEqual(len(self.jar), 0)
        self.jar.update_from_set_cookie(
            ["e=1; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Path=/"], "https://example.com/"
        )
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "e=1")
        self.jar.update_from_set_cookie(
            ["e=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/"], "https://example.com/"
        )
        self.assertEqual(len(self.jar), 0)

    def test_cookie_ordering_by_path_then_creation(self):
        self.jar.update_from_set_cookie(["a=1; Path=/"], "https://example.com/")
        self.clock.advance(1)
        self.jar.update_from_set_cookie(["b=2; Path=/deep"], "https://example.com/")
        self.clock.advance(1)
        self.jar.update_from_set_cookie(["c=3; Path=/"], "https://example.com/")
        self.assertEqual(self.jar.cookie_header("https://example.com/deep/page"), "b=2; a=1; c=3")

    def test_prefixes(self):
        self.assertEqual(
            self.jar.update_from_set_cookie(["__Host-x=1; Secure; Path=/"], "https://example.com/"), 1
        )
        self.assertEqual(
            self.jar.update_from_set_cookie(["__Host-y=1; Path=/"], "https://example.com/"), 0
        )
        self.assertEqual(
            self.jar.update_from_set_cookie(["__Host-z=1; Secure; Domain=example.com; Path=/"], "https://example.com/"), 0
        )
        self.assertEqual(
            self.jar.update_from_set_cookie(["__Secure-s=1; Secure; Path=/"], "https://example.com/"), 1
        )
        self.assertEqual(
            self.jar.update_from_set_cookie(["__Secure-t=1; Path=/"], "https://example.com/"), 0
        )

    def test_httponly_and_snapshot_hides_values(self):
        self.jar.update_from_set_cookie(["secret=top; HttpOnly; Path=/"], "https://example.com/")
        snap = self.jar.snapshot()
        self.assertEqual(len(snap), 1)
        self.assertTrue(snap[0]["http_only"])
        self.assertNotIn("value", snap[0])
        self.assertNotIn("top", str(snap))

    def test_quoted_and_invalid_values(self):
        self.jar.update_from_set_cookie(['q="hello"; Path=/'], "https://example.com/")
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "q=hello")
        self.assertEqual(self.jar.update_from_set_cookie(["bad name=1"], "https://example.com/"), 0)
        self.assertEqual(self.jar.update_from_set_cookie(["x=a\x00b"], "https://example.com/"), 0)
        self.assertEqual(self.jar.update_from_set_cookie(["novalue"], "https://example.com/"), 0)

    def test_ip_host(self):
        self.jar.update_from_set_cookie(["ip=1; Path=/"], "http://127.0.0.1:8080/x")
        self.assertEqual(self.jar.cookie_header("http://127.0.0.1:8080/y"), "ip=1")
        self.assertEqual(self.jar.update_from_set_cookie(["bad=1; Domain=example.com"], "http://127.0.0.1:8080/"), 0)
        self.assertEqual(self.jar.update_from_set_cookie(["ok=1; Domain=127.0.0.1"], "http://127.0.0.1:8080/"), 1)

    def test_per_domain_and_total_caps(self):
        jar = CookieJar(max_cookies_per_domain=2, max_cookies_total=3, clock=self.clock)
        for index in range(3):
            jar.update_from_set_cookie([f"c{index}=1; Path=/"], "https://example.com/")
            self.clock.advance(1)
        self.assertEqual(len(jar), 2)
        self.assertEqual(jar.cookie_header("https://example.com/"), "c1=1; c2=1")
        jar.update_from_set_cookie(["other=1; Path=/"], "https://other.com/")
        jar.update_from_set_cookie(["third=1; Path=/"], "https://third.com/")
        self.assertEqual(len(jar), 3)
        self.assertEqual(jar.cookie_header("https://example.com/"), "c2=1")

    def test_update_existing_keeps_creation_order(self):
        self.jar.update_from_set_cookie(["a=1; Path=/"], "https://example.com/")
        self.clock.advance(1)
        self.jar.update_from_set_cookie(["b=2; Path=/"], "https://example.com/")
        self.clock.advance(1)
        self.jar.update_from_set_cookie(["a=9; Path=/"], "https://example.com/")
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "a=9; b=2")

    def test_clear(self):
        self.jar.update_from_set_cookie(["a=1; Path=/"], "https://example.com/")
        self.jar.clear()
        self.assertEqual(len(self.jar), 0)
        self.assertEqual(self.jar.cookie_header("https://example.com/"), "")


class SetCookieParsingTests(unittest.TestCase):
    def test_curl_headers_get_list(self):
        headers = FakeCurlHeaders(
            [
                ("server", "x"),
                ("set-cookie", "a=1; Path=/; HttpOnly"),
                ("set-cookie", "b=2; Path=/; Max-Age=60"),
            ]
        )
        self.assertEqual(set_cookie_values(headers), ["a=1; Path=/; HttpOnly", "b=2; Path=/; Max-Age=60"])

    def test_combined_header_keeps_expires_intact(self):
        raw = "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/, b=2; Path=/"
        self.assertEqual(
            split_combined_set_cookie(raw),
            ["a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/", "b=2; Path=/"],
        )
        self.assertEqual(set_cookie_values({"Set-Cookie": raw}), split_combined_set_cookie(raw))

    def test_list_and_pair_inputs(self):
        self.assertEqual(set_cookie_values({"set-cookie": ["a=1", "b=2"]}), ["a=1", "b=2"])
        self.assertEqual(set_cookie_values([("Set-Cookie", "a=1"), ("X", "y")]), ["a=1"])
        self.assertEqual(set_cookie_values(None), [])
        self.assertEqual(set_cookie_values({"x": "y"}), [])


# -------------------------------------------------------- conditional cache
class ConditionalCacheTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.cache = ConditionalCache(clock=self.clock)

    def test_store_and_conditional_headers(self):
        body = b"<html>hello</html>"
        headers = {
            "ETag": '"v1"',
            "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "max-age=60",
        }
        self.cache.store("s1", "https://example.com/a", 200, headers, body)
        self.assertEqual(
            self.cache.conditional_headers("s1", "https://example.com/a"),
            {"If-None-Match": '"v1"', "If-Modified-Since": "Wed, 21 Oct 2015 07:28:00 GMT"},
        )
        self.assertEqual(self.cache.conditional_headers("s2", "https://example.com/a"), {})
        self.assertEqual(self.cache.conditional_headers("s1", "https://example.com/a", "POST"), {})
        self.assertEqual(self.cache.conditional_headers("s1", "https://example.com/other"), {})

    def test_resolve_304_returns_cached_body_and_updates_validators(self):
        body = b"<html>hello</html>"
        self.cache.store(
            "s1",
            "https://example.com/a",
            200,
            {"etag": '"v1"', "content-type": "text/html; charset=utf-8"},
            body,
        )
        cached = self.cache.resolve_304(
            "s1",
            "https://example.com/a",
            {"etag": '"v2"', "cache-control": "max-age=120", "date": "Thu, 01 Jan 2026 00:00:00 GMT"},
        )
        self.assertIsInstance(cached, CachedResponse)
        self.assertEqual(cached.body, body)
        self.assertEqual(cached.etag, '"v2"')
        self.assertEqual(cached.content_type, "text/html; charset=utf-8")
        self.assertEqual(cached.headers["cache-control"], "max-age=120")
        self.assertEqual(self.cache.conditional_headers("s1", "https://example.com/a"), {"If-None-Match": '"v2"'})
        self.assertIsNone(self.cache.resolve_304("s1", "https://example.com/missing"))
        self.assertIsNone(self.cache.resolve_304("s2", "https://example.com/a"))

    def test_200_without_validators_drops_entry(self):
        self.cache.store("s1", "https://example.com/a", 200, {"etag": '"v1"'}, b"x")
        self.assertEqual(len(self.cache), 1)
        self.cache.store("s1", "https://example.com/a", 200, {"content-type": "text/html"}, b"y")
        self.assertEqual(len(self.cache), 0)
        self.assertEqual(self.cache.conditional_headers("s1", "https://example.com/a"), {})

    def test_no_store_and_vary_star(self):
        self.cache.store("s1", "https://example.com/a", 200, {"etag": '"v1"', "cache-control": "no-store"}, b"x")
        self.assertEqual(len(self.cache), 0)
        self.cache.store("s1", "https://example.com/a", 200, {"etag": '"v1"'}, b"x")
        self.cache.store("s1", "https://example.com/a", 200, {"etag": '"v2"', "cache-control": "no-store"}, b"y")
        self.assertEqual(len(self.cache), 0)
        self.cache.store("s1", "https://example.com/b", 200, {"etag": '"v1"', "vary": "*"}, b"x")
        self.assertEqual(len(self.cache), 0)
        self.cache.store("s1", "https://example.com/c", 200, {"etag": '"v1"', "vary": "Accept-Encoding"}, b"x")
        self.assertEqual(len(self.cache), 1)

    def test_require_body_guard(self):
        big = b"x" * 100
        cache = ConditionalCache(max_body_bytes=10, clock=self.clock)
        cache.store("s1", "https://example.com/a", 200, {"etag": '"v1"'}, big)
        self.assertEqual(cache.conditional_headers("s1", "https://example.com/a"), {})
        cache.store("s1", "https://example.com/b", 200, {"etag": '"v1"'}, b"")
        self.assertEqual(cache.conditional_headers("s1", "https://example.com/b"), {})
        loose = ConditionalCache(require_body=False, max_body_bytes=10, clock=self.clock)
        loose.store("s1", "https://example.com/a", 200, {"etag": '"v1"'}, big)
        self.assertEqual(loose.conditional_headers("s1", "https://example.com/a"), {"If-None-Match": '"v1"'})
        self.assertIsNone(loose.resolve_304("s1", "https://example.com/a"))

    def test_head_requests(self):
        self.cache.store("s1", "https://example.com/a", 200, {"etag": '"v1"'}, b"", method="HEAD")
        self.assertEqual(len(self.cache), 0)
        loose = ConditionalCache(require_body=False, clock=self.clock)
        loose.store("s1", "https://example.com/a", 200, {"etag": '"v1"'}, b"", method="HEAD")
        self.assertEqual(loose.conditional_headers("s1", "https://example.com/a", "HEAD"), {"If-None-Match": '"v1"'})
        loose.store("s1", "https://example.com/a", 200, {"etag": '"v2"'}, b"x", method="POST")
        self.assertEqual(loose.conditional_headers("s1", "https://example.com/a", "HEAD"), {"If-None-Match": '"v1"'})
        self.cache.store("s1", "https://example.com/g", 200, {"etag": '"g1"'}, b"get body")
        self.cache.store("s1", "https://example.com/g", 200, {"etag": '"g2"'}, b"", method="HEAD")
        self.assertEqual(self.cache.conditional_headers("s1", "https://example.com/g"), {"If-None-Match": '"g1"'})
        self.assertEqual(self.cache.resolve_304("s1", "https://example.com/g").body, b"get body")

    def test_error_statuses(self):
        self.cache.store("s1", "https://example.com/a", 200, {"etag": '"v1"'}, b"x")
        self.cache.store("s1", "https://example.com/a", 500, {}, b"")
        self.assertEqual(len(self.cache), 1)
        self.cache.store("s1", "https://example.com/a", 429, {}, b"")
        self.assertEqual(len(self.cache), 1)
        self.cache.store("s1", "https://example.com/a", 404, {}, b"")
        self.assertEqual(len(self.cache), 0)

    def test_lru_eviction(self):
        cache = ConditionalCache(max_entries=2, clock=self.clock)
        for name in ("a", "b"):
            cache.store("s1", f"https://example.com/{name}", 200, {"etag": f'"{name}"'}, b"x")
            self.clock.advance(1)
        cache.conditional_headers("s1", "https://example.com/a")
        cache.store("s1", "https://example.com/c", 200, {"etag": '"c"'}, b"x")
        self.assertEqual(len(cache), 2)
        self.assertEqual(cache.conditional_headers("s1", "https://example.com/a"), {"If-None-Match": '"a"'})
        self.assertEqual(cache.conditional_headers("s1", "https://example.com/b"), {})
        self.assertEqual(cache.conditional_headers("s1", "https://example.com/c"), {"If-None-Match": '"c"'})

    def test_total_bytes_eviction(self):
        cache = ConditionalCache(max_total_bytes=10, max_body_bytes=10, clock=self.clock)
        cache.store("s1", "https://example.com/a", 200, {"etag": '"a"'}, b"123456")
        cache.store("s1", "https://example.com/b", 200, {"etag": '"b"'}, b"123456")
        self.assertEqual(len(cache), 1)
        self.assertEqual(cache.conditional_headers("s1", "https://example.com/a"), {})
        self.assertEqual(cache.conditional_headers("s1", "https://example.com/b"), {"If-None-Match": '"b"'})
        self.assertEqual(cache.stats()["bytes"], 6)

    def test_disabled(self):
        cache = ConditionalCache(enabled=False, clock=self.clock)
        cache.store("s1", "https://example.com/a", 200, {"etag": '"v1"'}, b"x")
        self.assertEqual(len(cache), 0)
        self.assertEqual(cache.conditional_headers("s1", "https://example.com/a"), {})

    def test_save_and_load_roundtrip(self):
        self.cache.store(
            "s1",
            "https://example.com/a",
            200,
            {"etag": '"v1"', "content-type": "text/html"},
            b"<html>cached</html>",
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cache.json")
            self.cache.save(path)
            restored = ConditionalCache(clock=self.clock)
            self.assertEqual(restored.load(path), 1)
            self.assertEqual(
                restored.conditional_headers("s1", "https://example.com/a"), {"If-None-Match": '"v1"'}
            )
            cached = restored.resolve_304("s1", "https://example.com/a", {"etag": '"v1"'})
            self.assertIsNotNone(cached)
            self.assertEqual(cached.body, b"<html>cached</html>")
            self.assertEqual(cached.content_type, "text/html")


# ------------------------------------------------------ detection responses
class DetectionTests(unittest.TestCase):
    def test_normal_responses(self):
        decision = assess_response(200, {"content-type": "text/html"}, b"<html>normal page</html>")
        self.assertEqual(decision.kind, "ok")
        self.assertFalse(decision.retryable)
        self.assertFalse(decision.retire_session)
        self.assertEqual(decision.backoff_seconds, 0.0)
        self.assertEqual(assess_response(301, {"location": "/x"}).kind, "ok")
        self.assertEqual(assess_response(304).kind, "not_modified")
        self.assertEqual(assess_response(404).kind, "client_error")
        self.assertFalse(assess_response(404).retryable)
        self.assertEqual(assess_response(400).kind, "client_error")

    def test_captcha_word_alone_is_not_a_challenge(self):
        body = b"<html><body>This article explains what a captcha is and how it works.</body></html>"
        self.assertFalse(is_challenge_page({}, body))
        self.assertEqual(assess_response(200, {}, body).kind, "ok")

    def test_cloudflare_challenge_body(self):
        body = b"<html><head><title>Just a moment...</title></head><body>Enable JavaScript and cookies to continue cf-chl</body></html>"
        self.assertTrue(is_challenge_page({}, body))
        decision = assess_response(200, {"server": "cloudflare"}, body, rng=random.Random(1))
        self.assertEqual(decision.kind, "challenge")
        self.assertTrue(decision.soft_block)
        self.assertTrue(decision.retire_session)
        self.assertTrue(decision.retryable)
        self.assertGreaterEqual(decision.backoff_seconds, 2.5)
        self.assertLessEqual(decision.backoff_seconds, 5.0)

    def test_challenge_headers(self):
        self.assertTrue(is_challenge_page({"cf-mitigated": "challenge"}, b""))
        self.assertTrue(is_challenge_page({"x-amzn-waf-action": "captcha"}, b""))
        self.assertTrue(is_challenge_page({"x-vercel-mitigated": "challenge"}, b""))
        self.assertEqual(assess_response(200, {"cf-mitigated": "challenge"}, b"ok").kind, "challenge")

    def test_other_challenge_markers(self):
        self.assertTrue(is_challenge_page({}, b"<html>Incapsula incident ID: 123</html>"))
        self.assertTrue(is_challenge_page({}, b"<script src='https://geo.captcha-delivery.com/c.js'></script>"))
        self.assertTrue(is_challenge_page({}, b"<div class='px-captcha'></div>"))
        self.assertTrue(is_challenge_page({"server": "AkamaiGHost"}, b"<h1>Access Denied</h1> Reference #18.abc"))
        self.assertTrue(is_challenge_page({}, b"<h1>Please verify you are a human</h1>"))
        self.assertTrue(is_challenge_page({}, b"<title>Attention Required! | Cloudflare</title>"))
        self.assertFalse(is_challenge_page({"server": "nginx"}, b"<p>Access denied to the admin area.</p>"))

    def test_rate_limit(self):
        decision = assess_response(429, {"Retry-After": "7"}, b"slow down")
        self.assertEqual(decision.kind, "rate_limited")
        self.assertTrue(decision.retryable)
        self.assertFalse(decision.retire_session)
        self.assertEqual(decision.retry_after, 7.0)
        self.assertEqual(decision.backoff_seconds, 7.0)
        no_header = assess_response(429, {}, b"", attempt=0, rng=random.Random(2))
        self.assertGreaterEqual(no_header.backoff_seconds, 1.0)
        self.assertLessEqual(no_header.backoff_seconds, 2.0)
        later = assess_response(429, {}, b"", attempt=3, rng=random.Random(2))
        self.assertGreaterEqual(later.backoff_seconds, 8.0)
        self.assertLessEqual(later.backoff_seconds, 16.0)

    def test_hard_blocks(self):
        for status in (401, 403, 407, 451):
            decision = assess_response(status, {}, b"")
            self.assertEqual(decision.kind, "blocked", status)
            self.assertTrue(decision.retire_session, status)
            self.assertFalse(decision.retryable, status)
            self.assertGreater(decision.backoff_seconds, 0.0)

    def test_transient_errors(self):
        for status in (408, 425, 500, 502, 504):
            decision = assess_response(status, {}, b"", rng=random.Random(3))
            self.assertEqual(decision.kind, "transient", status)
            self.assertTrue(decision.retryable, status)
            self.assertFalse(decision.retire_session, status)
        decision = assess_response(503, {"Retry-After": "3"}, b"")
        self.assertEqual(decision.kind, "transient")
        self.assertEqual(decision.backoff_seconds, 3.0)
        challenge = assess_response(503, {}, b"<title>Just a moment...</title> cf-chl challenge-platform")
        self.assertEqual(challenge.kind, "challenge")
        self.assertTrue(challenge.retire_session)
        network = assess_response(None)
        self.assertEqual(network.kind, "transient")
        self.assertTrue(network.retryable)

    def test_backoff_is_capped(self):
        decision = assess_response(500, {}, b"", attempt=20, rng=random.Random(4), max_backoff=10.0)
        self.assertLessEqual(decision.backoff_seconds, 10.0)
        self.assertGreaterEqual(decision.backoff_seconds, 5.0)

    def test_retry_after_parsing(self):
        self.assertEqual(retry_after_seconds("120"), 120.0)
        self.assertEqual(retry_after_seconds("0"), 0.0)
        self.assertEqual(retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT"), 0.0)
        self.assertIsNone(retry_after_seconds("soon"))
        self.assertIsNone(retry_after_seconds(None))
        future = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(time.time() + 30))
        parsed = retry_after_seconds(future)
        self.assertIsNotNone(parsed)
        self.assertGreater(parsed, 20.0)
        self.assertLessEqual(parsed, 31.0)


# ------------------------------------------------------------- session pool
class SessionPoolTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.proxies = iter(["p1", "p2", "p3", "p4", "p5"])
        self.pool = SessionPool(
            profile=profile_for("chrome"),
            proxy_allocator=lambda: next(self.proxies),
            clock=self.clock,
            rng=random.Random(5),
        )

    def test_session_affinity_and_isolation(self):
        s1 = self.pool.session_for("https://a.example/x")
        self.assertIs(self.pool.session_for("https://a.example/y"), s1)
        s2 = self.pool.session_for("https://b.example/")
        self.assertIsNot(s1, s2)
        self.assertEqual(s1.proxy, "p1")
        self.assertEqual(s2.proxy, "p2")
        self.pool.record_response(
            s1,
            "https://a.example/x",
            status=200,
            headers={"Set-Cookie": "sid=abc; Path=/", "Content-Type": "text/html"},
            body=b"<html>a</html>",
        )
        self.assertIn("sid=abc", self.pool.headers_for(s1, "https://a.example/y")["Cookie"])
        self.assertNotIn("Cookie", self.pool.headers_for(s2, "https://b.example/"))
        self.assertEqual(s2.cookies.cookie_header("https://a.example/y"), "")

    def test_headers_for_navigation_and_conditional(self):
        session = self.pool.session_for("https://example.com/")
        headers = self.pool.headers_for(
            session, "https://example.com/page", referrer="https://example.com/"
        )
        self.assertEqual(headers["Referer"], "https://example.com/")
        self.assertEqual(headers["Sec-Fetch-Site"], "same-origin")
        self.assertEqual(headers["Sec-Fetch-Mode"], "navigate")
        self.assertEqual(headers["Sec-Fetch-User"], "?1")
        self.assertNotIn("If-None-Match", headers)

        decision = self.pool.record_response(
            session,
            "https://example.com/page",
            status=200,
            headers={"ETag": '"v1"', "Content-Type": "text/html; charset=utf-8"},
            body=b"<html>page</html>",
        )
        self.assertEqual(decision.kind, "ok")
        headers = self.pool.headers_for(session, "https://example.com/page", referrer="https://example.com/")
        self.assertEqual(headers["If-None-Match"], '"v1"')

        decision = self.pool.record_response(
            session,
            "https://example.com/page",
            status=304,
            headers={"ETag": '"v1"'},
            body=b"",
        )
        self.assertEqual(decision.kind, "not_modified")
        self.assertIsNotNone(decision.cached_response)
        self.assertEqual(decision.cached_response.body, b"<html>page</html>")
        self.assertEqual(decision.cached_response.content_type, "text/html; charset=utf-8")
        self.assertEqual(session.uses, 2)
        self.assertEqual(session.last_url, "https://example.com/page")

    def test_cookies_from_curl_style_headers(self):
        session = self.pool.session_for("https://example.com/")
        headers = FakeCurlHeaders(
            [
                ("content-type", "text/html"),
                ("set-cookie", "a=1; Path=/; HttpOnly"),
                ("set-cookie", "b=2; Path=/; Max-Age=60"),
            ]
        )
        self.pool.record_response(session, "https://example.com/", status=200, headers=headers, body=b"ok")
        self.assertEqual(session.cookies.cookie_header("https://example.com/x"), "a=1; b=2")

    def test_block_retires_session_and_rotates_proxy(self):
        session = self.pool.session_for("https://example.com/")
        self.pool.record_response(
            session, "https://example.com/", status=200, headers={"Set-Cookie": "sid=1; Path=/"}
        )
        decision = self.pool.record_response(session, "https://example.com/x", status=403, headers={})
        self.assertEqual(decision.kind, "blocked")
        self.assertTrue(session.retired)
        self.assertEqual(session.retired_reason, "http_403")
        fresh = self.pool.session_for("https://example.com/")
        self.assertIsNot(fresh, session)
        self.assertEqual(fresh.proxy, "p2")
        self.assertEqual(len(fresh.cookies), 0)
        self.assertEqual(self.pool.retired_count, 1)

    def test_challenge_retires_session(self):
        session = self.pool.session_for("https://example.com/")
        decision = self.pool.record_response(
            session,
            "https://example.com/",
            status=200,
            headers={"content-type": "text/html"},
            body=b"<title>Just a moment...</title> cf-chl challenge-platform",
        )
        self.assertEqual(decision.kind, "challenge")
        self.assertTrue(session.retired)

    def test_rate_limit_does_not_retire(self):
        session = self.pool.session_for("https://example.com/")
        decision = self.pool.record_response(
            session, "https://example.com/", status=429, headers={"Retry-After": "2"}
        )
        self.assertEqual(decision.kind, "rate_limited")
        self.assertFalse(session.retired)
        self.assertEqual(session.error_score, 0.0)
        self.assertIs(self.pool.session_for("https://example.com/"), session)

    def test_error_score_rotation(self):
        pool = SessionPool(profile=profile_for("chrome"), max_error_score=2.0, clock=self.clock)
        session = pool.session_for("https://example.com/")
        pool.record_response(session, "https://example.com/", status=500)
        self.assertFalse(session.retired)
        self.assertEqual(session.error_score, 1.0)
        pool.record_response(session, "https://example.com/", status=500)
        self.assertEqual(session.error_score, 2.0)
        fresh = pool.session_for("https://example.com/")
        self.assertIsNot(fresh, session)
        self.assertTrue(session.retired)
        self.assertEqual(session.retired_reason, "error_score")

    def test_max_uses_rotation(self):
        pool = SessionPool(profile=profile_for("chrome"), max_uses=2, clock=self.clock)
        session = pool.session_for("https://example.com/")
        pool.record_response(session, "https://example.com/", status=200)
        self.assertIs(pool.session_for("https://example.com/"), session)
        pool.record_response(session, "https://example.com/", status=200)
        fresh = pool.session_for("https://example.com/")
        self.assertIsNot(fresh, session)
        self.assertEqual(session.retired_reason, "max_uses")

    def test_rotate_on_block_disabled(self):
        pool = SessionPool(profile=profile_for("chrome"), rotate_on_block=False, clock=self.clock)
        session = pool.session_for("https://example.com/")
        pool.record_response(session, "https://example.com/", status=403)
        self.assertFalse(session.retired)
        self.assertIs(pool.session_for("https://example.com/"), session)

    def test_explicit_rotate(self):
        session = self.pool.session_for("https://example.com/")
        fresh = self.pool.rotate(session, "manual")
        self.assertIsNot(fresh, session)
        self.assertTrue(session.retired)
        self.assertEqual(session.retired_reason, "manual")
        self.assertEqual(fresh.proxy, "p2")

    def test_max_sessions_eviction(self):
        pool = SessionPool(profile=profile_for("chrome"), max_sessions=2, clock=self.clock)
        s1 = pool.session_for("https://a.example/")
        self.clock.advance(1)
        s2 = pool.session_for("https://b.example/")
        self.clock.advance(1)
        s3 = pool.session_for("https://c.example/")
        self.assertEqual(len(pool.snapshot()["sessions"]), 2)
        self.assertTrue(s1.retired)
        self.assertEqual(s1.retired_reason, "evicted")
        self.assertFalse(s2.retired)
        self.assertFalse(s3.retired)
        self.assertEqual(pool.retired_count, 1)

    def test_profile_rotation_and_languages(self):
        profiles = [profile_for("chrome"), profile_for("firefox")]
        pool = SessionPool(profile=profiles, clock=self.clock)
        s1 = pool.session_for("https://a.example/")
        s2 = pool.session_for("https://b.example/")
        s3 = pool.session_for("https://c.example/")
        self.assertEqual([s1.profile.family, s2.profile.family, s3.profile.family], ["chrome", "firefox", "chrome"])
        lang_pool = SessionPool(
            impersonate="chrome", accept_languages=["en-US,en;q=0.9", "de-DE,de;q=0.9"], clock=self.clock
        )
        self.assertEqual(lang_pool.session_for("https://a.example/").profile.accept_language, "en-US,en;q=0.9")
        self.assertEqual(lang_pool.session_for("https://b.example/").profile.accept_language, "de-DE,de;q=0.9")

    def test_snapshot(self):
        session = self.pool.session_for("https://example.com/")
        self.pool.record_response(
            session, "https://example.com/", status=200, headers={"Set-Cookie": "a=1; Path=/"}
        )
        snap = self.pool.snapshot()
        self.assertEqual(snap["retired"], 0)
        self.assertEqual(len(snap["sessions"]), 1)
        entry = snap["sessions"][0]
        self.assertEqual(entry["host"], "example.com")
        self.assertEqual(entry["profile"], "chrome")
        self.assertEqual(entry["proxy"], "p1")
        self.assertEqual(entry["uses"], 1)
        self.assertEqual(entry["cookies"], 1)
        self.assertIn("cache", snap)

    def test_resolve_not_modified_helper(self):
        session = self.pool.session_for("https://example.com/")
        self.pool.record_response(
            session,
            "https://example.com/a",
            status=200,
            headers={"etag": '"v1"', "content-type": "text/html"},
            body=b"body",
        )
        cached = self.pool.resolve_not_modified(session, "https://example.com/a", {"etag": '"v1"'})
        self.assertIsNotNone(cached)
        self.assertEqual(cached.body, b"body")
        self.assertIsNotNone(self.pool.resolve_not_modified(session.id, "https://example.com/a"))


# ------------------------------------------------------------------ warm-up
class WarmupTests(unittest.TestCase):
    def test_root_first_plan(self):
        steps = warmup_steps("https://example.com/deep/page", rng=random.Random(1))
        self.assertEqual([step.url for step in steps], ["https://example.com/", "https://example.com/deep/page"])
        self.assertEqual(steps[0].label, "warmup-root")
        self.assertIsNone(steps[0].referer)
        self.assertEqual(steps[0].delay, 0.0)
        self.assertEqual(steps[1].label, "warmup-seed")
        self.assertEqual(steps[1].referer, "https://example.com/")
        self.assertGreaterEqual(steps[1].delay, 0.1)
        self.assertLessEqual(steps[1].delay, 0.4)
        self.assertTrue(steps[1].user_initiated)

    def test_seed_is_root(self):
        steps = warmup_steps("https://example.com/", rng=random.Random(1))
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0].url, "https://example.com/")
        self.assertIsNone(steps[0].referer)

    def test_root_first_disabled(self):
        steps = warmup_steps("https://example.com/deep/page", root_first=False, rng=random.Random(1))
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0].url, "https://example.com/deep/page")
        self.assertIsNone(steps[0].referer)

    def test_invalid_seed(self):
        self.assertEqual(warmup_steps("not a url"), [])
        self.assertEqual(warmup_steps("ftp://example.com/x"), [])

    def test_subresources_included_and_filtered(self):
        html = b"""<html><head>
            <link rel="stylesheet" href="/a.css">
            <link rel="stylesheet" href="https://cdn.other/x.css">
            <link rel="icon" href="/favicon.ico">
            <script src="/b.js"></script>
            <script src="/b.js"></script>
            <script src="data:text/javascript,1"></script>
            <img src="/c.png">
        </head></html>"""
        steps = warmup_steps(
            "https://example.com/deep/page",
            html=html,
            include_subresources=True,
            rng=random.Random(2),
        )
        self.assertEqual(
            [step.url for step in steps],
            [
                "https://example.com/",
                "https://example.com/a.css",
                "https://example.com/b.js",
                "https://example.com/deep/page",
            ],
        )
        self.assertEqual([step.dest for step in steps], ["document", "style", "script", "document"])
        self.assertEqual(steps[1].referer, "https://example.com/")
        self.assertFalse(steps[1].user_initiated)
        self.assertGreaterEqual(steps[1].delay, 0.03)
        self.assertLessEqual(steps[1].delay, 0.15)
        self.assertEqual(steps[1].label, "warmup-style")
        self.assertEqual(steps[2].label, "warmup-script")

    def test_subresource_limit_and_allowed_filter(self):
        html = b'<html><head><link rel="stylesheet" href="/a.css"><link rel="stylesheet" href="/b.css"><script src="/c.js"></script></head></html>'
        steps = warmup_steps(
            "https://example.com/",
            html=html,
            include_subresources=True,
            max_subresources=1,
            rng=random.Random(3),
        )
        self.assertEqual([step.url for step in steps], ["https://example.com/", "https://example.com/a.css"])
        filtered = warmup_steps(
            "https://example.com/deep",
            html=html,
            include_subresources=True,
            allowed=lambda url: "/a.css" not in url and "/deep" not in url,
            rng=random.Random(3),
        )
        self.assertEqual(
            [step.url for step in filtered],
            ["https://example.com/", "https://example.com/b.css", "https://example.com/c.js"],
        )

    def test_subresource_urls_helper(self):
        html = b'<html><head><link rel="stylesheet" href="a.css"><script src="/s.js"></script></head><body><img src="/i.png"></body></html>'
        self.assertEqual(
            subresource_urls(html, "https://example.com/dir/page"),
            [("https://example.com/dir/a.css", "style"), ("https://example.com/s.js", "script")],
        )
        self.assertEqual(
            subresource_urls(html, "https://example.com/dir/page", kinds=("image", "style"), limit=5),
            [("https://example.com/i.png", "image"), ("https://example.com/dir/a.css", "style")],
        )
        self.assertEqual(subresource_urls(b"", "https://example.com/"), [])
        self.assertEqual(subresource_urls(b"<html><body>no links</body></html>", "https://example.com/"), [])
        self.assertEqual(subresource_urls(html, "https://example.com/", limit=0), [])

    def test_warmup_headers_through_pool(self):
        pool = SessionPool(profile=profile_for("chrome"), clock=FakeClock())
        session = pool.session_for("https://example.com/")
        steps = warmup_steps(
            "https://example.com/deep",
            html=b'<link rel="stylesheet" href="/a.css">',
            include_subresources=True,
            rng=random.Random(4),
        )
        root_headers = pool.headers_for(session, steps[0].url, direct=True, dest=steps[0].dest)
        self.assertEqual(root_headers["Sec-Fetch-Site"], "none")
        self.assertNotIn("Referer", root_headers)
        css_headers = pool.headers_for(
            session,
            steps[1].url,
            referrer=steps[1].referer,
            dest=steps[1].dest,
            user_initiated=steps[1].user_initiated,
        )
        self.assertEqual(css_headers["Sec-Fetch-Mode"], "no-cors")
        self.assertEqual(css_headers["Sec-Fetch-Dest"], "style")
        self.assertNotIn("Sec-Fetch-User", css_headers)
        self.assertEqual(css_headers["Referer"], "https://example.com/")
        seed_headers = pool.headers_for(session, steps[2].url, referrer=steps[2].referer, dest="document")
        self.assertEqual(seed_headers["Sec-Fetch-Site"], "same-origin")
        self.assertEqual(seed_headers["Sec-Fetch-User"], "?1")


# ---------------------------------------------------- curl_cffi integration
class RealismSiteHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def _record(self):
        pairs = [(name, value) for name, value in self.headers.items()]
        lowered = {name.lower(): value for name, value in pairs}
        self.server.requests.append({"path": self.path, "headers": pairs, "lower": lowered})

    def _send(self, status, body=b"", content_type="text/html; charset=utf-8", extra=None):
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        for name, value in (extra or []):
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self._record()
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(
                200,
                b'<html><head><link rel="stylesheet" href="/s.css"><script src="/app.js"></script></head><body>home</body></html>',
                extra=[("Set-Cookie", "sid=abc; Path=/; HttpOnly")],
            )
            return
        if path == "/s.css":
            self._send(200, b"body{color:red}", "text/css")
            return
        if path == "/app.js":
            self._send(200, b"console.log(1)", "application/javascript")
            return
        if path == "/go":
            self._send(302, b"", None, extra=[("Location", "/target"), ("Set-Cookie", "hop=1; Path=/")])
            return
        if path == "/target":
            self._send(200, b"<html><body>target</body></html>")
            return
        if path == "/page":
            if self.headers.get("If-None-Match") == '"v1"':
                self.send_response(304)
                self.send_header("ETag", '"v1"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send(
                200,
                b"<html><head><title>Page</title></head><body>page body</body></html>",
                extra=[("ETag", '"v1"'), ("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")],
            )
            return
        if path == "/challenge":
            self._send(200, b"<title>Just a moment...</title> cf-chl challenge-platform")
            return
        if path == "/blocked":
            self._send(403, b"<html>forbidden</html>")
            return
        if path == "/limited":
            self._send(429, b"slow down", extra=[("Retry-After", "1")])
            return
        self._send(404, b"<html>not found</html>")


class RealismSite:
    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), RealismSiteHandler)
        self.httpd.daemon_threads = True
        self.httpd.requests = []
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def base(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    @property
    def requests(self):
        return self.httpd.requests

    def __enter__(self) -> "RealismSite":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


class CurlCffiIntegrationTests(unittest.TestCase):
    def test_session_cookies_referer_conditional_and_challenge(self):
        from curl_cffi.requests import AsyncSession

        with RealismSite() as site:
            base = site.base

            async def run():
                pool = SessionPool(profile=profile_for("chrome"), rng=random.Random(7))
                session = pool.session_for(base + "/")
                http = AsyncSession(impersonate="chrome", default_headers=False)

                async def get(url, *, referrer=None, direct=False, dest="document", method="GET"):
                    headers = pool.headers_for(
                        session,
                        url,
                        method=method,
                        referrer=referrer,
                        direct=direct,
                        dest=dest,
                    )
                    resp = await http.request(
                        method,
                        url,
                        headers=headers,
                        stream=True,
                        allow_redirects=False,
                        discard_cookies=True,
                        accept_encoding=session.profile.accept_encoding,
                    )
                    status = resp.status_code
                    raw_headers = resp.headers
                    chunks = []
                    if method != "HEAD":
                        async for chunk in resp.aiter_content():
                            if chunk:
                                chunks.append(chunk)
                    body = b"".join(chunks)
                    await resp.aclose()
                    decision = pool.record_response(
                        session, url, status=status, headers=raw_headers, body=body, method=method
                    )
                    return status, raw_headers, body, decision

                try:
                    # 1. Direct navigation to the root sets the session cookie.
                    status, _, body, decision = await get(base + "/", direct=True)
                    self.assertEqual(status, 200)
                    self.assertEqual(decision.kind, "ok")
                    self.assertIn("sid=abc", session.cookies.cookie_header(base + "/page"))
                    root_req = site.requests[-1]["lower"]
                    self.assertEqual(root_req["sec-fetch-site"], "none")
                    self.assertEqual(root_req["sec-fetch-mode"], "navigate")
                    self.assertEqual(root_req["sec-fetch-user"], "?1")
                    self.assertEqual(root_req["sec-fetch-dest"], "document")
                    self.assertIn("Chrome/150", root_req["user-agent"])
                    self.assertNotIn("cookie", root_req)
                    self.assertNotIn("sec-ch-ua", root_req)  # http origin: no client hints

                    # 2. Warm-up subresources carry the cookie and a no-cors shape.
                    status, _, _, _ = await get(
                        base + "/s.css", referrer=base + "/", dest="style"
                    )
                    self.assertEqual(status, 200)
                    css_req = site.requests[-1]["lower"]
                    self.assertEqual(css_req["cookie"], "sid=abc")
                    self.assertEqual(css_req["referer"], base + "/")
                    self.assertEqual(css_req["sec-fetch-mode"], "no-cors")
                    self.assertEqual(css_req["sec-fetch-dest"], "style")
                    self.assertNotIn("sec-fetch-user", css_req)
                    self.assertEqual(css_req["accept"], "text/css,*/*;q=0.1")

                    # 3. Link navigation: cookie + full same-origin Referer + header order.
                    status, _, body, decision = await get(base + "/page", referrer=base + "/")
                    self.assertEqual(status, 200)
                    page_req = site.requests[-1]
                    lowered = page_req["lower"]
                    self.assertEqual(lowered["cookie"], "sid=abc")
                    self.assertEqual(lowered["referer"], base + "/")
                    self.assertEqual(lowered["sec-fetch-site"], "same-origin")
                    self.assertEqual(lowered["sec-fetch-user"], "?1")
                    names = [name.lower() for name, _ in page_req["headers"]]
                    self.assertLess(names.index("upgrade-insecure-requests"), names.index("user-agent"))
                    self.assertLess(names.index("user-agent"), names.index("accept"))
                    self.assertLess(names.index("accept"), names.index("sec-fetch-site"))
                    self.assertLess(names.index("sec-fetch-dest"), names.index("referer"))
                    self.assertLess(names.index("referer"), names.index("cookie"))

                    # 4. Revisit sends If-None-Match; 304 resolves to the cached body.
                    status, _, body, decision = await get(base + "/page", referrer=base + "/")
                    self.assertEqual(status, 304)
                    self.assertEqual(decision.kind, "not_modified")
                    self.assertEqual(site.requests[-1]["lower"]["if-none-match"], '"v1"')
                    self.assertEqual(site.requests[-1]["lower"]["if-modified-since"], "Wed, 21 Oct 2015 07:28:00 GMT")
                    self.assertIsNotNone(decision.cached_response)
                    self.assertIn(b"page body", decision.cached_response.body)
                    self.assertTrue(decision.cached_response.content_type.startswith("text/html"))

                    # 5. Redirect hop sets a cookie; the next hop sends both cookies
                    #    and keeps the original Referer.
                    status, headers, _, decision = await get(base + "/go", referrer=base + "/")
                    self.assertEqual(status, 302)
                    self.assertEqual(decision.kind, "ok")
                    self.assertIn("hop=1", session.cookies.cookie_header(base + "/target"))
                    status, _, _, _ = await get(base + "/target", referrer=base + "/")
                    self.assertEqual(status, 200)
                    target_req = site.requests[-1]["lower"]
                    self.assertIn("sid=abc", target_req["cookie"])
                    self.assertIn("hop=1", target_req["cookie"])
                    self.assertEqual(target_req["referer"], base + "/")
                    self.assertEqual(target_req["sec-fetch-site"], "same-origin")

                    # 6. Soft block retires the session; the next session starts clean.
                    status, _, _, decision = await get(base + "/challenge", referrer=base + "/")
                    self.assertEqual(status, 200)
                    self.assertEqual(decision.kind, "challenge")
                    self.assertTrue(decision.retire_session)
                    self.assertTrue(session.retired)
                    fresh = pool.session_for(base + "/")
                    self.assertNotEqual(fresh.id, session.id)
                    self.assertEqual(len(fresh.cookies), 0)
                    self.assertNotIn("Cookie", pool.headers_for(fresh, base + "/page", direct=True))

                    # 7. Hard block and rate limit classifications.
                    status, _, _, decision = await get(base + "/blocked", direct=True)
                    self.assertEqual(status, 403)
                    self.assertEqual(decision.kind, "blocked")
                    self.assertFalse(decision.retryable)
                    status, _, _, decision = await get(base + "/limited", direct=True)
                    self.assertEqual(status, 429)
                    self.assertEqual(decision.kind, "rate_limited")
                    self.assertEqual(decision.retry_after, 1.0)
                    self.assertFalse(fresh.retired)
                finally:
                    await http.close()

            asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
