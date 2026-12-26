"""Tests for crawler.stealth_fingerprint_headers (stdlib unittest)."""

from __future__ import annotations

import asyncio
import gzip
import os
import random
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.stealth_fingerprint_headers import (  # noqa: E402
    BrowserProfile,
    build_headers,
    canonical_target,
    crawler_profile,
    curl_options_for,
    get_profile,
    headers_for,
    list_profiles,
    profiles_sharing_tls,
    random_accept_language,
    random_profile,
    sec_fetch_site,
    validate_headers,
    validate_profile,
)

try:
    from curl_cffi.requests import AsyncSession
except Exception:  # pragma: no cover
    AsyncSession = None  # type: ignore[assignment]


CHROME_ORDER = [
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "upgrade-insecure-requests",
    "user-agent",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
    "accept-encoding",
    "accept-language",
]
FIREFOX_ORDER = [
    "user-agent",
    "accept",
    "accept-language",
    "accept-encoding",
    "upgrade-insecure-requests",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "priority",
    "te",
]
SAFARI_ORDER = [
    "sec-fetch-dest",
    "user-agent",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "accept-language",
    "accept-encoding",
]


def _lower_keys(headers: dict[str, str]) -> list[str]:
    return [key.lower() for key in headers]


def _get(headers: dict[str, str], name: str) -> str:
    lname = name.lower()
    for key, value in headers.items():
        if key.lower() == lname:
            return value
    raise KeyError(name)


class ProfileTableTests(unittest.TestCase):
    def test_all_native_targets_present(self) -> None:
        targets = list_profiles()
        self.assertEqual(len(targets), 38)
        for expected in (
            "chrome99",
            "chrome120",
            "chrome136",
            "chrome150",
            "chrome131_android",
            "edge101",
            "firefox133",
            "firefox147",
            "safari153",
            "safari180",
            "safari2601",
            "safari260_ios",
            "tor145",
        ):
            self.assertIn(expected, targets)
        self.assertEqual(len(list_profiles("chrome")), 20)
        self.assertEqual(list_profiles("tor"), ["tor145"])

    def test_every_profile_validates(self) -> None:
        for target in list_profiles():
            with self.subTest(target=target):
                profile = get_profile(target)
                self.assertEqual(validate_profile(profile), [])
                self.assertEqual(profile.impersonate, target)
                self.assertEqual(profile.name, target)
                self.assertFalse(profile.is_crawler)

    def test_aliases_resolve(self) -> None:
        expected = {
            "chrome": "chrome150",
            "firefox": "firefox147",
            "safari": "safari2601",
            "edge": "edge101",
            "safari_ios": "safari260_ios",
            "chrome_android": "chrome131_android",
            "tor": "tor145",
            "safari15_3": "safari153",
            "safari15_5": "safari155",
            "safari17_0": "safari170",
            "safari17_2_ios": "safari172_ios",
            "safari18_0": "safari180",
            "safari18_0_ios": "safari180_ios",
            "safari18_4": "safari184",
            "safari18_4_ios": "safari184_ios",
            "CHROME136": "chrome136",
        }
        for alias, target in expected.items():
            with self.subTest(alias=alias):
                self.assertEqual(canonical_target(alias), target)
                self.assertEqual(get_profile(alias).name, target)
        self.assertIsNone(canonical_target(None))
        self.assertIsNone(canonical_target(""))
        self.assertIsNone(canonical_target("crawler"))
        with self.assertRaises(ValueError):
            canonical_target("netscape4")
        with self.assertRaises(ValueError):
            get_profile("netscape4")

    def test_header_order_matches_capture(self) -> None:
        self.assertEqual(_lower_keys(dict(get_profile("chrome136").headers)), CHROME_ORDER)
        self.assertEqual(_lower_keys(dict(get_profile("edge101").headers)), CHROME_ORDER)
        self.assertEqual(_lower_keys(dict(get_profile("firefox147").headers)), FIREFOX_ORDER)
        self.assertEqual(_lower_keys(dict(get_profile("safari2601").headers)), SAFARI_ORDER)
        self.assertEqual(
            _lower_keys(dict(get_profile("safari180").headers)), SAFARI_ORDER
        )
        self.assertEqual(
            _lower_keys(dict(get_profile("safari153").headers)),
            ["user-agent", "accept", "accept-language", "accept-encoding"],
        )
        self.assertEqual(
            _lower_keys(dict(get_profile("safari170").headers)),
            [
                "accept",
                "sec-fetch-site",
                "accept-encoding",
                "sec-fetch-mode",
                "user-agent",
                "accept-language",
                "sec-fetch-dest",
            ],
        )
        tor_keys = _lower_keys(dict(get_profile("tor145").headers))
        self.assertIn("sec-gpc", tor_keys)
        self.assertEqual(tor_keys.index("sec-gpc"), tor_keys.index("accept-encoding") + 1)

    def test_chrome_ua_and_client_hints_agree(self) -> None:
        for target in list_profiles():
            profile = get_profile(target)
            if profile.family not in ("chrome", "edge"):
                continue
            with self.subTest(target=target):
                ua_major = re.search(r"Chrome/(\d+)", profile.user_agent).group(1)
                brands = dict(re.findall(r'"([^"]+)";v="([^"]+)"', profile.sec_ch_ua or ""))
                self.assertEqual(brands.get("Chromium"), ua_major)
                if profile.family == "chrome":
                    self.assertEqual(brands.get("Google Chrome"), ua_major)
                else:
                    edge_major = re.search(r"Edg/(\d+)", profile.user_agent).group(1)
                    self.assertEqual(brands.get("Microsoft Edge"), edge_major)
                headers = dict(profile.headers)
                self.assertEqual(
                    headers["sec-ch-ua-platform"], f'"{profile.platform}"'
                )
                self.assertEqual(
                    headers["sec-ch-ua-mobile"], "?1" if profile.mobile else "?0"
                )
                self.assertEqual("Mobile" in profile.user_agent, profile.mobile)
                if int(ua_major) >= 104:
                    self.assertIn(f"Chrome/{ua_major}.0.0.0", profile.user_agent)

    def test_chrome131_android_mobile_hint_fixed(self) -> None:
        profile = get_profile("chrome131_android")
        headers = dict(profile.headers)
        self.assertEqual(headers["sec-ch-ua-mobile"], "?1")
        self.assertIn("Mobile Safari", profile.user_agent)
        self.assertTrue(profile.mobile)
        self.assertEqual(profile.platform, "Android")

    def test_firefox_and_safari_have_no_client_hints(self) -> None:
        for target in list_profiles():
            profile = get_profile(target)
            if profile.family in ("firefox", "safari", "tor"):
                with self.subTest(target=target):
                    self.assertIsNone(profile.sec_ch_ua)
                    self.assertFalse(
                        any(k.lower().startswith("sec-ch-ua") for k, _ in profile.headers)
                    )

    def test_safari_quirks(self) -> None:
        for target in ("safari153", "safari155"):
            headers = dict(get_profile(target).headers)
            self.assertFalse(any(k.lower().startswith("sec-fetch-") for k in headers))
        for target in ("safari170", "safari180", "safari184", "safari260", "safari2601"):
            headers = dict(get_profile(target).headers)
            self.assertNotIn("Sec-Fetch-User", headers)
            self.assertNotIn("sec-fetch-user", headers)
        self.assertEqual(get_profile("safari153").accept_language, "en-us")
        self.assertEqual(
            get_profile("safari155").accept_language, "en-GB,en-US;q=0.9,en;q=0.8"
        )
        # Safari 18+ sends lowercase header names over HTTP/1.1.
        self.assertIn("user-agent", dict(get_profile("safari2601").headers))

    def test_tor_profile(self) -> None:
        profile = get_profile("tor145")
        headers = dict(profile.headers)
        self.assertEqual(headers["Sec-GPC"], "1")
        self.assertIn("Firefox/128.0", profile.user_agent)
        self.assertIn("rv:128.0", profile.user_agent)
        self.assertEqual(profile.accept_language, "en-US,en;q=0.5")

    def test_accept_encoding_matches_profile(self) -> None:
        for target in list_profiles():
            profile = get_profile(target)
            with self.subTest(target=target):
                self.assertRegex(profile.accept_encoding, r"^gzip, deflate, br(?:, zstd)?$")
                self.assertEqual(
                    _get(dict(profile.headers), "Accept-Encoding"), profile.accept_encoding
                )
        self.assertEqual(get_profile("chrome120").accept_encoding, "gzip, deflate, br")
        self.assertEqual(
            get_profile("chrome150").accept_encoding, "gzip, deflate, br, zstd"
        )
        self.assertEqual(get_profile("safari2601").accept_encoding, "gzip, deflate, br")

    def test_tls_families(self) -> None:
        self.assertEqual(
            profiles_sharing_tls("firefox147"),
            ["firefox135", "firefox144", "firefox147"],
        )
        self.assertEqual(profiles_sharing_tls("firefox"), ["firefox135", "firefox144", "firefox147"])
        self.assertEqual(profiles_sharing_tls("chrome136"), ["chrome136"])
        self.assertEqual(profiles_sharing_tls("chrome"), ["chrome150"])
        self.assertEqual(profiles_sharing_tls("crawler"), [])

    def test_header_order_string(self) -> None:
        for target in list_profiles():
            profile = get_profile(target)
            with self.subTest(target=target):
                self.assertEqual(profile.header_order, ",".join(profile.order))
                order_lower = {name.lower() for name in profile.order}
                for name, _ in profile.headers:
                    self.assertIn(name.lower(), order_lower)

    def test_profile_to_dict(self) -> None:
        data = get_profile("chrome136").to_dict()
        self.assertEqual(data["name"], "chrome136")
        self.assertEqual(data["impersonate"], "chrome136")
        self.assertEqual(data["family"], "chrome")
        self.assertIn("header_order", data)
        self.assertFalse(data["is_crawler"])


class BuildHeadersTests(unittest.TestCase):
    def test_direct_navigation_chrome(self) -> None:
        headers = headers_for("chrome136")
        self.assertEqual(_lower_keys(headers), CHROME_ORDER)
        self.assertEqual(headers["Sec-Fetch-Site"], "none")
        self.assertEqual(headers["Sec-Fetch-User"], "?1")
        self.assertEqual(headers["Sec-Fetch-Mode"], "navigate")
        self.assertEqual(headers["Sec-Fetch-Dest"], "document")
        self.assertNotIn("Referer", headers)
        self.assertEqual(validate_headers(headers, get_profile("chrome136")), [])

    def test_same_origin_referer_chrome(self) -> None:
        profile = get_profile("chrome136")
        url = "https://example.com/b"
        referer = "https://example.com/a"
        headers = build_headers(profile, url=url, referer=referer)
        keys = _lower_keys(headers)
        self.assertEqual(headers["Referer"], referer)
        self.assertEqual(headers["Sec-Fetch-Site"], "same-origin")
        self.assertEqual(headers["Sec-Fetch-User"], "?1")
        self.assertEqual(keys.index("referer"), keys.index("sec-fetch-dest") + 1)
        self.assertEqual(keys.index("accept-encoding"), keys.index("referer") + 1)
        self.assertEqual(validate_headers(headers, profile, url=url, referer=referer), [])

    def test_cross_origin_referer_trimmed(self) -> None:
        profile = get_profile("chrome136")
        url = "https://other.com/x"
        referer = "https://example.com/a/b?q=1#frag"
        headers = build_headers(profile, url=url, referer=referer)
        self.assertEqual(headers["Referer"], "https://example.com/")
        self.assertEqual(headers["Sec-Fetch-Site"], "cross-site")
        self.assertEqual(validate_headers(headers, profile, url=url, referer=referer), [])

    def test_same_site_referer(self) -> None:
        profile = get_profile("chrome136")
        url = "https://blog.example.com/x"
        referer = "https://www.example.com/y"
        headers = build_headers(profile, url=url, referer=referer)
        self.assertEqual(headers["Referer"], "https://www.example.com/")
        self.assertEqual(headers["Sec-Fetch-Site"], "same-site")

    def test_referer_fragment_stripped_same_origin(self) -> None:
        headers = build_headers(
            "chrome136",
            url="https://example.com/b",
            referer="https://example.com/a#section",
        )
        self.assertEqual(headers["Referer"], "https://example.com/a")

    def test_downgrade_drops_referer_but_keeps_site(self) -> None:
        profile = get_profile("chrome136")
        url = "http://example.com/b"
        referer = "https://example.com/a"
        headers = build_headers(profile, url=url, referer=referer)
        self.assertNotIn("Referer", headers)
        self.assertEqual(headers["Sec-Fetch-Site"], "same-site")
        self.assertEqual(validate_headers(headers, profile, url=url, referer=referer), [])

    def test_user_activated_false_drops_sec_fetch_user(self) -> None:
        for target in ("chrome136", "firefox147", "tor145"):
            with self.subTest(target=target):
                headers = build_headers(
                    target,
                    url="https://example.com/b",
                    referer="https://example.com/a",
                    user_activated=False,
                )
                self.assertNotIn("Sec-Fetch-User", headers)
                self.assertEqual(headers["Sec-Fetch-Site"], "same-origin")
        safari = build_headers("safari2601", url="https://example.com/b", referer="https://example.com/a")
        self.assertNotIn("Sec-Fetch-User", safari)
        self.assertNotIn("sec-fetch-user", safari)

    def test_firefox_referer_position(self) -> None:
        profile = get_profile("firefox147")
        headers = build_headers(
            profile,
            url="https://example.com/b",
            referer="https://example.com/a",
        )
        keys = _lower_keys(headers)
        self.assertEqual(keys.index("referer"), keys.index("accept-encoding") + 1)
        self.assertEqual(keys.index("upgrade-insecure-requests"), keys.index("referer") + 1)
        self.assertEqual(validate_headers(headers, profile), [])

    def test_safari_referer_position_and_casing(self) -> None:
        profile = get_profile("safari2601")
        headers = build_headers(
            profile,
            url="https://example.com/b",
            referer="https://example.com/a",
        )
        keys = list(headers.keys())
        self.assertIn("referer", keys)
        self.assertNotIn("Referer", keys)
        self.assertEqual(keys.index("referer"), keys.index("accept") + 1)
        self.assertEqual(keys.index("sec-fetch-site"), keys.index("referer") + 1)
        self.assertEqual(headers["sec-fetch-site"], "same-origin")
        self.assertEqual(validate_headers(headers, profile), [])

    def test_safari15_has_no_fetch_metadata(self) -> None:
        headers = build_headers(
            "safari153",
            url="https://example.com/b",
            referer="https://example.com/a",
        )
        self.assertFalse(any(k.lower().startswith("sec-fetch-") for k in headers))
        self.assertEqual(headers["Referer"], "https://example.com/a")
        self.assertEqual(validate_headers(headers, get_profile("safari153")), [])

    def test_dnt_and_sec_gpc(self) -> None:
        chrome = build_headers("chrome136", dnt=True, sec_gpc=True)
        keys = _lower_keys(chrome)
        self.assertEqual(chrome["DNT"], "1")
        self.assertEqual(chrome["Sec-GPC"], "1")
        self.assertEqual(keys.index("dnt"), keys.index("sec-ch-ua-platform") + 1)
        self.assertEqual(keys.index("sec-gpc"), keys.index("dnt") + 1)
        self.assertEqual(keys.index("upgrade-insecure-requests"), keys.index("sec-gpc") + 1)
        self.assertEqual(validate_headers(chrome, get_profile("chrome136")), [])

        firefox = build_headers("firefox147", dnt=True, sec_gpc=True)
        fkeys = _lower_keys(firefox)
        self.assertEqual(fkeys.index("dnt"), fkeys.index("accept-encoding") + 1)
        self.assertEqual(fkeys.index("sec-gpc"), fkeys.index("dnt") + 1)
        self.assertEqual(fkeys.index("upgrade-insecure-requests"), fkeys.index("sec-gpc") + 1)
        self.assertEqual(validate_headers(firefox, get_profile("firefox147")), [])

        chrome_cookie = build_headers("chrome136", extra={"Cookie": "a=b"})
        ckeys = _lower_keys(chrome_cookie)
        self.assertEqual(ckeys.index("cookie"), ckeys.index("accept-language") + 1)
        firefox_cookie = build_headers("firefox147", extra={"Cookie": "a=b"})
        fckeys = _lower_keys(firefox_cookie)
        self.assertEqual(fckeys.index("cookie"), fckeys.index("accept-encoding") + 1)
        self.assertEqual(fckeys.index("upgrade-insecure-requests"), fckeys.index("cookie") + 1)

        tor_default = build_headers("tor145")
        self.assertEqual(tor_default["Sec-GPC"], "1")
        tor_off = build_headers("tor145", sec_gpc=False)
        self.assertNotIn("Sec-GPC", tor_off)

    def test_extra_headers_appended_and_override_in_place(self) -> None:
        headers = build_headers(
            "chrome136",
            extra={"X-Custom": "1", "Accept": "text/html"},
        )
        keys = list(headers.keys())
        self.assertEqual(keys[-1], "X-Custom")
        self.assertEqual(headers["Accept"], "text/html")
        self.assertEqual(keys.index("Accept"), CHROME_ORDER.index("accept"))
        self.assertEqual(validate_headers(headers, get_profile("chrome136")), [])

    def test_accept_language_override(self) -> None:
        headers = headers_for("chrome136", accept_language="de-DE,de;q=0.9")
        self.assertEqual(headers["Accept-Language"], "de-DE,de;q=0.9")
        self.assertEqual(_lower_keys(headers), CHROME_ORDER)
        self.assertEqual(validate_headers(headers, get_profile("chrome136")), [])

    def test_header_injection_rejected(self) -> None:
        with self.assertRaises(ValueError):
            build_headers("chrome136", referer="https://example.com/a\r\nX-Evil: 1")
        with self.assertRaises(ValueError):
            build_headers("chrome136", extra={"X-Custom": "a\nb"})
        with self.assertRaises(ValueError):
            build_headers("chrome136", accept_language="en-US\r\nX: y")
        with self.assertRaises(ValueError):
            build_headers("chrome136", extra={"Bad:Name": "1"})

    def test_crawler_headers(self) -> None:
        headers = headers_for(None)
        self.assertEqual(
            list(headers.keys()),
            ["User-Agent", "Accept", "Accept-Language", "Accept-Encoding"],
        )
        self.assertIn("CrawlingKitty", headers["User-Agent"])
        self.assertFalse(any(k.lower().startswith("sec-") for k in headers))
        profile = crawler_profile("MyBot/2.0 (+https://example.com/bot)")
        self.assertIsNone(profile.impersonate)
        self.assertTrue(profile.is_crawler)
        self.assertEqual(validate_profile(profile), [])
        custom = headers_for(None, accept_language="fr-FR,fr;q=0.9")
        self.assertEqual(custom["Accept-Language"], "fr-FR,fr;q=0.9")

    def test_build_headers_accepts_profile_or_target(self) -> None:
        profile = get_profile("firefox147")
        self.assertEqual(build_headers(profile), build_headers("firefox147"))
        self.assertEqual(profile.headers_dict(), build_headers(profile))

    def test_validate_headers_clean_for_all_profiles(self) -> None:
        for target in list_profiles():
            profile = get_profile(target)
            for url, referer in (
                ("https://example.com/b", None),
                ("https://example.com/b", "https://example.com/a"),
                ("https://other.com/b", "https://example.com/a"),
            ):
                with self.subTest(target=target, referer=referer):
                    headers = build_headers(profile, url=url, referer=referer)
                    self.assertEqual(
                        validate_headers(headers, profile, url=url, referer=referer), []
                    )

    def test_validate_headers_catches_problems(self) -> None:
        profile = get_profile("chrome136")
        headers = build_headers(profile)
        reordered = dict(reversed(list(headers.items())))
        self.assertTrue(validate_headers(reordered, profile))

        with_referer = dict(headers)
        with_referer["Referer"] = "https://example.com/a"
        self.assertTrue(
            any("Sec-Fetch-Site is none" in p for p in validate_headers(with_referer, profile))
        )

        wrong_site = build_headers(
            profile, url="https://example.com/b", referer="https://example.com/a"
        )
        wrong_site["Sec-Fetch-Site"] = "cross-site"
        self.assertTrue(
            any(
                "!= expected" in p
                for p in validate_headers(
                    wrong_site,
                    profile,
                    url="https://example.com/b",
                    referer="https://example.com/a",
                )
            )
        )

        full_cross = build_headers(
            profile, url="https://other.com/b", referer="https://example.com/a"
        )
        full_cross["Referer"] = "https://example.com/a"
        self.assertTrue(
            any(
                "strict-origin-when-cross-origin" in p
                for p in validate_headers(
                    full_cross,
                    profile,
                    url="https://other.com/b",
                    referer="https://example.com/a",
                )
            )
        )

        dup = {"User-Agent": "a", "user-agent": "b"}
        self.assertTrue(any("duplicate" in p for p in validate_headers(dup)))

        bad = dict(headers)
        bad["Accept"] = "text/html\r\nX-Evil: 1"
        self.assertTrue(validate_headers(bad, profile))

        safari = build_headers("safari2601")
        safari["sec-ch-ua"] = '"Chromium";v="136"'
        self.assertTrue(
            any("must not include sec-ch-ua" in p for p in validate_headers(safari, get_profile("safari2601")))
        )


class SecFetchSiteTests(unittest.TestCase):
    def test_none_without_referer(self) -> None:
        self.assertEqual(sec_fetch_site("https://example.com/", None), "none")
        self.assertEqual(sec_fetch_site("https://example.com/", ""), "none")

    def test_same_origin(self) -> None:
        self.assertEqual(
            sec_fetch_site("https://example.com/b", "https://example.com/a"), "same-origin"
        )
        self.assertEqual(
            sec_fetch_site("https://example.com:443/b", "https://example.com/a"),
            "same-origin",
        )
        self.assertEqual(
            sec_fetch_site("https://EXAMPLE.com/b", "https://example.com/a"),
            "same-origin",
        )

    def test_different_port_or_scheme_is_not_same_origin(self) -> None:
        self.assertEqual(
            sec_fetch_site("https://example.com:8443/b", "https://example.com/a"),
            "same-site",
        )
        self.assertEqual(
            sec_fetch_site("http://example.com/b", "https://example.com/a"), "same-site"
        )

    def test_same_site(self) -> None:
        self.assertEqual(
            sec_fetch_site("https://blog.example.com/x", "https://www.example.com/y"),
            "same-site",
        )
        self.assertEqual(
            sec_fetch_site("https://a.example.co.uk/x", "https://b.example.co.uk/y"),
            "same-site",
        )

    def test_cross_site(self) -> None:
        self.assertEqual(
            sec_fetch_site("https://other.com/x", "https://example.com/y"), "cross-site"
        )
        self.assertEqual(
            sec_fetch_site("https://a.co.uk/x", "https://b.co.uk/y"), "cross-site"
        )
        self.assertEqual(
            sec_fetch_site("https://example.com/x", "https://example.org/y"), "cross-site"
        )

    def test_ip_addresses(self) -> None:
        self.assertEqual(
            sec_fetch_site("http://127.0.0.1:8080/b", "http://127.0.0.1:8080/a"),
            "same-origin",
        )
        self.assertEqual(
            sec_fetch_site("http://127.0.0.1:8081/b", "http://127.0.0.1:8080/a"),
            "same-site",
        )
        self.assertEqual(
            sec_fetch_site("http://127.0.0.2/b", "http://127.0.0.1/a"), "cross-site"
        )


class RandomizationTests(unittest.TestCase):
    def test_randomize_version_rotates_whole_profile(self) -> None:
        rng = random.Random(7)
        names = set()
        for _ in range(30):
            profile = get_profile("chrome136", randomize="version", rng=rng)
            self.assertEqual(profile.family, "chrome")
            self.assertFalse(profile.mobile)
            self.assertEqual(profile.impersonate, profile.name)
            self.assertIn(profile.name, list_profiles("chrome"))
            self.assertEqual(validate_profile(profile), [])
            names.add(profile.name)
        self.assertGreater(len(names), 1)
        self.assertNotIn("chrome99", names)

    def test_randomize_version_firefox_and_safari(self) -> None:
        rng = random.Random(11)
        ff_names = {
            get_profile("firefox147", randomize="version", rng=rng).name
            for _ in range(20)
        }
        self.assertTrue(ff_names.issubset({"firefox133", "firefox135", "firefox144", "firefox147"}))
        self.assertGreater(len(ff_names), 1)
        safari = get_profile("safari2601", randomize="version", rng=random.Random(3))
        self.assertEqual(safari.family, "safari")
        self.assertFalse(safari.mobile)
        self.assertEqual(validate_profile(safari), [])

    def test_randomize_version_keeps_mobile(self) -> None:
        profile = get_profile("chrome131_android", randomize="version", rng=random.Random(1))
        self.assertEqual(profile.name, "chrome131_android")
        self.assertTrue(profile.mobile)
        self.assertEqual(validate_profile(profile), [])

    def test_randomize_accept_language(self) -> None:
        rng = random.Random(5)
        values = set()
        for _ in range(20):
            profile = get_profile("chrome136", randomize="accept_language", rng=rng)
            self.assertEqual(profile.name, "chrome136")
            self.assertRegex(profile.accept_language, r"^[a-z]{2}-[A-Z]{2},[a-z]{2};q=0\.9$")
            self.assertEqual(dict(profile.headers)["Accept-Language"], profile.accept_language)
            self.assertEqual(validate_profile(profile), [])
            values.add(profile.accept_language)
        self.assertGreater(len(values), 1)

    def test_randomize_accept_language_keeps_family_q_value(self) -> None:
        ff_old = get_profile("firefox133", randomize="accept_language", rng=random.Random(2))
        self.assertRegex(ff_old.accept_language, r";q=0\.5$")
        ff_new = get_profile("firefox147", randomize="accept_language", rng=random.Random(2))
        self.assertRegex(ff_new.accept_language, r";q=0\.9$")
        tor = get_profile("tor145", randomize="accept_language", rng=random.Random(2))
        self.assertEqual(tor.accept_language, "en-US,en;q=0.5")
        self.assertEqual(validate_profile(tor), [])

    def test_randomize_all(self) -> None:
        rng = random.Random(13)
        for _ in range(10):
            profile = get_profile("chrome136", randomize="all", rng=rng)
            self.assertEqual(profile.family, "chrome")
            self.assertEqual(profile.impersonate, profile.name)
            self.assertEqual(validate_profile(profile), [])

    def test_explicit_accept_language_override(self) -> None:
        profile = get_profile("chrome136", accept_language="nl-NL,nl;q=0.9")
        self.assertEqual(profile.accept_language, "nl-NL,nl;q=0.9")
        self.assertEqual(dict(profile.headers)["Accept-Language"], "nl-NL,nl;q=0.9")
        self.assertEqual(validate_profile(profile), [])

    def test_unknown_randomize_mode(self) -> None:
        with self.assertRaises(ValueError):
            get_profile("chrome136", randomize="everything")

    def test_random_profile_families(self) -> None:
        rng = random.Random(17)
        for family in ("chrome", "firefox", "safari", "edge", "tor"):
            for _ in range(10):
                profile = random_profile(family=family, rng=rng)
                self.assertEqual(profile.family, family)
                self.assertFalse(profile.mobile)
                self.assertEqual(profile.impersonate, profile.name)
                self.assertEqual(validate_profile(profile), [])
        with self.assertRaises(ValueError):
            random_profile(family="netscape")

    def test_random_profile_mobile(self) -> None:
        rng = random.Random(19)
        for family in ("chrome", "safari"):
            profile = random_profile(family=family, mobile=True, rng=rng)
            self.assertTrue(profile.mobile)
            self.assertEqual(validate_profile(profile), [])
        with self.assertRaises(ValueError):
            random_profile(family="firefox", mobile=True)

    def test_random_profile_platform(self) -> None:
        rng = random.Random(23)
        for _ in range(10):
            profile = random_profile(family="chrome", platform="Windows", rng=rng)
            self.assertEqual(profile.platform, "Windows")
            self.assertIn("Windows NT 10.0; Win64; x64", profile.user_agent)
            self.assertEqual(validate_profile(profile), [])
        linux = random_profile(family="chrome", platform="Linux", rng=rng)
        self.assertEqual(linux.platform, "Linux")
        self.assertIn("X11; Linux x86_64", linux.user_agent)
        self.assertEqual(validate_profile(linux), [])
        android = random_profile(family="chrome", platform="Android", rng=rng)
        self.assertTrue(android.mobile)
        self.assertEqual(android.platform, "Android")
        self.assertEqual(validate_profile(android), [])
        ios = random_profile(family="safari", platform="iOS", rng=rng)
        self.assertTrue(ios.mobile)
        self.assertEqual(ios.platform, "iOS")
        self.assertEqual(validate_profile(ios), [])
        with self.assertRaises(ValueError):
            random_profile(family="firefox", platform="Windows", rng=rng)

    def test_random_profile_weights_cover_families(self) -> None:
        rng = random.Random(29)
        families = {random_profile(rng=rng).family for _ in range(200)}
        self.assertEqual(families, {"chrome", "safari", "firefox", "edge"})

    def test_random_accept_language_pool(self) -> None:
        rng = random.Random(31)
        for _ in range(100):
            value = random_accept_language("chrome", rng=rng)
            self.assertRegex(value, r"^[a-z]{2}-[A-Z]{2},[a-z]{2};q=0\.9$")
        self.assertRegex(random_accept_language("firefox", rng=rng), r";q=0\.5$")
        self.assertEqual(random_accept_language("tor", rng=rng), "en-US,en;q=0.5")


class PlatformOverrideTests(unittest.TestCase):
    def test_chrome_platform_override(self) -> None:
        windows = get_profile("chrome136", platform="Windows")
        self.assertEqual(windows.platform, "Windows")
        self.assertIn("Windows NT 10.0; Win64; x64", windows.user_agent)
        self.assertEqual(dict(windows.headers)["sec-ch-ua-platform"], '"Windows"')
        self.assertEqual(windows.impersonate, "chrome136")
        self.assertEqual(validate_profile(windows), [])

        linux = get_profile("chrome136", platform="Linux")
        self.assertEqual(linux.platform, "Linux")
        self.assertIn("X11; Linux x86_64", linux.user_agent)
        self.assertEqual(validate_profile(linux), [])

        android = get_profile("chrome136", platform="Android")
        self.assertTrue(android.mobile)
        self.assertEqual(android.platform, "Android")
        self.assertIn("Android 10; K", android.user_agent)
        self.assertIn("Mobile Safari", android.user_agent)
        self.assertEqual(dict(android.headers)["sec-ch-ua-mobile"], "?1")
        self.assertEqual(validate_profile(android), [])

        back = get_profile("chrome131_android", platform="macOS")
        self.assertFalse(back.mobile)
        self.assertNotIn("Mobile", back.user_agent)
        self.assertEqual(dict(back.headers)["sec-ch-ua-mobile"], "?0")
        self.assertEqual(validate_profile(back), [])

    def test_edge_platform_override(self) -> None:
        edge = get_profile("edge101", platform="Linux")
        self.assertEqual(edge.platform, "Linux")
        self.assertIn("X11; Linux x86_64", edge.user_agent)
        self.assertIn("Edg/101.0.1210.47", edge.user_agent)
        self.assertEqual(validate_profile(edge), [])
        with self.assertRaises(ValueError):
            get_profile("edge101", platform="Android")

    def test_platform_override_rejected_for_firefox_and_safari(self) -> None:
        with self.assertRaises(ValueError):
            get_profile("firefox147", platform="Windows")
        with self.assertRaises(ValueError):
            get_profile("safari2601", platform="Windows")
        with self.assertRaises(ValueError):
            get_profile("chrome136", platform="BeOS")


class ValidationTamperTests(unittest.TestCase):
    def _tampered(self, target: str, **changes: object) -> BrowserProfile:
        profile = get_profile(target)
        headers = list(profile.headers)
        for name, value in changes.items():
            lname = name.lower()
            headers = [
                (k, value if k.lower() == lname else v) for k, v in headers
            ]
        return BrowserProfile(
            name=profile.name,
            family=profile.family,
            impersonate=profile.impersonate,
            user_agent=str(changes.get("user_agent", profile.user_agent)),
            platform=str(changes.get("platform", profile.platform)),
            mobile=bool(changes.get("mobile", profile.mobile)),
            browser_version=profile.browser_version,
            accept_language=str(changes.get("accept_language", profile.accept_language)),
            accept_encoding=profile.accept_encoding,
            sec_ch_ua=changes.get("sec_ch_ua", profile.sec_ch_ua),  # type: ignore[arg-type]
            headers=tuple(headers),
            order=profile.order,
            tls_family=profile.tls_family,
            is_crawler=profile.is_crawler,
        )

    def test_ua_version_mismatch(self) -> None:
        profile = get_profile("chrome136")
        headers = tuple(
            (k, v.replace("Chrome/136.0.0.0", "Chrome/140.0.0.0") if k == "User-Agent" else v)
            for k, v in profile.headers
        )
        tampered = BrowserProfile(
            name=profile.name,
            family=profile.family,
            impersonate=profile.impersonate,
            user_agent=profile.user_agent.replace("Chrome/136.0.0.0", "Chrome/140.0.0.0"),
            platform=profile.platform,
            mobile=profile.mobile,
            browser_version=profile.browser_version,
            accept_language=profile.accept_language,
            accept_encoding=profile.accept_encoding,
            sec_ch_ua=profile.sec_ch_ua,
            headers=headers,
            order=profile.order,
            tls_family=profile.tls_family,
        )
        problems = validate_profile(tampered)
        self.assertTrue(any("Chromium version" in p for p in problems), problems)

    def test_platform_mismatch(self) -> None:
        tampered = self._tampered("chrome136", **{"sec-ch-ua-platform": '"Windows"'})
        problems = validate_profile(tampered)
        self.assertTrue(any("sec-ch-ua-platform" in p for p in problems), problems)

    def test_order_swap(self) -> None:
        profile = get_profile("chrome136")
        headers = list(profile.headers)
        headers[0], headers[1] = headers[1], headers[0]
        tampered = BrowserProfile(
            name=profile.name,
            family=profile.family,
            impersonate=profile.impersonate,
            user_agent=profile.user_agent,
            platform=profile.platform,
            mobile=profile.mobile,
            browser_version=profile.browser_version,
            accept_language=profile.accept_language,
            accept_encoding=profile.accept_encoding,
            sec_ch_ua=profile.sec_ch_ua,
            headers=tuple(headers),
            order=profile.order,
            tls_family=profile.tls_family,
        )
        problems = validate_profile(tampered)
        self.assertTrue(any("header order" in p for p in problems), problems)

    def test_safari_with_client_hints(self) -> None:
        profile = get_profile("safari2601")
        headers = profile.headers + (("sec-ch-ua", '"Chromium";v="136"'),)
        tampered = BrowserProfile(
            name=profile.name,
            family=profile.family,
            impersonate=profile.impersonate,
            user_agent=profile.user_agent,
            platform=profile.platform,
            mobile=profile.mobile,
            browser_version=profile.browser_version,
            accept_language=profile.accept_language,
            accept_encoding=profile.accept_encoding,
            sec_ch_ua='"Chromium";v="136"',
            headers=headers,
            order=profile.order,
            tls_family=profile.tls_family,
        )
        problems = validate_profile(tampered)
        self.assertTrue(any("must not send sec-ch-ua" in p for p in problems), problems)

    def test_mobile_hint_mismatch(self) -> None:
        tampered = self._tampered("chrome131_android", **{"sec-ch-ua-mobile": "?0"})
        problems = validate_profile(tampered)
        self.assertTrue(any("sec-ch-ua-mobile" in p for p in problems), problems)

    def test_firefox_rv_mismatch(self) -> None:
        profile = get_profile("firefox147")
        ua = profile.user_agent.replace("rv:147.0", "rv:140.0")
        headers = tuple(
            (k, ua if k == "User-Agent" else v) for k, v in profile.headers
        )
        tampered = BrowserProfile(
            name=profile.name,
            family=profile.family,
            impersonate=profile.impersonate,
            user_agent=ua,
            platform=profile.platform,
            mobile=profile.mobile,
            browser_version=profile.browser_version,
            accept_language=profile.accept_language,
            accept_encoding=profile.accept_encoding,
            sec_ch_ua=profile.sec_ch_ua,
            headers=headers,
            order=profile.order,
            tls_family=profile.tls_family,
        )
        problems = validate_profile(tampered)
        self.assertTrue(any("rv" in p for p in problems), problems)

    def test_crawler_with_client_hints(self) -> None:
        profile = crawler_profile("MyBot/1.0")
        headers = profile.headers + (("sec-ch-ua", '"Chromium";v="136"'),)
        tampered = BrowserProfile(
            name=profile.name,
            family=profile.family,
            impersonate=None,
            user_agent=profile.user_agent,
            platform="",
            mobile=False,
            browser_version="",
            accept_language=profile.accept_language,
            accept_encoding=profile.accept_encoding,
            sec_ch_ua='"Chromium";v="136"',
            headers=headers,
            order=profile.order,
            tls_family="crawler",
            is_crawler=True,
        )
        problems = validate_profile(tampered)
        self.assertTrue(any("must not send sec-ch-ua" in p for p in problems), problems)


@unittest.skipUnless(shutil.which("openssl"), "openssl is required for the local TLS test")
@unittest.skipUnless(AsyncSession is not None, "curl_cffi is required for the local TLS test")
class LiveHeaderOrderTests(unittest.TestCase):
    """End-to-end check of the integration recipe against a local HTTPS server."""

    captured: list[list[tuple[str, str]]] = []

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.mkdtemp(prefix="ck-stealth-")
        cls.cert = os.path.join(cls.tmpdir, "cert.pem")
        cls.key = os.path.join(cls.tmpdir, "key.pem")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                cls.key,
                "-out",
                cls.cert,
                "-days",
                "2",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        captured = cls.captured

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                captured.append(list(self.headers.items()))
                body = gzip.compress(b"hello gzip world")
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.cert, cls.key)
        ctx.set_alpn_protocols(["http/1.1"])
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _fetch(self, profile: BrowserProfile, url: str, referer: str | None) -> tuple[bytes, list[tuple[str, str]]]:
        self.captured.clear()
        headers = build_headers(profile, url=url, referer=referer)

        async def run() -> bytes:
            async with AsyncSession(
                impersonate=profile.impersonate,
                default_headers=False,
                curl_options=curl_options_for(profile),
                verify=False,
            ) as session:
                resp = await session.get(
                    url,
                    headers=headers,
                    accept_encoding=profile.accept_encoding,
                    stream=True,
                )
                chunks = []
                async for chunk in resp.aiter_content():
                    chunks.append(chunk)
                await resp.aclose()
                return b"".join(chunks)

        body = asyncio.run(run())
        self.assertTrue(self.captured, "server did not receive a request")
        return body, self.captured[-1]

    def _assert_order(self, received: list[tuple[str, str]], expected: list[str]) -> None:
        names = [name.lower() for name, _ in received if name.lower() != "host"]
        self.assertEqual(names, expected)

    def test_chrome_headers_arrive_in_browser_order(self) -> None:
        profile = get_profile("chrome136")
        url = f"https://127.0.0.1:{self.port}/b"
        referer = f"https://127.0.0.1:{self.port}/a"
        body, received = self._fetch(profile, url, referer)
        self.assertEqual(body, b"hello gzip world")
        expected = CHROME_ORDER[:]
        expected.insert(expected.index("accept-encoding"), "referer")
        self._assert_order(received, expected)
        lmap = {name.lower(): value for name, value in received}
        self.assertEqual(lmap["referer"], referer)
        self.assertEqual(lmap["sec-fetch-site"], "same-origin")
        self.assertEqual(lmap["sec-fetch-user"], "?1")
        self.assertEqual(lmap["accept-encoding"], profile.accept_encoding)
        self.assertEqual(validate_headers(lmap, profile, url=url, referer=referer), [])

    def test_firefox_headers_arrive_in_browser_order(self) -> None:
        profile = get_profile("firefox147")
        url = f"https://127.0.0.1:{self.port}/b"
        referer = f"https://127.0.0.1:{self.port}/a"
        body, received = self._fetch(profile, url, referer)
        self.assertEqual(body, b"hello gzip world")
        expected = FIREFOX_ORDER[:]
        expected.insert(expected.index("upgrade-insecure-requests"), "referer")
        self._assert_order(received, expected)
        lmap = {name.lower(): value for name, value in received}
        self.assertEqual(lmap["referer"], referer)
        self.assertEqual(lmap["sec-fetch-site"], "same-origin")
        self.assertEqual(lmap["priority"], "u=0, i")
        self.assertEqual(lmap["te"], "trailers")
        self.assertEqual(validate_headers(lmap, profile, url=url, referer=referer), [])

    def test_safari_headers_arrive_in_browser_order(self) -> None:
        profile = get_profile("safari2601")
        url = f"https://127.0.0.1:{self.port}/b"
        referer = f"https://127.0.0.1:{self.port}/a"
        body, received = self._fetch(profile, url, referer)
        self.assertEqual(body, b"hello gzip world")
        expected = SAFARI_ORDER[:]
        expected.insert(expected.index("sec-fetch-site"), "referer")
        self._assert_order(received, expected)
        lmap = {name.lower(): value for name, value in received}
        self.assertEqual(lmap["referer"], referer)
        self.assertEqual(lmap["sec-fetch-site"], "same-origin")
        self.assertNotIn("sec-fetch-user", lmap)
        self.assertEqual(validate_headers(lmap, profile, url=url, referer=referer), [])

    def test_crawler_headers_arrive_in_order(self) -> None:
        profile = crawler_profile("CrawlingKitty/1.0 (+local research crawler)")
        url = f"https://127.0.0.1:{self.port}/b"
        body, received = self._fetch(profile, url, None)
        self.assertEqual(body, b"hello gzip world")
        self._assert_order(
            received,
            ["user-agent", "accept", "accept-language", "accept-encoding"],
        )
        lmap = {name.lower(): value for name, value in received}
        self.assertEqual(lmap["user-agent"], profile.user_agent)
        self.assertFalse(any(name.startswith("sec-") for name in lmap))


if __name__ == "__main__":
    unittest.main()
