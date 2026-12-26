"""Tests for crawler.stealth_proxy_sessions (stdlib unittest only)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import random
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.stealth_proxy_sessions import (  # noqa: E402
    OUTCOME_HOST_BLOCK,
    OUTCOME_HOST_THROTTLE,
    OUTCOME_NEUTRAL,
    OUTCOME_OK,
    OUTCOME_PROXY_AUTH,
    OUTCOME_PROXY_FAILURE,
    STRATEGIES,
    CookieJarStore,
    ProxyEndpoint,
    ProxySessionPool,
    classify_outcome,
    mask_proxy_url,
    normalize_proxy_url,
    parse_proxy,
)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class FakeSession:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.closed = False

    def close(self) -> None:
        self.closed = True


class AsyncFakeSession(FakeSession):
    async def close(self) -> None:
        self.closed = True


def make_pool(proxies, **kwargs):
    clock = kwargs.pop("clock", None) or FakeClock()
    rng = kwargs.pop("rng", None) or random.Random(1234)
    kwargs.setdefault("cooldown_jitter", 0.0)
    kwargs.setdefault("session_factory", FakeSession)
    return ProxySessionPool(proxies, clock=clock, rng=rng, **kwargs), clock


class ProxyParsingTests(unittest.TestCase):
    def test_plain_and_default_scheme(self):
        ep = parse_proxy("127.0.0.1:8080")
        self.assertIsNotNone(ep)
        self.assertEqual(ep.url, "http://127.0.0.1:8080")
        self.assertEqual(ep.key, "http://127.0.0.1:8080")
        self.assertEqual(ep.display, "http://127.0.0.1:8080")
        self.assertEqual(ep.raw, "http://127.0.0.1:8080")
        self.assertIsNone(ep.proxy_auth)
        self.assertFalse(ep.has_auth)
        self.assertEqual((ep.scheme, ep.host, ep.port), ("http", "127.0.0.1", 8080))

    def test_auth_percent_decoding_and_masking(self):
        ep = parse_proxy("http://user:p%40ss%3A1@proxy.example:8080")
        self.assertIsNotNone(ep)
        self.assertEqual(ep.url, "http://proxy.example:8080")
        self.assertEqual(ep.proxy_auth, ("user", "p@ss:1"))
        self.assertTrue(ep.has_auth)
        self.assertTrue(ep.key.startswith("http://proxy.example:8080#"))
        self.assertEqual(ep.display, "http://***@proxy.example:8080")
        self.assertEqual(ep.raw, "http://user:p%40ss%3A1@proxy.example:8080")
        for text in (repr(ep), ep.display, ep.key, str(ep)):
            self.assertNotIn("p@ss", text)
            self.assertNotIn("p%40ss", text)

    def test_unescaped_at_and_colon_in_password(self):
        ep = parse_proxy("http://user:p@ss@host:8080")
        self.assertEqual(ep.proxy_auth, ("user", "p@ss"))
        ep = parse_proxy("http://user:pa:ss@host:8080")
        self.assertEqual(ep.proxy_auth, ("user", "pa:ss"))
        ep = parse_proxy("http://user@host:8080")
        self.assertEqual(ep.proxy_auth, ("user", ""))
        ep = parse_proxy("socks5://u:p@host:1080")
        self.assertEqual(ep.proxy_auth, ("u", "p"))
        self.assertEqual(ep.url, "socks5://host:1080")

    def test_invalid_entries(self):
        for raw in (
            "",
            "   ",
            "# comment",
            "ftp://host:21",
            "http://",
            "http://host:notaport",
            "http://user:pass@host:8080/path",
            "http://host:8080?x=1",
            "http://host:8080#frag",
        ):
            self.assertIsNone(parse_proxy(raw), raw)

    def test_ipv6(self):
        ep = parse_proxy("http://[::1]:8080")
        self.assertIsNotNone(ep)
        self.assertEqual(ep.host, "::1")
        self.assertEqual(ep.url, "http://[::1]:8080")
        self.assertEqual(ep.port, 8080)

    def test_normalize_and_mask(self):
        self.assertEqual(normalize_proxy_url("socks5://u:p@host:1080"), "socks5://u:p@host:1080")
        self.assertEqual(normalize_proxy_url("127.0.0.1:8080"), "http://127.0.0.1:8080")
        self.assertIsNone(normalize_proxy_url("ftp://host:21"))
        self.assertEqual(mask_proxy_url("socks5://u:p@host:1080"), "socks5://***@host:1080")
        self.assertEqual(mask_proxy_url("http://host:8080"), "http://host:8080")
        self.assertEqual(mask_proxy_url("not a proxy"), "")

    def test_key_differs_by_credentials(self):
        a = parse_proxy("http://alice:pw@host:8080")
        b = parse_proxy("http://bob:pw@host:8080")
        c = parse_proxy("http://alice:pw@host:8080")
        self.assertNotEqual(a.key, b.key)
        self.assertEqual(a.key, c.key)
        self.assertEqual(a.url, b.url)

    def test_pool_dedupes_and_skips_invalid(self):
        pool, _ = make_pool(
            ["http://a:1", "http://a:1", "ftp://bad:1", "", "# x", "http://b:2"]
        )
        self.assertEqual(len(pool), 2)
        self.assertTrue(pool)
        self.assertEqual(len(make_pool([])[0]), 0)
        self.assertFalse(make_pool([])[0])

    def test_invalid_strategy(self):
        with self.assertRaises(ValueError):
            ProxySessionPool(["http://a:1"], strategy="nope")
        with self.assertRaises(ValueError):
            ProxySessionPool(["http://a:1"], fallback_strategy="sticky")
        self.assertIn("sticky", STRATEGIES)


class OutcomeClassificationTests(unittest.TestCase):
    def test_status_table(self):
        self.assertEqual(classify_outcome(status=200), OUTCOME_OK)
        self.assertEqual(classify_outcome(status=301), OUTCOME_OK)
        self.assertEqual(classify_outcome(status=404), OUTCOME_NEUTRAL)
        self.assertEqual(classify_outcome(status=410), OUTCOME_NEUTRAL)
        self.assertEqual(classify_outcome(status=500), OUTCOME_NEUTRAL)
        self.assertEqual(classify_outcome(status=502), OUTCOME_NEUTRAL)
        self.assertEqual(classify_outcome(status=429), OUTCOME_HOST_THROTTLE)
        self.assertEqual(classify_outcome(status=503), OUTCOME_HOST_THROTTLE)
        self.assertEqual(classify_outcome(status=403), OUTCOME_PROXY_FAILURE)
        self.assertEqual(classify_outcome(status=403, host="example.com"), OUTCOME_HOST_BLOCK)
        self.assertEqual(classify_outcome(status=407), OUTCOME_PROXY_AUTH)

    def test_error_table(self):
        self.assertEqual(classify_outcome(error="timeout"), OUTCOME_PROXY_FAILURE)
        self.assertEqual(classify_outcome(error="ConnectionError: reset"), OUTCOME_PROXY_FAILURE)
        self.assertEqual(classify_outcome(error="robots_disallowed"), OUTCOME_NEUTRAL)
        self.assertEqual(classify_outcome(error="too_large"), OUTCOME_NEUTRAL)
        self.assertEqual(classify_outcome(error="redirect_loop"), OUTCOME_NEUTRAL)
        self.assertEqual(classify_outcome(error="RequestsError: 407"), OUTCOME_PROXY_AUTH)
        self.assertEqual(classify_outcome(error="proxy_auth_failed"), OUTCOME_PROXY_AUTH)

    def test_ok_flag_and_explicit_outcome(self):
        self.assertEqual(classify_outcome(ok=True), OUTCOME_OK)
        self.assertEqual(classify_outcome(ok=False), OUTCOME_PROXY_FAILURE)
        self.assertEqual(classify_outcome(), OUTCOME_NEUTRAL)
        self.assertEqual(classify_outcome(outcome="host_block"), OUTCOME_HOST_BLOCK)
        with self.assertRaises(ValueError):
            classify_outcome(outcome="bogus")


class StrategyTests(unittest.TestCase):
    def test_round_robin_cycles_and_skips_cooling(self):
        pool, clock = make_pool(
            ["http://a:1", "http://b:2", "http://c:3"],
            strategy="round_robin",
            failure_threshold=2,
            base_cooldown=10,
        )
        self.assertEqual(
            [pool.acquire().key for _ in range(6)],
            ["http://a:1", "http://b:2", "http://c:3", "http://a:1", "http://b:2", "http://c:3"],
        )
        pool.report("http://a:1", error="timeout")
        pool.report("http://a:1", error="timeout")
        self.assertEqual(
            [pool.acquire().key for _ in range(4)],
            ["http://b:2", "http://c:3", "http://b:2", "http://c:3"],
        )
        clock.advance(10)
        seen = {pool.acquire().key for _ in range(3)}
        self.assertIn("http://a:1", seen)

    def test_random_only_healthy(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2", "http://c:3"],
            strategy="random",
            failure_threshold=1,
            base_cooldown=100,
            rng=random.Random(7),
        )
        pool.report("http://a:1", error="timeout")
        seen = {pool.acquire().key for _ in range(60)}
        self.assertEqual(seen, {"http://b:2", "http://c:3"})

    def test_least_used_balances(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2", "http://c:3"], strategy="least_used"
        )
        keys = [pool.acquire().key for _ in range(9)]
        self.assertEqual(keys.count("http://a:1"), 3)
        self.assertEqual(keys.count("http://b:2"), 3)
        self.assertEqual(keys.count("http://c:3"), 3)
        self.assertEqual(keys[:3], ["http://a:1", "http://b:2", "http://c:3"])

    def test_weighted_prefers_healthy(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="weighted",
            failure_threshold=100,
            rng=random.Random(42),
        )
        for _ in range(10):
            pool.report("http://a:1", status=200, latency_ms=50)
            pool.report("http://b:2", error="timeout")
        snap = pool.snapshot()
        self.assertGreater(snap["http://a:1"]["score"], snap["http://b:2"]["score"])
        counts = {"http://a:1": 0, "http://b:2": 0}
        for _ in range(200):
            counts[pool.acquire().key] += 1
        self.assertGreater(counts["http://a:1"], counts["http://b:2"] * 2)

    def test_score_formula(self):
        pool, clock = make_pool(["http://a:1"], failure_threshold=100)
        self.assertAlmostEqual(pool.snapshot()["http://a:1"]["score"], 0.625, places=3)
        for _ in range(10):
            pool.report("http://a:1", status=200, latency_ms=0)
        self.assertAlmostEqual(pool.snapshot()["http://a:1"]["score"], 0.938, places=3)
        for _ in range(10):
            pool.report("http://a:1", error="timeout")
        self.assertLess(pool.snapshot()["http://a:1"]["score"], 0.7)
        pool.report("http://a:1", status=407)
        self.assertEqual(pool.snapshot()["http://a:1"]["score"], 0.0)


class StickyTests(unittest.TestCase):
    def test_same_host_same_proxy(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2", "http://c:3"],
            strategy="sticky",
            fallback_strategy="round_robin",
        )
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        self.assertEqual(pool.acquire("two.test").key, "http://b:2")
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        self.assertEqual(pool.acquire("two.test").key, "http://b:2")
        self.assertEqual(pool.acquire("three.test").key, "http://c:3")
        self.assertEqual(
            pool.host_bindings(),
            {"one.test": "http://a:1", "two.test": "http://b:2", "three.test": "http://c:3"},
        )
        self.assertEqual(pool.host_binding("one.test"), "http://a:1")
        self.assertIsNone(pool.host_binding("missing.test"))

    def test_ttl_expiry_rebinds(self):
        pool, clock = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="sticky",
            fallback_strategy="round_robin",
            sticky_ttl=60,
        )
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        clock.advance(59)
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        clock.advance(2)
        self.assertEqual(pool.acquire("one.test").key, "http://b:2")
        self.assertEqual(pool.host_binding("one.test"), "http://b:2")

    def test_max_requests_rebinds(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="sticky",
            fallback_strategy="round_robin",
            sticky_max_requests=3,
        )
        self.assertEqual([pool.acquire("one.test").key for _ in range(3)], ["http://a:1"] * 3)
        self.assertEqual(pool.acquire("one.test").key, "http://b:2")

    def test_rebinds_when_proxy_cools(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="sticky",
            fallback_strategy="round_robin",
            failure_threshold=1,
            base_cooldown=30,
        )
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        pool.report("http://a:1", error="timeout", host="one.test")
        self.assertIsNone(pool.host_binding("one.test"))
        self.assertEqual(pool.acquire("one.test").key, "http://b:2")
        self.assertEqual(pool.host_binding("one.test"), "http://b:2")

    def test_host_block_rebinds_and_keeps_proxy_for_other_hosts(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="sticky",
            fallback_strategy="round_robin",
            failure_threshold=3,
            host_block_cooldown=15,
        )
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        result = pool.report("http://a:1", status=403, host="one.test")
        self.assertTrue(result.host_blocked)
        self.assertFalse(result.proxy_disabled)
        self.assertIsNone(pool.host_binding("one.test"))
        self.assertEqual(pool.acquire("one.test").key, "http://b:2")
        self.assertEqual(pool.usable_count("one.test"), 1)
        self.assertEqual(pool.usable_count("other.test"), 2)

    def test_rotate_and_clear_host(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2", "http://c:3"],
            strategy="sticky",
            fallback_strategy="round_robin",
        )
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        self.assertEqual(pool.rotate_host("one.test"), "http://a:1")
        self.assertEqual(pool.acquire("one.test").key, "http://b:2")
        self.assertEqual(pool.clear_host("one.test"), "http://b:2")
        self.assertEqual(pool.acquire("one.test").key, "http://c:3")
        self.assertIsNone(pool.rotate_host("missing.test"))

    def test_no_host_uses_fallback_without_binding(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="sticky",
            fallback_strategy="round_robin",
        )
        self.assertEqual([pool.acquire().key for _ in range(3)], ["http://a:1", "http://b:2", "http://a:1"])
        self.assertEqual(pool.host_bindings(), {})

    def test_auth_failure_rebinds(self):
        pool, _ = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="sticky",
            fallback_strategy="round_robin",
        )
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")
        pool.report("http://a:1", status=407, host="one.test")
        self.assertEqual(pool.acquire("one.test").key, "http://b:2")

    def test_all_cooling_returns_least_bad(self):
        pool, clock = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="sticky",
            failure_threshold=1,
            base_cooldown=10,
        )
        pool.report("http://a:1", error="timeout")
        clock.advance(2)
        pool.report("http://b:2", error="timeout")
        endpoint = pool.acquire("one.test")
        self.assertIsNotNone(endpoint)
        self.assertEqual(endpoint.key, "http://a:1")


class HealthTests(unittest.TestCase):
    def test_threshold_and_exponential_cooldown(self):
        pool, clock = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="round_robin",
            failure_threshold=2,
            base_cooldown=10,
            max_cooldown=25,
        )
        first = pool.report("http://a:1", error="timeout")
        self.assertFalse(first.proxy_disabled)
        self.assertEqual(first.cooldown, 0.0)
        second = pool.report("http://a:1", error="timeout")
        self.assertTrue(second.proxy_disabled)
        self.assertEqual(second.cooldown, 10.0)
        self.assertEqual(pool.snapshot()["http://a:1"]["trips"], 1)
        self.assertEqual(pool.acquire().key, "http://b:2")

        clock.advance(10)
        self.assertEqual(pool.acquire().key, "http://a:1")
        self.assertEqual(pool.acquire().key, "http://b:2")
        third = pool.report("http://a:1", error="timeout")
        self.assertEqual(third.cooldown, 20.0)
        self.assertEqual(pool.snapshot()["http://a:1"]["trips"], 2)

        clock.advance(20)
        self.assertEqual(pool.acquire().key, "http://a:1")
        fourth = pool.report("http://a:1", error="timeout")
        self.assertEqual(fourth.cooldown, 25.0)
        self.assertEqual(pool.snapshot()["http://a:1"]["trips"], 3)

        clock.advance(25)
        self.assertEqual(pool.acquire().key, "http://b:2")
        self.assertEqual(pool.acquire().key, "http://a:1")
        ok = pool.report("http://a:1", status=200, latency_ms=100)
        self.assertFalse(ok.proxy_disabled)
        snap = pool.snapshot()["http://a:1"]
        self.assertEqual(snap["trips"], 0)
        self.assertEqual(snap["cooldown"], 0.0)
        self.assertEqual(snap["last_error"], "")

    def test_jitter_within_bounds(self):
        pool, _ = make_pool(
            ["http://a:1"],
            failure_threshold=1,
            base_cooldown=10,
            cooldown_jitter=0.2,
            rng=random.Random(5),
        )
        result = pool.report("http://a:1", error="timeout")
        self.assertGreaterEqual(result.cooldown, 8.0)
        self.assertLessEqual(result.cooldown, 12.0)

    def test_half_open_single_probe_and_release(self):
        pool, clock = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="round_robin",
            failure_threshold=1,
            base_cooldown=10,
        )
        pool.report("http://a:1", error="timeout")
        clock.advance(10)
        self.assertEqual(pool.acquire().key, "http://a:1")
        self.assertEqual(pool.acquire().key, "http://b:2")
        self.assertEqual(pool.usable_count(), 1)
        pool.release("http://a:1")
        self.assertEqual(pool.acquire().key, "http://a:1")

    def test_neutral_resets_streak(self):
        pool, _ = make_pool(["http://a:1"], failure_threshold=3, base_cooldown=10)
        pool.report("http://a:1", error="timeout")
        pool.report("http://a:1", error="timeout")
        neutral = pool.report("http://a:1", status=404)
        self.assertEqual(neutral.outcome, OUTCOME_NEUTRAL)
        self.assertFalse(neutral.proxy_disabled)
        pool.report("http://a:1", error="timeout")
        pool.report("http://a:1", error="timeout")
        self.assertFalse(pool.snapshot()["http://a:1"]["auth_failed"])
        self.assertEqual(pool.snapshot()["http://a:1"]["cooldown"], 0.0)
        third = pool.report("http://a:1", error="timeout")
        self.assertTrue(third.proxy_disabled)

    def test_host_throttle_does_not_penalize_proxy(self):
        pool, clock = make_pool(
            ["http://a:1", "http://b:2"],
            strategy="round_robin",
            failure_threshold=1,
            base_cooldown=10,
        )
        for status in (429, 503):
            result = pool.report("http://a:1", status=status, host="one.test")
            self.assertTrue(result.host_backoff)
            self.assertFalse(result.proxy_disabled)
            self.assertFalse(result.retry_with_other_proxy)
            self.assertEqual(result.cooldown, 0.0)
        snap = pool.snapshot()["http://a:1"]
        self.assertEqual(snap["failures"], 0)
        self.assertEqual(snap["throttled"], 2)
        self.assertEqual(snap["trips"], 0)
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")

    def test_host_block_scoped_to_host(self):
        pool, clock = make_pool(
            ["http://a:1"],
            failure_threshold=1,
            base_cooldown=10,
            host_block_cooldown=15,
        )
        result = pool.report("http://a:1", status=403, host="one.test")
        self.assertEqual(result.outcome, OUTCOME_HOST_BLOCK)
        self.assertTrue(result.host_blocked)
        self.assertFalse(result.proxy_disabled)
        self.assertEqual(result.cooldown, 15.0)
        self.assertTrue(result.host_exhausted)
        self.assertFalse(result.retry_with_other_proxy)
        self.assertEqual(pool.usable_count("one.test"), 0)
        self.assertEqual(pool.usable_count("other.test"), 1)
        self.assertEqual(pool.acquire("other.test").key, "http://a:1")
        clock.advance(15)
        self.assertEqual(pool.usable_count("one.test"), 1)
        self.assertEqual(pool.acquire("one.test").key, "http://a:1")

    def test_403_without_host_is_proxy_failure(self):
        pool, _ = make_pool(["http://a:1"], failure_threshold=1, base_cooldown=10)
        result = pool.report("http://a:1", status=403)
        self.assertEqual(result.outcome, OUTCOME_PROXY_FAILURE)
        self.assertTrue(result.proxy_disabled)
        self.assertEqual(pool.snapshot()["http://a:1"]["trips"], 1)

    def test_407_disables_until_reset(self):
        pool, _ = make_pool(["http://a:1", "http://b:2"])
        result = pool.report("http://a:1", status=407)
        self.assertEqual(result.outcome, OUTCOME_PROXY_AUTH)
        self.assertTrue(result.auth_error)
        self.assertTrue(result.proxy_disabled)
        self.assertTrue(result.retry_with_other_proxy)
        snap = pool.snapshot()["http://a:1"]
        self.assertTrue(snap["auth_failed"])
        self.assertEqual(snap["cooldown"], 0.0)
        self.assertEqual([pool.acquire().key for _ in range(4)], ["http://b:2"] * 4)
        self.assertTrue(pool.reset_proxy("http://a:1"))
        self.assertEqual(pool.usable_count(), 2)
        self.assertFalse(pool.reset_proxy("http://missing:1"))

    def test_all_auth_failed_returns_none(self):
        pool, _ = make_pool(["http://a:1", "http://b:2"])
        pool.report("http://a:1", status=407)
        pool.report("http://b:2", status=407)
        self.assertIsNone(pool.acquire("one.test"))
        self.assertEqual(pool.usable_count(), 0)
        self.assertFalse(pool.has_usable_proxy())

    def test_all_cooling_returns_least_bad(self):
        pool, clock = make_pool(
            ["http://a:1", "http://b:2"],
            failure_threshold=1,
            base_cooldown=10,
        )
        pool.report("http://a:1", error="timeout")
        clock.advance(2)
        pool.report("http://b:2", error="timeout")
        self.assertEqual(pool.acquire().key, "http://a:1")
        self.assertEqual(pool.usable_count(), 0)

    def test_report_unknown_and_by_string(self):
        pool, _ = make_pool(["http://a:1"])
        unknown = pool.report("http://nope:1", ok=True)
        self.assertFalse(unknown.known)
        self.assertFalse(pool.report(None, ok=True).known)
        self.assertTrue(pool.report("http://a:1", ok=True).known)
        self.assertTrue(pool.report("http://a:1#whatever", ok=True).known is False)
        self.assertTrue(pool.report(pool.acquire(), ok=True).known)

    def test_retry_with_other_proxy(self):
        pool, _ = make_pool(["http://a:1", "http://b:2"], failure_threshold=3)
        self.assertTrue(pool.report("http://a:1", error="timeout").retry_with_other_proxy)
        single, _ = make_pool(["http://a:1"], failure_threshold=3)
        self.assertFalse(single.report("http://a:1", error="timeout").retry_with_other_proxy)

    def test_snapshot_and_status_json_safe(self):
        pool, _ = make_pool(
            ["http://user:secret@a:1", "http://b:2"],
            strategy="sticky",
            fallback_strategy="round_robin",
            impersonate=["chrome", "firefox"],
        )
        ep = pool.acquire("one.test")
        pool.report(ep, status=200, latency_ms=12.5, host="one.test")
        pool.cookie_store.set_cookie(ep.key, "sid", "topsecret", "one.test")
        snap = pool.snapshot()
        self.assertIn(ep.key, snap)
        self.assertNotIn("http://user:secret@a:1", snap)
        self.assertEqual(snap[ep.key]["impersonate"], "chrome")
        self.assertEqual(snap[ep.key]["cookies"], 1)
        self.assertEqual(snap["http://b:2"]["impersonate"], "firefox")
        status = pool.status()
        self.assertEqual(status["strategy"], "sticky")
        self.assertEqual(status["sticky_hosts"], {"one.test": ep.key})
        text = json.dumps(status)
        self.assertNotIn("secret", text)
        self.assertNotIn("topsecret", text)


class CookieStoreTests(unittest.TestCase):
    def test_isolation_between_proxies(self):
        store = CookieJarStore()
        store.set_cookie("p1", "sid", "one", "example.com")
        store.set_cookie("p2", "sid", "two", "example.com")
        self.assertEqual(store.cookies_for("p1", "http://example.com/"), {"sid": "one"})
        self.assertEqual(store.cookies_for("p2", "http://example.com/"), {"sid": "two"})
        self.assertEqual(store.cookie_header("p1", "http://example.com/"), "sid=one")
        self.assertEqual(store.cookies_for("p3", "http://example.com/"), {})
        self.assertEqual(store.count("p1"), 1)
        self.assertEqual(store.count("missing"), 0)

    def test_domain_path_secure_scoping(self):
        store = CookieJarStore()
        store.set_cookie("p1", "hostonly", "1", "example.com", "/app")
        store.set_cookie("p1", "shared", "2", ".example.com", "/")
        store.set_cookie("p1", "sec", "3", "example.com", "/", secure=True)
        self.assertEqual(
            store.cookies_for("p1", "http://example.com/app/page"), {"hostonly": "1", "shared": "2"}
        )
        self.assertEqual(store.cookies_for("p1", "http://example.com/other"), {"shared": "2"})
        self.assertEqual(store.cookies_for("p1", "http://sub.example.com/app"), {"shared": "2"})
        self.assertEqual(
            store.cookies_for("p1", "https://example.com/app"), {"hostonly": "1", "shared": "2", "sec": "3"}
        )
        self.assertEqual(store.cookies_for("p1", "http://example.com/application"), {"shared": "2"})

    def test_expiry(self):
        store = CookieJarStore()
        store.set_cookie("p1", "old", "1", "example.com", expires=time.time() - 5)
        store.set_cookie("p1", "fresh", "2", "example.com", expires=time.time() + 100)
        store.set_cookie("p1", "session", "3", "example.com")
        self.assertEqual(
            store.cookies_for("p1", "http://example.com/"), {"fresh": "2", "session": "3"}
        )

    def test_merge_from_curl_cookies_and_mappings(self):
        from curl_cffi.requests import Cookies

        store = CookieJarStore()
        jar = Cookies()
        jar.set("a", "1", domain="example.com", path="/")
        self.assertEqual(store.merge("p1", jar), 1)
        self.assertEqual(store.cookies_for("p1", "http://example.com/"), {"a": "1"})
        self.assertEqual(store.merge("p1", {"b": "2"}, url="http://example.com/x"), 1)
        self.assertEqual(store.merge("p1", [("c", "3")], url="http://example.com/x"), 1)
        self.assertEqual(
            store.cookies_for("p1", "http://example.com/"), {"a": "1", "b": "2", "c": "3"}
        )
        with self.assertRaises(ValueError):
            store.merge("p1", {"d": "4"})
        self.assertEqual(store.merge("p1", None), 0)

    def test_clear_and_snapshot_hides_values(self):
        store = CookieJarStore()
        store.set_cookie("p1", "sid", "topsecret", "example.com")
        store.set_cookie("p2", "tok", "alsosecret", "other.test")
        snap = store.snapshot()
        self.assertEqual(snap["p1"]["count"], 1)
        self.assertEqual(snap["p1"]["names"], ["sid"])
        self.assertEqual(snap["p1"]["domains"], ["example.com"])
        text = json.dumps(snap)
        self.assertNotIn("topsecret", text)
        self.assertNotIn("alsosecret", text)
        store.clear("p1")
        self.assertEqual(store.count("p1"), 0)
        self.assertEqual(store.count("p2"), 1)
        store.clear()
        self.assertEqual(store.snapshot(), {})

    def test_max_cookies_cap_evicts_soonest_expiring(self):
        store = CookieJarStore(max_cookies_per_proxy=3)
        now = time.time()
        store.set_cookie("p1", "s1", "v", "example.com")
        store.set_cookie("p1", "s2", "v", "example.com")
        store.set_cookie("p1", "e1", "v", "example.com", expires=now + 100)
        store.set_cookie("p1", "e2", "v", "example.com", expires=now + 200)
        store.set_cookie("p1", "e3", "v", "example.com", expires=now + 300)
        names = set(store.cookies_for("p1", "http://example.com/"))
        self.assertEqual(len(names), 3)
        self.assertEqual(names, {"s1", "s2", "e3"})

    def test_jar_for_is_stable(self):
        store = CookieJarStore()
        self.assertIs(store.jar_for("p1"), store.jar_for("p1"))
        self.assertIsNot(store.jar_for("p1"), store.jar_for("p2"))


class SessionPoolTests(unittest.TestCase):
    def test_session_per_proxy_and_kwargs(self):
        created = []

        def factory(**kwargs):
            session = FakeSession(**kwargs)
            created.append(session)
            return session

        pool, _ = make_pool(
            ["http://user:pw@a:1", "http://b:2"],
            strategy="round_robin",
            impersonate=["chrome", "firefox"],
            max_clients=5,
            curl_options={1: 2},
            session_factory=factory,
        )
        self.assertEqual(created, [])
        ep1 = pool.acquire("one.test")
        ep2 = pool.acquire("two.test")
        s1 = pool.session_for(ep1)
        self.assertEqual(len(created), 1)
        self.assertIs(pool.session_for(ep1), s1)
        self.assertIs(pool.session_for(ep1.key), s1)
        s2 = pool.session_for(ep2)
        self.assertIsNot(s1, s2)
        self.assertEqual(len(created), 2)
        self.assertEqual(s1.kwargs["proxy"], "http://a:1")
        self.assertEqual(s1.kwargs["proxy_auth"], ("user", "pw"))
        self.assertEqual(s1.kwargs["impersonate"], "chrome")
        self.assertEqual(s1.kwargs["max_clients"], 5)
        self.assertEqual(s1.kwargs["curl_options"], {1: 2})
        self.assertFalse(s1.kwargs["default_headers"])
        self.assertIs(s1.kwargs["cookies"], pool.cookie_store.jar_for(ep1.key))
        self.assertEqual(s2.kwargs["proxy"], "http://b:2")
        self.assertNotIn("proxy_auth", s2.kwargs)
        self.assertEqual(s2.kwargs["impersonate"], "firefox")
        self.assertIs(s2.kwargs["cookies"], pool.cookie_store.jar_for(ep2.key))
        self.assertIsNot(s1.kwargs["cookies"], s2.kwargs["cookies"])
        with self.assertRaises(KeyError):
            pool.session_for("http://missing:1")

    def test_impersonate_single_and_none(self):
        pool, _ = make_pool(["http://a:1", "http://b:2"], impersonate="chrome")
        self.assertEqual(pool.session_for(pool.acquire("a.test")).kwargs["impersonate"], "chrome")
        self.assertEqual(pool.session_for(pool.acquire("b.test")).kwargs["impersonate"], "chrome")
        pool2, _ = make_pool(["http://a:1"], impersonate=None)
        self.assertIsNone(pool2.session_for(pool2.acquire()).kwargs["impersonate"])

    def test_close_async_and_sync_sessions(self):
        pool, _ = make_pool(["http://a:1", "http://b:2"], session_factory=AsyncFakeSession)
        s1 = pool.session_for(pool.acquire("a.test"))
        s2 = pool.session_for(pool.acquire("b.test"))
        asyncio.run(pool.close())
        self.assertTrue(s1.closed)
        self.assertTrue(s2.closed)
        asyncio.run(pool.close())
        with self.assertRaises(RuntimeError):
            pool.session_for("http://a:1")

        pool2, _ = make_pool(["http://a:1"], session_factory=FakeSession)
        s = pool2.session_for(pool2.acquire())
        asyncio.run(pool2.close())
        self.assertTrue(s.closed)

    def test_snapshot_tracks_sessions_and_cookies(self):
        pool, _ = make_pool(["http://a:1"])
        ep = pool.acquire("one.test")
        self.assertFalse(pool.snapshot()[ep.key]["session"])
        pool.session_for(ep)
        pool.cookie_store.set_cookie(ep.key, "sid", "v", "one.test")
        snap = pool.snapshot()[ep.key]
        self.assertTrue(snap["session"])
        self.assertEqual(snap["cookies"], 1)


class EchoTargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path.startswith("/status/"):
            code = int(path.rsplit("/", 1)[1])
            body = b"status"
            self.send_response(code)
            if code == 429:
                self.send_header("Retry-After", "1")
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path.startswith("/set/"):
            value = path.rsplit("/", 1)[1]
            self.send_response(200)
            self.send_header("Set-Cookie", f"sid={value}; Path=/")
        else:
            self.send_response(200)
        payload = json.dumps(
            {
                "path": path,
                "cookie": self.headers.get("Cookie", ""),
                "ua": self.headers.get("User-Agent", ""),
            }
        ).encode()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class AuthProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    expected_auth = ""
    label = "proxy"

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def do_GET(self):  # noqa: N802
        auth = self.headers.get("Proxy-Authorization", "")
        if auth != f"Basic {self.expected_auth}":
            self.send_response(407)
            self.send_header("Proxy-Authenticate", 'Basic realm="test"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.server.seen.append(self.path)
        headers = {}
        if self.headers.get("Cookie"):
            headers["Cookie"] = self.headers["Cookie"]
        if self.headers.get("User-Agent"):
            headers["User-Agent"] = self.headers["User-Agent"]
        try:
            with urlopen(Request(self.path, headers=headers), timeout=5) as resp:
                body = resp.read()
                self.send_response(resp.status)
                for name, value in resp.headers.items():
                    if name.lower() in ("content-type", "set-cookie", "retry-after"):
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except Exception:
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.end_headers()


def start_server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    server.seen = []
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    return server, thread


def stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


class RealProxyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.target, self.target_thread = start_server(EchoTargetHandler)
        self.target_base = f"http://127.0.0.1:{self.target.server_address[1]}"
        self.proxies = []
        self.threads = []

    def tearDown(self):
        for server, thread in self.proxies:
            stop_server(server, thread)
        stop_server(self.target, self.target_thread)

    def add_proxy(self, username="user", password="secret", label="p"):
        handler = type(
            f"AuthProxy_{label}",
            (AuthProxyHandler,),
            {
                "expected_auth": base64.b64encode(f"{username}:{password}".encode()).decode(),
                "label": label,
            },
        )
        server, thread = start_server(handler)
        self.proxies.append((server, thread))
        return f"http://127.0.0.1:{server.server_address[1]}", server

    def test_auth_and_per_proxy_cookie_isolation(self):
        url1, server1 = self.add_proxy(label="p1")
        url2, server2 = self.add_proxy(label="p2")
        pool = ProxySessionPool(
            [f"http://user:secret@{url1.split('://', 1)[1]}", f"http://user:secret@{url2.split('://', 1)[1]}"],
            strategy="round_robin",
            max_clients=4,
        )

        async def run():
            results = []
            try:
                for path in ("/set/one", "/set/two", "/echo", "/echo"):
                    endpoint = pool.acquire("127.0.0.1")
                    self.assertIsNotNone(endpoint)
                    session = pool.session_for(endpoint)
                    resp = await session.get(self.target_base + path, timeout=5)
                    data = json.loads(resp.text)
                    pool.report(endpoint, status=resp.status_code, latency_ms=1.0, host="127.0.0.1")
                    results.append((endpoint.key, data["cookie"]))
                return results, pool.snapshot()
            finally:
                await pool.close()

        results, snap = asyncio.run(run())
        self.assertEqual([cookie for _, cookie in results], ["", "", "sid=one", "sid=two"])
        self.assertNotEqual(results[0][0], results[1][0])
        self.assertEqual(results[0][0], results[2][0])
        self.assertEqual(results[1][0], results[3][0])
        self.assertEqual(len(server1.seen), 2)
        self.assertEqual(len(server2.seen), 2)
        for key in (results[0][0], results[1][0]):
            self.assertEqual(snap[key]["cookies"], 1)
            self.assertEqual(snap[key]["failures"], 0)
            self.assertTrue(snap[key]["session"])

    def test_wrong_proxy_password_407_disables_and_fails_closed(self):
        url, _ = self.add_proxy(username="user", password="secret", label="bad")
        pool = ProxySessionPool(
            [f"http://user:wrong@{url.split('://', 1)[1]}"],
            strategy="sticky",
            max_clients=2,
        )

        async def run():
            endpoint = pool.acquire("127.0.0.1")
            self.assertIsNotNone(endpoint)
            session = pool.session_for(endpoint)
            status = None
            error = None
            try:
                resp = await session.get(self.target_base + "/echo", timeout=5)
                status = resp.status_code
            except Exception as exc:  # noqa: BLE001 - curl_cffi may raise on 407
                error = str(exc)
            report = pool.report(endpoint, status=status, error=error, host="127.0.0.1")
            await pool.close()
            return report

        report = asyncio.run(run())
        self.assertTrue(report.auth_error, report)
        self.assertTrue(report.proxy_disabled)
        self.assertIsNone(pool.acquire("127.0.0.1"))
        self.assertEqual(pool.usable_count(), 0)

    def test_sticky_host_uses_one_proxy_and_rotate_switches(self):
        url1, server1 = self.add_proxy(label="s1")
        url2, server2 = self.add_proxy(label="s2")
        pool = ProxySessionPool(
            [f"http://user:secret@{url1.split('://', 1)[1]}", f"http://user:secret@{url2.split('://', 1)[1]}"],
            strategy="sticky",
            fallback_strategy="round_robin",
            max_clients=2,
        )

        async def fetch(path):
            endpoint = pool.acquire("127.0.0.1")
            session = pool.session_for(endpoint)
            resp = await session.get(self.target_base + path, timeout=5)
            pool.report(endpoint, status=resp.status_code, latency_ms=1.0, host="127.0.0.1")
            return endpoint.key

        async def run():
            try:
                first = await fetch("/echo")
                second = await fetch("/echo")
                pool.rotate_host("127.0.0.1")
                third = await fetch("/echo")
                return first, second, third
            finally:
                await pool.close()

        first, second, third = asyncio.run(run())
        self.assertEqual(first, second)
        self.assertNotEqual(first, third)
        counts = sorted([len(server1.seen), len(server2.seen)])
        self.assertEqual(counts, [1, 2])


if __name__ == "__main__":
    unittest.main()
