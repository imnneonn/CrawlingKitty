"""Unit tests for crawler.stealth_pacing (stdlib unittest only)."""

from __future__ import annotations

import math
import os
import random
import statistics
import sys
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crawler.config import CrawlConfig  # noqa: E402
from crawler.stealth_pacing import (  # noqa: E402
    HostPacer,
    PacingManager,
    PacingPolicy,
    RampController,
    TokenBucket,
    backoff_delay,
    jitter_factor,
)


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, dt: float) -> float:
        self.now += float(dt)
        return self.now


def make_pacer(**policy_kwargs):
    clock = FakeClock()
    policy = PacingPolicy(**policy_kwargs)
    pacer = HostPacer("example.com", policy, rng=random.Random(1234), clock=clock)
    return pacer, clock


class TokenBucketTests(unittest.TestCase):
    def test_burst_then_sustained_rate(self):
        clock = FakeClock()
        bucket = TokenBucket(rate=1.0, capacity=3.0, clock=clock)
        waits = [bucket.reserve() for _ in range(5)]
        for got, want in zip(waits, [0.0, 0.0, 0.0, 1.0, 2.0]):
            self.assertAlmostEqual(got, want, places=9)
        clock.advance(1.0)
        self.assertAlmostEqual(bucket.reserve(), 2.0, places=9)

    def test_idle_refill_capped_at_capacity(self):
        clock = FakeClock()
        bucket = TokenBucket(rate=2.0, capacity=2.0, clock=clock)
        self.assertEqual(bucket.reserve(), 0.0)
        self.assertEqual(bucket.reserve(), 0.0)
        self.assertAlmostEqual(bucket.reserve(), 0.5, places=9)
        bucket.reset()
        clock.advance(100.0)
        self.assertEqual(bucket.reserve(), 0.0)
        self.assertEqual(bucket.reserve(), 0.0)
        self.assertAlmostEqual(bucket.reserve(), 0.5, places=9)

    def test_try_consume_does_not_reserve_when_empty(self):
        clock = FakeClock()
        bucket = TokenBucket(rate=1.0, capacity=1.0, clock=clock)
        self.assertTrue(bucket.try_consume())
        self.assertFalse(bucket.try_consume())
        self.assertAlmostEqual(bucket.peek(), 1.0, places=9)
        clock.advance(0.5)
        self.assertFalse(bucket.try_consume())
        self.assertAlmostEqual(bucket.peek(), 0.5, places=9)
        clock.advance(0.5)
        self.assertTrue(bucket.try_consume())
        self.assertFalse(bucket.try_consume())

    def test_available_credit(self):
        clock = FakeClock()
        bucket = TokenBucket(rate=2.0, capacity=3.0, clock=clock)
        self.assertAlmostEqual(bucket.available(), 3.0, places=9)
        bucket.reserve()
        self.assertAlmostEqual(bucket.available(), 2.0, places=9)
        bucket.reserve()
        self.assertAlmostEqual(bucket.available(), 1.0, places=9)
        clock.advance(10.0)
        self.assertAlmostEqual(bucket.available(), 3.0, places=9)

    def test_set_rate_preserves_existing_reservation(self):
        clock = FakeClock()
        bucket = TokenBucket(rate=1.0, capacity=1.0, clock=clock)
        self.assertEqual(bucket.reserve(), 0.0)
        bucket.set_rate(2.0)
        self.assertAlmostEqual(bucket.peek(), 1.0, places=9)
        clock.advance(1.0)
        self.assertEqual(bucket.reserve(), 0.0)
        self.assertAlmostEqual(bucket.reserve(), 0.5, places=9)

    def test_unlimited_rate(self):
        bucket = TokenBucket(rate=0.0, capacity=2.0)
        self.assertTrue(bucket.unlimited)
        self.assertEqual(bucket.peek(), 0.0)
        self.assertEqual(bucket.reserve(), 0.0)
        self.assertTrue(bucket.try_consume())
        self.assertTrue(math.isinf(bucket.available()))
        self.assertIsNone(bucket.snapshot()["available"])

    def test_hold_until_blocks_and_clears_burst(self):
        clock = FakeClock()
        bucket = TokenBucket(rate=1.0, capacity=3.0, clock=clock)
        bucket.hold_until(5.0)
        self.assertAlmostEqual(bucket.peek(), 5.0, places=9)
        clock.advance(5.0)
        self.assertEqual(bucket.reserve(), 0.0)
        self.assertAlmostEqual(bucket.reserve(), 1.0, places=9)

    def test_reset(self):
        clock = FakeClock()
        bucket = TokenBucket(rate=1.0, capacity=1.0, clock=clock)
        bucket.reserve()
        self.assertAlmostEqual(bucket.peek(), 1.0, places=9)
        bucket.reset()
        self.assertEqual(bucket.peek(), 0.0)

    def test_concurrent_reservations_are_distinct(self):
        bucket = TokenBucket(rate=10.0, capacity=1.0, clock=FakeClock())
        results: list[float] = []
        lock = threading.Lock()

        def worker() -> None:
            wait = bucket.reserve(now=0.0)
            with lock:
                results.append(wait)

        threads = [threading.Thread(target=worker) for _ in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        results.sort()
        for i, wait in enumerate(results):
            self.assertAlmostEqual(wait, i * 0.1, places=9)


class JitterTests(unittest.TestCase):
    def test_none_and_zero(self):
        self.assertEqual(jitter_factor("none", 0.5), 1.0)
        self.assertEqual(jitter_factor("uniform", 0.0), 1.0)
        self.assertEqual(jitter_factor("lognormal", 0.0), 1.0)

    def test_uniform_bounds_and_mean(self):
        rng = random.Random(7)
        samples = [jitter_factor("uniform", 0.25, rng) for _ in range(5000)]
        self.assertTrue(all(0.75 - 1e-9 <= s <= 1.25 + 1e-9 for s in samples))
        self.assertAlmostEqual(statistics.fmean(samples), 1.0, delta=0.02)
        self.assertGreater(statistics.pstdev(samples), 0.1)

    def test_lognormal_median_and_tail(self):
        rng = random.Random(11)
        samples = [jitter_factor("lognormal", 0.4, rng) for _ in range(6000)]
        self.assertTrue(all(0.1 <= s <= 6.0 for s in samples))
        self.assertAlmostEqual(statistics.median(samples), 1.0, delta=0.05)
        self.assertGreater(statistics.fmean(samples), 1.02)
        self.assertGreater(max(samples), 1.6)
        self.assertLess(min(samples), 0.65)

    def test_invalid_mode(self):
        with self.assertRaises(ValueError):
            jitter_factor("cauchy", 0.2)


class BackoffTests(unittest.TestCase):
    def test_none_mode_is_capped_exponential(self):
        self.assertAlmostEqual(backoff_delay(0, base=0.5, cap=30.0, mode="none"), 0.5)
        self.assertAlmostEqual(backoff_delay(1, base=0.5, cap=30.0, mode="none"), 1.0)
        self.assertAlmostEqual(backoff_delay(3, base=0.5, cap=30.0, mode="none"), 4.0)
        self.assertAlmostEqual(backoff_delay(10, base=0.5, cap=30.0, mode="none"), 30.0)
        self.assertAlmostEqual(backoff_delay(1000, base=0.5, cap=30.0, mode="none"), 30.0)

    def test_full_jitter_bounds_and_mean(self):
        rng = random.Random(3)
        samples = [backoff_delay(3, base=0.5, cap=30.0, mode="full", rng=rng) for _ in range(4000)]
        self.assertTrue(all(0.0 <= s <= 4.0 for s in samples))
        self.assertAlmostEqual(statistics.fmean(samples), 2.0, delta=0.1)

    def test_equal_jitter_bounds(self):
        rng = random.Random(5)
        samples = [backoff_delay(2, base=0.5, cap=30.0, mode="equal", rng=rng) for _ in range(2000)]
        self.assertTrue(all(1.0 <= s <= 2.0 for s in samples))
        self.assertAlmostEqual(statistics.fmean(samples), 1.5, delta=0.05)

    def test_decorrelated_jitter(self):
        rng = random.Random(9)
        first = [backoff_delay(0, base=0.5, cap=30.0, mode="decorrelated", rng=rng) for _ in range(1000)]
        self.assertTrue(all(0.5 <= s <= 1.5 for s in first))
        grown = [
            backoff_delay(0, base=0.5, cap=30.0, mode="decorrelated", rng=rng, prev=4.0)
            for _ in range(1000)
        ]
        self.assertTrue(all(0.5 <= s <= 12.0 for s in grown))
        capped = backoff_delay(0, base=0.5, cap=2.0, mode="decorrelated", rng=rng, prev=10.0)
        self.assertLessEqual(capped, 2.0)

    def test_zero_base_and_invalid_mode(self):
        self.assertEqual(backoff_delay(5, base=0.0, cap=30.0, mode="full"), 0.0)
        with self.assertRaises(ValueError):
            backoff_delay(1, mode="quadratic")


class RampTests(unittest.TestCase):
    def test_disabled_ramp(self):
        ramp = RampController(duration=0.0, start_fraction=0.25, clock=FakeClock())
        self.assertEqual(ramp.factor(0.0), 1.0)
        self.assertEqual(ramp.concurrency(8, 0.0), 8)

    def test_linear_lazy_start(self):
        clock = FakeClock(100.0)
        ramp = RampController(duration=10.0, start_fraction=0.25, curve="linear", clock=clock)
        self.assertAlmostEqual(ramp.factor(), 0.25)
        clock.advance(5.0)
        self.assertAlmostEqual(ramp.factor(), 0.625)
        clock.advance(5.0)
        self.assertAlmostEqual(ramp.factor(), 1.0)
        clock.advance(50.0)
        self.assertAlmostEqual(ramp.factor(), 1.0)

    def test_exponential_and_smoothstep(self):
        clock = FakeClock()
        exp_ramp = RampController(duration=10.0, start_fraction=0.25, curve="exponential", clock=clock)
        self.assertAlmostEqual(exp_ramp.factor(0.0), 0.25)
        self.assertAlmostEqual(exp_ramp.factor(5.0), 0.5)
        self.assertAlmostEqual(exp_ramp.factor(10.0), 1.0)
        smooth = RampController(duration=10.0, start_fraction=0.25, curve="smoothstep", clock=clock)
        self.assertAlmostEqual(smooth.factor(0.0), 0.25)
        self.assertAlmostEqual(smooth.factor(5.0), 0.625)
        self.assertAlmostEqual(smooth.factor(10.0), 1.0)

    def test_concurrency_ramp(self):
        clock = FakeClock()
        ramp = RampController(duration=10.0, start_fraction=0.25, curve="linear", clock=clock)
        self.assertEqual(ramp.concurrency(8), 2)
        clock.advance(5.0)
        self.assertEqual(ramp.concurrency(8), 5)
        clock.advance(5.0)
        self.assertEqual(ramp.concurrency(8), 8)
        self.assertEqual(ramp.concurrency(1), 1)

    def test_reset_restarts_ramp(self):
        clock = FakeClock()
        ramp = RampController(duration=10.0, start_fraction=0.25, clock=clock)
        self.assertAlmostEqual(ramp.factor(), 0.25)
        clock.advance(10.0)
        self.assertAlmostEqual(ramp.factor(), 1.0)
        ramp.reset()
        self.assertAlmostEqual(ramp.factor(), 0.25)
        clock.advance(5.0)
        self.assertAlmostEqual(ramp.factor(), 0.625)

    def test_explicit_start_time_and_invalid_curve(self):
        ramp = RampController(duration=10.0, start_fraction=0.5, start_time=20.0, clock=FakeClock())
        self.assertAlmostEqual(ramp.factor(20.0), 0.5)
        self.assertAlmostEqual(ramp.factor(25.0), 0.75)
        with self.assertRaises(ValueError):
            RampController(curve="bounce")


class HostPacerTests(unittest.TestCase):
    def test_interval_floor(self):
        pacer, clock = make_pacer(rate=0.0, min_delay=2.0, jitter=0.0)
        self.assertEqual(pacer.next_delay(), 0.0)
        self.assertAlmostEqual(pacer.next_delay(), 2.0)
        self.assertAlmostEqual(pacer.next_delay(), 4.0)
        self.assertAlmostEqual(pacer.peek_delay(), 6.0)
        self.assertFalse(pacer.ready())
        clock.advance(6.0)
        self.assertTrue(pacer.ready())
        self.assertEqual(pacer.next_delay(), 0.0)
        self.assertAlmostEqual(pacer.peek_delay(), 2.0)

    def test_interval_floor_jitter_never_shorter(self):
        pacer, _ = make_pacer(rate=0.0, min_delay=1.0, jitter=0.5, jitter_mode="uniform")
        waits = [pacer.next_delay(0.0) for _ in range(300)]
        gaps = [b - a for a, b in zip(waits, waits[1:])]
        self.assertTrue(all(g >= 1.0 - 1e-9 for g in gaps))
        self.assertTrue(all(g <= 1.5 + 1e-9 for g in gaps))
        self.assertGreater(statistics.fmean(gaps), 1.0)
        self.assertGreater(statistics.pstdev(gaps), 0.01)

    def test_bucket_rate_and_burst(self):
        pacer, clock = make_pacer(rate=2.0, burst=3.0, jitter=0.0)
        waits = [pacer.next_delay() for _ in range(5)]
        for got, want in zip(waits, [0.0, 0.0, 0.0, 0.5, 1.0]):
            self.assertAlmostEqual(got, want, places=9)
        clock.advance(1.0)
        self.assertAlmostEqual(pacer.peek_delay(), 0.5, places=9)
        self.assertAlmostEqual(pacer.next_delay(), 0.5, places=9)

    def test_uniform_jitter_spreads_departures(self):
        pacer, _ = make_pacer(rate=10.0, burst=1.0, jitter=0.3, jitter_mode="uniform")
        t = 0.0
        departures = []
        for _ in range(3000):
            t += pacer.next_delay(t)
            departures.append(t)
        gaps = [b - a for a, b in zip(departures, departures[1:])]
        self.assertTrue(all(0.07 - 1e-9 <= g <= 0.13 + 1e-9 for g in gaps))
        self.assertAlmostEqual(statistics.fmean(gaps), 0.1, delta=0.004)
        self.assertGreater(statistics.pstdev(gaps), 0.01)

    def test_lognormal_jitter_human_like(self):
        pacer, _ = make_pacer(rate=10.0, burst=1.0, jitter=0.4, jitter_mode="lognormal")
        t = 0.0
        departures = []
        for _ in range(4000):
            t += pacer.next_delay(t)
            departures.append(t)
        gaps = [b - a for a, b in zip(departures, departures[1:])]
        self.assertAlmostEqual(statistics.median(gaps), 0.1, delta=0.005)
        self.assertGreater(statistics.fmean(gaps), 0.105)
        self.assertGreater(max(gaps), 0.16)
        self.assertLess(min(gaps), 0.075)

    def test_peek_does_not_mutate_and_try_acquire(self):
        pacer, _ = make_pacer(rate=1.0, burst=1.0, jitter=0.0)
        self.assertEqual(pacer.peek_delay(0.0), 0.0)
        self.assertEqual(pacer.peek_delay(0.0), 0.0)
        self.assertEqual(pacer.try_acquire(0.0), 0.0)
        self.assertAlmostEqual(pacer.try_acquire(0.0), 1.0, places=9)
        self.assertAlmostEqual(pacer.try_acquire(0.5), 0.5, places=9)
        self.assertEqual(pacer.try_acquire(1.0), 0.0)
        self.assertAlmostEqual(pacer.try_acquire(1.0), 1.0, places=9)

    def test_unlimited_pacer(self):
        pacer, _ = make_pacer(rate=0.0, min_delay=0.0)
        self.assertEqual(pacer.next_delay(0.0), 0.0)
        self.assertEqual(pacer.next_delay(0.0), 0.0)
        self.assertTrue(pacer.ready(0.0))

    def test_adaptive_429_and_recovery(self):
        pacer, _ = make_pacer(
            rate=2.0,
            burst=1.0,
            jitter=0.0,
            adaptive=True,
            throttle_cooldown=1.0,
            decrease_factor=0.5,
            min_rate=0.1,
            increase_fraction=0.05,
            max_cooldown=300.0,
        )
        self.assertEqual(pacer.next_delay(0.0), 0.0)
        self.assertAlmostEqual(pacer.on_response(429, latency=0.2, now=0.0), 1.0)
        self.assertAlmostEqual(pacer.current_rate, 1.0)
        self.assertAlmostEqual(pacer.peek_delay(0.0), 1.0, places=9)
        self.assertAlmostEqual(pacer.on_response(429, now=0.0), 2.0)
        self.assertAlmostEqual(pacer.current_rate, 0.5)
        self.assertAlmostEqual(pacer.peek_delay(0.0), 2.0, places=9)
        for _ in range(40):
            pacer.on_response(200, latency=0.1, now=0.0)
        self.assertAlmostEqual(pacer.current_rate, 2.0)
        self.assertEqual(pacer.consecutive_throttles, 0)

    def test_min_rate_floor(self):
        pacer, _ = make_pacer(rate=1.0, burst=1.0, jitter=0.0, min_rate=0.2, decrease_factor=0.5)
        for _ in range(10):
            pacer.on_response(429, now=0.0)
        self.assertAlmostEqual(pacer.current_rate, 0.2)

    def test_retry_after_and_cap(self):
        pacer, _ = make_pacer(rate=1.0, burst=1.0, jitter=0.0, max_retry_after=60.0)
        self.assertAlmostEqual(pacer.on_response(429, retry_after=7.5, now=0.0), 7.5)
        self.assertAlmostEqual(pacer.peek_delay(0.0), 7.5, places=9)
        pacer2, _ = make_pacer(rate=1.0, burst=1.0, jitter=0.0, max_retry_after=60.0)
        self.assertAlmostEqual(pacer2.on_response(429, retry_after=999.0, now=0.0), 60.0)

    def test_block_status_backoff(self):
        pacer, _ = make_pacer(rate=2.0, burst=1.0, jitter=0.0, block_cooldown=10.0, max_cooldown=25.0)
        self.assertAlmostEqual(pacer.on_response(403, now=0.0), 10.0)
        self.assertAlmostEqual(pacer.current_rate, 1.0)
        self.assertAlmostEqual(pacer.on_response(403, now=0.0), 20.0)
        self.assertAlmostEqual(pacer.on_response(403, now=0.0), 25.0)
        self.assertEqual(pacer.blocks, 3)

    def test_non_adaptive_still_honors_retry_after(self):
        pacer, _ = make_pacer(rate=1.0, burst=1.0, jitter=0.0, adaptive=False, throttle_cooldown=5.0)
        self.assertAlmostEqual(pacer.on_response(429, now=0.0), 0.0)
        self.assertAlmostEqual(pacer.current_rate, 1.0)
        self.assertEqual(pacer.peek_delay(0.0), 0.0)
        self.assertAlmostEqual(pacer.on_response(429, retry_after=3.0, now=0.0), 3.0)
        self.assertAlmostEqual(pacer.peek_delay(0.0), 3.0, places=9)

    def test_5xx_and_network_error_do_not_cut_rate(self):
        pacer, _ = make_pacer(rate=2.0, burst=1.0, jitter=0.0)
        self.assertEqual(pacer.on_response(500, now=0.0), 0.0)
        self.assertEqual(pacer.on_response(None, now=0.0), 0.0)
        self.assertAlmostEqual(pacer.current_rate, 2.0)
        self.assertEqual(pacer.errors, 2)
        self.assertEqual(pacer.peek_delay(0.0), 0.0)

    def test_404_counts_as_healthy(self):
        pacer, _ = make_pacer(rate=2.0, burst=1.0, jitter=0.0, increase_fraction=0.05)
        pacer.on_response(429, now=0.0)
        self.assertAlmostEqual(pacer.current_rate, 1.0)
        pacer.on_response(404, now=0.0)
        self.assertAlmostEqual(pacer.current_rate, 1.1)
        self.assertEqual(pacer.consecutive_throttles, 0)

    def test_pause_and_set_min_delay(self):
        pacer, _ = make_pacer(rate=0.0, min_delay=0.5, jitter=0.0)
        pacer.set_min_delay(2.0)
        pacer.set_min_delay(0.1)
        self.assertEqual(pacer.min_delay, 2.0)
        pacer.pause(3.0, now=0.0)
        self.assertAlmostEqual(pacer.peek_delay(0.0), 3.0)
        self.assertFalse(pacer.ready(2.9))
        self.assertTrue(pacer.ready(3.0))
        self.assertEqual(pacer.next_delay(3.0), 0.0)
        self.assertAlmostEqual(pacer.peek_delay(3.0), 2.0)

    def test_ramp_scales_rate(self):
        clock = FakeClock()
        policy = PacingPolicy(
            rate=4.0,
            burst=1.0,
            jitter=0.0,
            ramp_seconds=10.0,
            ramp_start_fraction=0.25,
            ramp_curve="linear",
        )
        ramp = RampController(
            policy.ramp_seconds, policy.ramp_start_fraction, policy.ramp_curve, clock=clock
        )
        pacer = HostPacer("example.com", policy, ramp=ramp, rng=random.Random(1), clock=clock)
        self.assertEqual(pacer.next_delay(0.0), 0.0)
        self.assertAlmostEqual(pacer.next_delay(0.0), 1.0)
        self.assertEqual(pacer.next_delay(10.0), 0.0)
        self.assertAlmostEqual(pacer.next_delay(10.0), 0.25)

    def test_retry_delay(self):
        pacer, _ = make_pacer(
            rate=1.0,
            burst=1.0,
            jitter=0.0,
            backoff_base=0.5,
            backoff_cap=30.0,
            backoff_mode="none",
            max_retry_after=60.0,
        )
        self.assertAlmostEqual(pacer.retry_delay(0), 0.5)
        self.assertAlmostEqual(pacer.retry_delay(3), 4.0)
        self.assertAlmostEqual(pacer.retry_delay(10), 30.0)
        self.assertAlmostEqual(pacer.retry_delay(0, retry_after=5.0), 5.0)
        self.assertAlmostEqual(pacer.retry_delay(0, retry_after=999.0), 60.0)

    def test_set_target_rate(self):
        pacer, _ = make_pacer(rate=2.0, burst=1.0, jitter=0.0)
        pacer.set_target_rate(4.0, now=0.0)
        self.assertAlmostEqual(pacer.target_rate, 4.0)
        self.assertAlmostEqual(pacer.current_rate, 4.0)
        pacer.set_target_rate(0.0, now=0.0)
        self.assertIsNone(pacer.bucket)
        self.assertEqual(pacer.next_delay(0.0), 0.0)
        pacer.set_target_rate(1.0, now=0.0)
        self.assertIsNotNone(pacer.bucket)
        self.assertEqual(pacer.next_delay(0.0), 0.0)
        self.assertAlmostEqual(pacer.next_delay(0.0), 1.0)

    def test_snapshot(self):
        pacer, _ = make_pacer(rate=2.0, burst=2.0, jitter=0.0, min_delay=0.5)
        pacer.next_delay(0.0)
        pacer.on_response(200, latency=0.25, now=0.0)
        snap = pacer.snapshot(0.0)
        self.assertEqual(snap["host"], "example.com")
        self.assertAlmostEqual(snap["rate"], 2.0)
        self.assertAlmostEqual(snap["current_rate"], 2.0)
        self.assertAlmostEqual(snap["effective_rate"], 2.0)
        self.assertAlmostEqual(snap["min_delay"], 0.5)
        self.assertEqual(snap["requests"], 1)
        self.assertEqual(snap["throttles"], 0)
        self.assertAlmostEqual(snap["latency_ms"], 250.0)
        self.assertIn("next_wait", snap)
        self.assertIn("cooldown", snap)


class PacingManagerTests(unittest.TestCase):
    def test_hosts_are_isolated(self):
        clock = FakeClock()
        mgr = PacingManager(PacingPolicy(rate=1.0, burst=1.0, jitter=0.0), seed=1, clock=clock)
        self.assertEqual(mgr.try_acquire("a.example", 0.0), 0.0)
        self.assertAlmostEqual(mgr.try_acquire("a.example", 0.0), 1.0)
        self.assertEqual(mgr.try_acquire("b.example", 0.0), 0.0)
        self.assertEqual(mgr.hosts(), ["a.example", "b.example"])

    def test_host_key_normalization(self):
        mgr = PacingManager(PacingPolicy(rate=1.0, burst=1.0, jitter=0.0), seed=1, clock=FakeClock())
        self.assertIs(mgr.pacer("Example.COM "), mgr.pacer("example.com"))
        self.assertEqual(mgr.hosts(), ["example.com"])

    def test_seeded_determinism(self):
        def run(seed: int) -> list[float]:
            clock = FakeClock()
            mgr = PacingManager(
                PacingPolicy(rate=5.0, burst=2.0, jitter=0.4, jitter_mode="lognormal"),
                seed=seed,
                clock=clock,
            )
            out = []
            t = 0.0
            for _ in range(50):
                wait = mgr.next_delay("example.com", t)
                out.append(wait)
                t += wait
            return out

        self.assertEqual(run(42), run(42))
        self.assertNotEqual(run(42), run(43))

    def test_from_config_with_crawl_config(self):
        cfg = CrawlConfig(seeds=["https://example.com"], delay=1.5, adaptive=False)
        mgr = PacingManager.from_config(cfg)
        self.assertEqual(mgr.policy.min_delay, 1.5)
        self.assertEqual(mgr.policy.rate, 0.0)
        self.assertFalse(mgr.policy.adaptive)
        self.assertEqual(mgr.policy.jitter, 0.25)
        self.assertEqual(mgr.policy.ramp_seconds, 0.0)

    def test_from_config_reads_optional_pacing_fields(self):
        class Cfg:
            delay = 0.5
            adaptive = True
            pacing_rate = 2.0
            pacing_burst = 3.0
            pacing_jitter = 0.1
            pacing_jitter_mode = "lognormal"
            pacing_ramp_seconds = 30.0
            pacing_ramp_start_fraction = 0.5
            pacing_ramp_curve = "smoothstep"

        policy = PacingPolicy.from_config(Cfg())
        self.assertEqual(policy.rate, 2.0)
        self.assertEqual(policy.burst, 3.0)
        self.assertEqual(policy.min_delay, 0.5)
        self.assertEqual(policy.jitter, 0.1)
        self.assertEqual(policy.jitter_mode, "lognormal")
        self.assertEqual(policy.ramp_seconds, 30.0)
        self.assertEqual(policy.ramp_start_fraction, 0.5)
        self.assertEqual(policy.ramp_curve, "smoothstep")
        overridden = PacingPolicy.from_config(Cfg(), rate=0.0, adaptive=False)
        self.assertEqual(overridden.rate, 0.0)
        self.assertFalse(overridden.adaptive)

    def test_from_config_handles_none_attributes(self):
        class Cfg:
            delay = 0.0
            adaptive = True
            pacing_rate = None
            pacing_jitter = None
            pacing_jitter_mode = None

        policy = PacingPolicy.from_config(Cfg())
        self.assertEqual(policy.rate, 0.0)
        self.assertEqual(policy.jitter, 0.25)
        self.assertEqual(policy.jitter_mode, "uniform")

    def test_concurrency_limit_and_ramp(self):
        clock = FakeClock()
        mgr = PacingManager(
            PacingPolicy(
                rate=4.0,
                burst=1.0,
                jitter=0.0,
                ramp_seconds=10.0,
                ramp_start_fraction=0.25,
            ),
            seed=1,
            clock=clock,
        )
        self.assertEqual(mgr.concurrency_limit(8, 0.0), 2)
        self.assertAlmostEqual(mgr.ramp_factor(0.0), 0.25)
        clock.advance(5.0)
        self.assertEqual(mgr.concurrency_limit(8), 5)
        clock.advance(5.0)
        self.assertEqual(mgr.concurrency_limit(8), 8)
        mgr.reset_ramp()
        self.assertAlmostEqual(mgr.ramp_factor(), 0.25)

    def test_delegation_and_snapshot(self):
        clock = FakeClock()
        mgr = PacingManager(
            PacingPolicy(rate=2.0, burst=1.0, jitter=0.0, min_delay=0.25, backoff_mode="none"),
            seed=1,
            clock=clock,
        )
        self.assertEqual(mgr.next_delay("example.com", 0.0), 0.0)
        self.assertAlmostEqual(mgr.on_response("example.com", 429, 0.1, None, 0.0), 1.0)
        self.assertGreaterEqual(mgr.peek_delay("example.com", 0.0), 1.0)
        self.assertFalse(mgr.ready("example.com", 0.0))
        mgr.set_min_delay("example.com", 2.0)
        mgr.pause("example.com", 5.0, now=0.0)
        self.assertGreaterEqual(mgr.peek_delay("example.com", 0.0), 5.0)
        self.assertAlmostEqual(mgr.retry_delay("example.com", 0), 0.5)
        snap = mgr.snapshot(0.0)
        self.assertIn("example.com", snap)
        self.assertEqual(snap["example.com"]["throttles"], 1)
        self.assertEqual(snap["example.com"]["min_delay"], 2.0)
        self.assertGreaterEqual(snap["example.com"]["cooldown"], 5.0)

    def test_simulated_dispatch_loop(self):
        clock = FakeClock()
        mgr = PacingManager(PacingPolicy(rate=2.0, burst=2.0, jitter=0.0), seed=1, clock=clock)
        departures = []
        t = 0.0
        while len(departures) < 10:
            wait = mgr.try_acquire("example.com", t)
            if wait <= 0.0:
                departures.append(round(t, 6))
            else:
                t += wait
        self.assertEqual(departures, [0.0, 0.0, 0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0])


class PolicyTests(unittest.TestCase):
    def test_defaults_and_clamping(self):
        policy = PacingPolicy(
            rate=-5.0,
            burst=0.0,
            min_delay=-1.0,
            jitter=-0.5,
            decrease_factor=2.0,
            ramp_start_fraction=0.0,
            max_retry_after=-3.0,
        )
        self.assertEqual(policy.rate, 0.0)
        self.assertEqual(policy.burst, 1.0)
        self.assertEqual(policy.min_delay, 0.0)
        self.assertEqual(policy.jitter, 0.0)
        self.assertEqual(policy.decrease_factor, 0.99)
        self.assertEqual(policy.ramp_start_fraction, 0.01)
        self.assertEqual(policy.max_retry_after, 0.0)

    def test_invalid_modes(self):
        with self.assertRaises(ValueError):
            PacingPolicy(jitter_mode="cauchy")
        with self.assertRaises(ValueError):
            PacingPolicy(backoff_mode="linear")
        with self.assertRaises(ValueError):
            PacingPolicy(ramp_curve="bounce")

    def test_min_rate_clamped_to_rate(self):
        policy = PacingPolicy(rate=0.02, min_rate=1.0)
        self.assertEqual(policy.min_rate, 0.02)


if __name__ == "__main__":
    unittest.main()
