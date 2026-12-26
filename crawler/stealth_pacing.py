"""Pacing and traffic shaping for CrawlingKitty (stdlib only).

Per-host layered pacing:

* a GCRA token bucket (sustained ``rate`` + bounded ``burst``),
* a leaky-bucket interval floor (``min_delay``, raised by robots ``Crawl-delay``),
* a cooldown gate (429/503/403 and ``Retry-After``),
* jittered intervals (``uniform`` or heavy-tailed ``lognormal``),
* lazy ramp-up shared across hosts,
* adaptive AIMD rate control and jittered retry backoff.

State is per host; :class:`PacingManager` owns the registry and the shared ramp.
Clock and RNG are injectable so tests are deterministic.
"""

from __future__ import annotations

import math
import random
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

JITTER_MODES = ("none", "uniform", "lognormal")
BACKOFF_MODES = ("full", "equal", "decorrelated", "none")
RAMP_CURVES = ("linear", "exponential", "smoothstep")

Clock = Callable[[], float]


def jitter_factor(
    mode: str = "uniform",
    jitter: float = 0.25,
    rng: random.Random | None = None,
) -> float:
    """Return a multiplicative interval jitter factor with mean/median ~1.

    ``none`` -> 1.0; ``uniform`` -> ``1 + jitter * U(-1, 1)``;
    ``lognormal`` -> ``exp(jitter * N(0, 1))`` (median 1, heavy right tail).
    """
    mode = (mode or "none").lower()
    if mode not in JITTER_MODES:
        raise ValueError(f"unknown jitter mode: {mode!r}")
    jitter = max(0.0, float(jitter))
    if mode == "none" or jitter == 0.0:
        return 1.0
    r = rng if rng is not None else random
    if mode == "uniform":
        return max(0.05, 1.0 + jitter * r.uniform(-1.0, 1.0))
    return min(6.0, max(0.1, math.exp(r.gauss(0.0, jitter))))


def backoff_delay(
    attempt: int,
    base: float = 0.5,
    cap: float = 30.0,
    mode: str = "full",
    rng: random.Random | None = None,
    prev: float | None = None,
) -> float:
    """Capped exponential backoff with jitter.

    ``full`` -> ``U(0, ceiling)``; ``equal`` -> ``ceiling/2 + U(0, ceiling/2)``;
    ``decorrelated`` -> ``min(cap, U(base, max(base, prev) * 3))``;
    ``none`` -> ``ceiling``. ``ceiling = min(cap, base * 2**attempt)``.
    """
    mode = (mode or "full").lower()
    if mode not in BACKOFF_MODES:
        raise ValueError(f"unknown backoff mode: {mode!r}")
    base = max(0.0, float(base))
    cap = max(0.0, float(cap))
    attempt = max(0, int(attempt))
    ceiling = min(cap, base * (2.0 ** min(attempt, 60)))
    if ceiling <= 0.0:
        return 0.0
    if mode == "none":
        return ceiling
    r = rng if rng is not None else random
    if mode == "full":
        return r.uniform(0.0, ceiling)
    if mode == "equal":
        half = ceiling / 2.0
        return half + r.uniform(0.0, half)
    previous = max(base, float(prev) if prev is not None else base)
    return min(cap, r.uniform(base, max(base, previous * 3.0)))


@dataclass
class PacingPolicy:
    """Configuration for one pacing layer (shared by all hosts)."""

    rate: float = 0.0  # sustained requests/sec per host; <= 0 disables the bucket
    burst: float = 2.0  # token bucket capacity (>= 1)
    min_delay: float = 0.0  # interval floor in seconds (robots Crawl-delay)
    jitter: float = 0.25  # uniform fraction or lognormal sigma
    jitter_mode: str = "uniform"  # none | uniform | lognormal
    adaptive: bool = True
    min_rate: float = 0.05
    decrease_factor: float = 0.5
    increase_fraction: float = 0.05
    throttle_cooldown: float = 1.0
    block_cooldown: float = 10.0
    max_cooldown: float = 300.0
    ramp_seconds: float = 0.0
    ramp_start_fraction: float = 0.25
    ramp_curve: str = "linear"  # linear | exponential | smoothstep
    backoff_base: float = 0.5
    backoff_cap: float = 30.0
    backoff_mode: str = "full"  # full | equal | decorrelated | none
    max_retry_after: float = 60.0
    throttle_statuses: tuple[int, ...] = (429, 503)
    block_statuses: tuple[int, ...] = (403,)

    def __post_init__(self) -> None:
        self.rate = max(0.0, float(self.rate))
        self.burst = max(1.0, float(self.burst))
        self.min_delay = max(0.0, float(self.min_delay))
        self.jitter = max(0.0, float(self.jitter))
        self.jitter_mode = (self.jitter_mode or "none").lower()
        if self.jitter_mode not in JITTER_MODES:
            raise ValueError(f"unknown jitter mode: {self.jitter_mode!r}")
        self.adaptive = bool(self.adaptive)
        self.min_rate = max(1e-6, float(self.min_rate))
        if self.rate > 0.0:
            self.min_rate = min(self.min_rate, self.rate)
        self.decrease_factor = min(0.99, max(0.05, float(self.decrease_factor)))
        self.increase_fraction = max(0.0, float(self.increase_fraction))
        self.throttle_cooldown = max(0.0, float(self.throttle_cooldown))
        self.block_cooldown = max(0.0, float(self.block_cooldown))
        self.max_cooldown = max(0.0, float(self.max_cooldown))
        self.ramp_seconds = max(0.0, float(self.ramp_seconds))
        self.ramp_start_fraction = min(1.0, max(0.01, float(self.ramp_start_fraction)))
        self.ramp_curve = (self.ramp_curve or "linear").lower()
        if self.ramp_curve not in RAMP_CURVES:
            raise ValueError(f"unknown ramp curve: {self.ramp_curve!r}")
        self.backoff_base = max(0.0, float(self.backoff_base))
        self.backoff_cap = max(0.0, float(self.backoff_cap))
        self.backoff_mode = (self.backoff_mode or "full").lower()
        if self.backoff_mode not in BACKOFF_MODES:
            raise ValueError(f"unknown backoff mode: {self.backoff_mode!r}")
        self.max_retry_after = max(0.0, float(self.max_retry_after))
        self.throttle_statuses = tuple(int(s) for s in self.throttle_statuses)
        self.block_statuses = tuple(int(s) for s in self.block_statuses)

    @classmethod
    def from_config(cls, config: Any, **overrides: Any) -> "PacingPolicy":
        """Build a policy from a ``CrawlConfig``-like object (duck-typed).

        Reads ``delay`` and ``adaptive`` plus optional ``pacing_*`` attributes;
        missing attributes fall back to defaults so no config change is required.
        """

        def opt(name: str, default: Any) -> Any:
            value = getattr(config, name, default)
            return default if value is None else value

        values: dict[str, Any] = {
            "rate": opt("pacing_rate", 0.0),
            "burst": opt("pacing_burst", 2.0),
            "min_delay": opt("delay", 0.0),
            "jitter": opt("pacing_jitter", 0.25),
            "jitter_mode": opt("pacing_jitter_mode", "uniform"),
            "adaptive": opt("adaptive", True),
            "ramp_seconds": opt("pacing_ramp_seconds", 0.0),
            "ramp_start_fraction": opt("pacing_ramp_start_fraction", 0.25),
            "ramp_curve": opt("pacing_ramp_curve", "linear"),
        }
        values.update(overrides)
        return cls(**values)


class TokenBucket:
    """Lazy token bucket implemented with GCRA virtual scheduling.

    ``rate`` is the sustained refill rate in tokens/second and ``capacity`` the
    maximum burst in tokens. ``reserve``/``try_consume`` advance a virtual
    schedule (``tat = max(departure, tat) + interval``) so concurrent callers
    receive distinct departure slots instead of racing for the same token.
    A ``rate <= 0`` disables the bucket (unlimited).
    """

    def __init__(
        self,
        rate: float,
        capacity: float = 1.0,
        *,
        clock: Clock = time.monotonic,
    ) -> None:
        self._lock = threading.RLock()
        self._clock = clock
        self.rate = 0.0
        self.interval = math.inf
        self.capacity = max(1.0, float(capacity))
        self._tat: float | None = None
        self.set_rate(rate)

    @property
    def unlimited(self) -> bool:
        return self.rate <= 0.0

    def _now(self, now: float | None) -> float:
        return self._clock() if now is None else float(now)

    def set_rate(self, rate: float, now: float | None = None) -> None:
        rate = max(0.0, float(rate))
        with self._lock:
            self.rate = rate
            self.interval = (1.0 / rate) if rate > 0.0 else math.inf

    def _base(self, now: float) -> float:
        return now if self._tat is None else self._tat

    def _peek_locked(self, now: float) -> float:
        if self.rate <= 0.0:
            return 0.0
        tolerance = (self.capacity - 1.0) * self.interval
        return max(0.0, (self._base(now) - tolerance) - now)

    def _advance_locked(self, departure: float, now: float, interval_scale: float) -> None:
        if self.rate <= 0.0:
            return
        base = self._base(now)
        scale = max(0.0, float(interval_scale))
        self._tat = max(departure, base) + scale * self.interval

    def peek(self, now: float | None = None) -> float:
        """Seconds until the next request could depart, without consuming."""
        with self._lock:
            return self._peek_locked(self._now(now))

    def reserve(self, now: float | None = None, interval_scale: float = 1.0) -> float:
        """Reserve the next departure slot; return seconds to wait from *now*."""
        with self._lock:
            t = self._now(now)
            wait = self._peek_locked(t)
            self._advance_locked(t + wait, t, interval_scale)
            return wait

    def try_consume(self, now: float | None = None) -> bool:
        """Consume a slot only if one is available immediately."""
        with self._lock:
            t = self._now(now)
            if self._peek_locked(t) > 0.0:
                return False
            self._advance_locked(t, t, 1.0)
            return True

    def advance(self, departure: float, now: float | None = None, interval_scale: float = 1.0) -> None:
        """Advance the schedule from an externally chosen *departure* time."""
        with self._lock:
            self._advance_locked(float(departure), self._now(now), interval_scale)

    def hold_until(self, until: float, now: float | None = None) -> None:
        """Push the schedule so no burst credit survives a cooldown."""
        with self._lock:
            if self.rate <= 0.0:
                return
            t = self._now(now)
            base = self._base(t)
            tolerance = (self.capacity - 1.0) * self.interval
            self._tat = max(base, float(until) + tolerance)

    def available(self, now: float | None = None) -> float:
        """Token-equivalent credit currently available (``inf`` if unlimited)."""
        with self._lock:
            t = self._now(now)
            if self.rate <= 0.0:
                return math.inf
            base = self._base(t)
            credit = self.capacity - (base - t) / self.interval
            return max(0.0, min(self.capacity, credit))

    def reset(self) -> None:
        with self._lock:
            self._tat = None

    def snapshot(self, now: float | None = None) -> dict[str, float | None]:
        with self._lock:
            t = self._now(now)
            return {
                "rate": round(self.rate, 3),
                "capacity": round(self.capacity, 3),
                "available": None if self.rate <= 0.0 else round(self.available(t), 3),
                "wait": round(self._peek_locked(t), 3),
            }


class RampController:
    """Lazy ramp from ``start_fraction`` to 1.0 over ``duration`` seconds.

    The ramp starts on the first ``factor``/``concurrency``/``start`` call (or at
    ``start_time`` when given), so construction does not start the clock.
    """

    def __init__(
        self,
        duration: float = 0.0,
        start_fraction: float = 0.25,
        curve: str = "linear",
        *,
        start_time: float | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        curve = (curve or "linear").lower()
        if curve not in RAMP_CURVES:
            raise ValueError(f"unknown ramp curve: {curve!r}")
        self.duration = max(0.0, float(duration))
        self.start_fraction = min(1.0, max(0.01, float(start_fraction)))
        self.curve = curve
        self._clock = clock
        self._lock = threading.Lock()
        self._start: float | None = start_time

    def _now(self, now: float | None) -> float:
        return self._clock() if now is None else float(now)

    def start(self, now: float | None = None) -> float:
        with self._lock:
            t = self._now(now)
            if self._start is None:
                self._start = t
            return self._start

    def reset(self, now: float | None = None) -> None:
        with self._lock:
            self._start = None if now is None else float(now)

    def factor(self, now: float | None = None) -> float:
        if self.duration <= 0.0:
            return 1.0
        t = self._now(now)
        with self._lock:
            if self._start is None:
                self._start = t
            progress = min(1.0, max(0.0, (t - self._start) / self.duration))
        if progress >= 1.0:
            return 1.0
        s = self.start_fraction
        if self.curve == "exponential":
            value = s * (1.0 / s) ** progress
        elif self.curve == "smoothstep":
            value = s + (1.0 - s) * (progress * progress * (3.0 - 2.0 * progress))
        else:
            value = s + (1.0 - s) * progress
        return min(1.0, max(s, value))

    def concurrency(self, max_concurrency: int, now: float | None = None) -> int:
        cap = max(1, int(max_concurrency))
        if self.duration <= 0.0:
            return cap
        return max(1, min(cap, int(round(cap * self.factor(now)))))


class HostPacer:
    """Per-host pacing state: bucket + interval floor + cooldown + AIMD."""

    def __init__(
        self,
        host: str,
        policy: PacingPolicy | None = None,
        *,
        ramp: RampController | None = None,
        rng: random.Random | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        self.host = (host or "").strip().lower()
        self.policy = policy or PacingPolicy()
        self.ramp = ramp
        self._rng = rng if rng is not None else random.Random()
        self._clock = clock
        self._lock = threading.RLock()
        self.target_rate = self.policy.rate
        self.current_rate = self.policy.rate
        self.min_delay = self.policy.min_delay
        self.bucket: TokenBucket | None = (
            TokenBucket(self.policy.rate, self.policy.burst, clock=clock)
            if self.policy.rate > 0.0
            else None
        )
        self.next_allowed = 0.0
        self.cooldown_until = 0.0
        self.requests = 0
        self.throttles = 0
        self.blocks = 0
        self.errors = 0
        self.consecutive_throttles = 0
        self.consecutive_blocks = 0
        self.consecutive_errors = 0
        self.latency_ema = 0.0
        self.last_status: int | None = None
        self.last_delay = 0.0
        self.last_departure = 0.0

    def _now(self, now: float | None) -> float:
        return self._clock() if now is None else float(now)

    def _effective_rate(self, now: float) -> float:
        rate = self.current_rate
        if rate <= 0.0:
            return 0.0
        if self.ramp is not None:
            rate *= self.ramp.factor(now)
        return max(1e-6, rate)

    def _jitter(self) -> float:
        return jitter_factor(self.policy.jitter_mode, self.policy.jitter, self._rng)

    def _plan_locked(self, now: float, commit: bool) -> float:
        bucket = self.bucket
        if bucket is not None:
            bucket.set_rate(self._effective_rate(now), now)
        departure = now
        if self.cooldown_until > departure:
            departure = self.cooldown_until
        if self.next_allowed > departure:
            departure = self.next_allowed
        if bucket is not None:
            earliest = now + bucket.peek(now)
            if earliest > departure:
                departure = earliest
        if commit:
            if bucket is not None:
                bucket.advance(departure, now, self._jitter())
            if self.min_delay > 0.0:
                floor = self.min_delay * max(1.0, self._jitter())
                candidate = departure + floor
                if candidate > self.next_allowed:
                    self.next_allowed = candidate
            self.last_delay = max(0.0, departure - now)
            self.last_departure = departure
        return max(0.0, departure - now)

    def peek_delay(self, now: float | None = None) -> float:
        """Seconds until the next request could depart (no state change)."""
        with self._lock:
            return self._plan_locked(self._now(now), False)

    def next_delay(self, now: float | None = None) -> float:
        """Reserve the next departure slot and return the wait from *now*."""
        with self._lock:
            return self._plan_locked(self._now(now), True)

    def try_acquire(self, now: float | None = None) -> float:
        """Atomically claim a slot if ready.

        Returns ``0.0`` when a slot was claimed now, otherwise the remaining
        wait in seconds without mutating state.
        """
        with self._lock:
            t = self._now(now)
            wait = self._plan_locked(t, False)
            if wait > 0.0:
                return wait
            self._plan_locked(t, True)
            return 0.0

    def ready(self, now: float | None = None) -> bool:
        return self.peek_delay(now) <= 0.0

    def _apply_cooldown_locked(self, seconds: float, now: float) -> None:
        seconds = max(0.0, float(seconds))
        if seconds <= 0.0:
            return
        until = now + seconds
        if until > self.cooldown_until:
            self.cooldown_until = until
        if until > self.next_allowed:
            self.next_allowed = until
        if self.bucket is not None:
            self.bucket.set_rate(self._effective_rate(now), now)
            self.bucket.hold_until(until, now)

    def on_response(
        self,
        status: int | None,
        latency: float | None = None,
        retry_after: float | None = None,
        now: float | None = None,
    ) -> float:
        """Feed back one response; returns the cooldown applied in seconds."""
        t = self._now(now)
        p = self.policy
        with self._lock:
            self.requests += 1
            self.last_status = status
            if latency is not None and latency >= 0.0:
                self.latency_ema = (
                    latency if self.latency_ema == 0.0 else 0.8 * self.latency_ema + 0.2 * latency
                )
            if status is None:
                self.errors += 1
                self.consecutive_errors += 1
                return 0.0
            if status in p.throttle_statuses:
                self.throttles += 1
                self.consecutive_throttles += 1
                self.consecutive_blocks = 0
                self.consecutive_errors += 1
                if p.adaptive and self.target_rate > 0.0:
                    self.current_rate = max(p.min_rate, self.current_rate * p.decrease_factor)
                cooldown = 0.0
                if retry_after is not None:
                    cooldown = min(max(0.0, float(retry_after)), p.max_retry_after)
                if p.adaptive:
                    exp_cd = p.throttle_cooldown * (2.0 ** min(10, self.consecutive_throttles - 1))
                    cooldown = max(cooldown, min(p.max_cooldown, exp_cd))
                self._apply_cooldown_locked(cooldown, t)
                return cooldown
            if status in p.block_statuses:
                self.blocks += 1
                self.consecutive_blocks += 1
                self.consecutive_throttles = 0
                self.consecutive_errors += 1
                if p.adaptive and self.target_rate > 0.0:
                    self.current_rate = max(p.min_rate, self.current_rate * p.decrease_factor)
                exp_cd = p.block_cooldown * (2.0 ** min(10, self.consecutive_blocks - 1))
                cooldown = min(p.max_cooldown, exp_cd)
                if retry_after is not None:
                    cooldown = max(cooldown, min(max(0.0, float(retry_after)), p.max_retry_after))
                self._apply_cooldown_locked(cooldown, t)
                return cooldown
            if status >= 500:
                self.errors += 1
                self.consecutive_errors += 1
                return 0.0
            self.consecutive_errors = 0
            self.consecutive_throttles = 0
            self.consecutive_blocks = 0
            if p.adaptive and self.target_rate > 0.0 and self.current_rate < self.target_rate:
                step = self.target_rate * p.increase_fraction
                self.current_rate = min(self.target_rate, self.current_rate + step)
            return 0.0

    def retry_delay(
        self,
        attempt: int,
        retry_after: float | None = None,
        prev: float | None = None,
    ) -> float:
        """Jittered retry backoff, overridden upward by ``Retry-After``."""
        p = self.policy
        with self._lock:
            wait = backoff_delay(
                attempt,
                base=p.backoff_base,
                cap=p.backoff_cap,
                mode=p.backoff_mode,
                rng=self._rng,
                prev=prev,
            )
        if retry_after is not None:
            wait = max(wait, min(max(0.0, float(retry_after)), p.max_retry_after))
        return wait

    def set_min_delay(self, seconds: float) -> None:
        """Raise the interval floor (monotonic; used for robots Crawl-delay)."""
        with self._lock:
            self.min_delay = max(self.min_delay, float(seconds))

    def set_target_rate(self, rate: float, now: float | None = None) -> None:
        rate = max(0.0, float(rate))
        with self._lock:
            t = self._now(now)
            self.target_rate = rate
            self.current_rate = rate
            if rate <= 0.0:
                self.bucket = None
                return
            if self.bucket is None:
                self.bucket = TokenBucket(rate, self.policy.burst, clock=self._clock)
            self.bucket.set_rate(self._effective_rate(t), t)

    def pause(self, seconds: float, now: float | None = None) -> None:
        """Block this host for *seconds* (host-wide cooldown)."""
        with self._lock:
            self._apply_cooldown_locked(seconds, self._now(now))

    def snapshot(self, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            t = self._now(now)
            eff = self._effective_rate(t)
            return {
                "host": self.host,
                "rate": round(self.target_rate, 3),
                "current_rate": round(self.current_rate, 3),
                "effective_rate": round(eff, 3),
                "min_delay": round(self.min_delay, 3),
                "cooldown": round(max(0.0, self.cooldown_until - t), 2),
                "next_wait": round(self._plan_locked(t, False), 3),
                "requests": self.requests,
                "throttles": self.throttles,
                "blocks": self.blocks,
                "errors": self.errors,
                "latency_ms": round(self.latency_ema * 1000.0, 1),
            }


class PacingManager:
    """Registry of :class:`HostPacer` instances plus the shared ramp."""

    def __init__(
        self,
        policy: PacingPolicy | None = None,
        *,
        ramp: RampController | None = None,
        seed: int | None = None,
        clock: Clock = time.monotonic,
    ) -> None:
        self.policy = policy or PacingPolicy()
        self._clock = clock
        self.ramp = (
            ramp
            if ramp is not None
            else RampController(
                self.policy.ramp_seconds,
                self.policy.ramp_start_fraction,
                self.policy.ramp_curve,
                clock=clock,
            )
        )
        self._seed_master = random.Random(seed) if seed is not None else None
        self._lock = threading.RLock()
        self.pacers: dict[str, HostPacer] = {}

    @classmethod
    def from_config(
        cls,
        config: Any,
        *,
        seed: int | None = None,
        clock: Clock = time.monotonic,
        **overrides: Any,
    ) -> "PacingManager":
        policy = PacingPolicy.from_config(config, **overrides)
        return cls(policy, seed=seed, clock=clock)

    @staticmethod
    def _key(host: str) -> str:
        return (host or "").strip().lower()

    def pacer(self, host: str) -> HostPacer:
        key = self._key(host)
        with self._lock:
            pacer = self.pacers.get(key)
            if pacer is None:
                rng = (
                    random.Random(self._seed_master.getrandbits(64))
                    if self._seed_master is not None
                    else random.Random()
                )
                pacer = HostPacer(key, self.policy, ramp=self.ramp, rng=rng, clock=self._clock)
                self.pacers[key] = pacer
            return pacer

    def peek_delay(self, host: str, now: float | None = None) -> float:
        return self.pacer(host).peek_delay(now)

    def next_delay(self, host: str, now: float | None = None) -> float:
        return self.pacer(host).next_delay(now)

    def try_acquire(self, host: str, now: float | None = None) -> float:
        return self.pacer(host).try_acquire(now)

    def ready(self, host: str, now: float | None = None) -> bool:
        return self.pacer(host).ready(now)

    def on_response(
        self,
        host: str,
        status: int | None,
        latency: float | None = None,
        retry_after: float | None = None,
        now: float | None = None,
    ) -> float:
        return self.pacer(host).on_response(status, latency, retry_after, now)

    def retry_delay(
        self,
        host: str,
        attempt: int,
        retry_after: float | None = None,
        prev: float | None = None,
    ) -> float:
        return self.pacer(host).retry_delay(attempt, retry_after, prev)

    def set_min_delay(self, host: str, seconds: float) -> None:
        self.pacer(host).set_min_delay(seconds)

    def set_target_rate(self, host: str, rate: float, now: float | None = None) -> None:
        self.pacer(host).set_target_rate(rate, now)

    def pause(self, host: str, seconds: float, now: float | None = None) -> None:
        self.pacer(host).pause(seconds, now)

    def ramp_factor(self, now: float | None = None) -> float:
        return self.ramp.factor(now)

    def reset_ramp(self, now: float | None = None) -> None:
        self.ramp.reset(now)

    def concurrency_limit(self, max_concurrency: int, now: float | None = None) -> int:
        return self.ramp.concurrency(max_concurrency, now)

    def hosts(self) -> list[str]:
        with self._lock:
            return list(self.pacers)

    def snapshot(self, now: float | None = None) -> dict[str, dict[str, Any]]:
        with self._lock:
            items = list(self.pacers.items())
        return {host: pacer.snapshot(now) for host, pacer in items}
