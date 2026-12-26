"""Crawl configuration and mode presets."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from typing import Any

from .idmode import ID_CASES, ID_PLACEHOLDER, ID_TYPES, build_url, sample_url
from .proxies import normalize_proxy
from .stealth_proxy_sessions import STRATEGIES as PROXY_STRATEGIES, parse_proxy
from .urls import normalize_url


DEFAULT_USER_AGENT = "CrawlingKitty/1.0 (+local research crawler)"

DEFAULT_CONTENT_TYPES = [
    "text/html",
    "application/xhtml+xml",
    "text/plain",
    "application/xml",
    "text/xml",
    "application/json",
    "application/ld+json",
]

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


def _num(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    return value


_SECRET_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
}


def _redact_proxy(proxy: str) -> str:
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(proxy)
    except ValueError:
        return "***"
    if parts.username is None and parts.password is None:
        return proxy
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://***@{host}{port}"


def _auto_defaults() -> dict[str, Any]:
    return {
        "max_pages": 500,
        "max_depth": -1,
        "concurrency": 32,
        "per_host_concurrency": 4,
        "delay": 0.0,
        "adaptive": True,
        "discover_sitemaps": True,
        "same_domain": True,
        "respect_robots": True,
        "dedup_content": True,
        "near_dup": True,
        "max_retries": 2,
        "timeout": 15.0,
    }


def _manual_defaults() -> dict[str, Any]:
    return {
        "max_pages": 200,
        "max_depth": 2,
        "concurrency": 16,
        "per_host_concurrency": 2,
        "delay": 0.0,
        "adaptive": False,
        "discover_sitemaps": False,
        "same_domain": True,
        "respect_robots": True,
        "dedup_content": True,
        "near_dup": False,
        "max_retries": 2,
        "timeout": 15.0,
    }


def _ids_defaults() -> dict[str, Any]:
    return {
        "max_pages": 100,
        "max_depth": 0,
        "concurrency": 16,
        "per_host_concurrency": 4,
        "delay": 0.0,
        "adaptive": True,
        "discover_sitemaps": False,
        "same_domain": True,
        "respect_robots": True,
        "dedup_content": False,
        "near_dup": False,
        "max_retries": 2,
        "timeout": 15.0,
        "id_type": "numeric",
        "id_length": 6,
        "id_count": 100,
        "id_case": "lower",
    }


def defaults_for_mode(mode: str) -> dict[str, Any]:
    if mode == "manual":
        return _manual_defaults()
    if mode == "ids":
        return _ids_defaults()
    return _auto_defaults()


@dataclass
class CrawlConfig:
    """All knobs for one crawl run.

    ``mode`` is ``"auto"`` (seed URL(s) only, the crawler discovers sitemaps,
    scopes itself to the seed hosts and adapts politeness), ``"manual"`` (the
    caller controls every parameter explicitly) or ``"ids"`` (random-ID
    scraping: a URL template with ``{id}`` is filled with generated IDs and
    each response is checked against success/fail string or regex rules).
    """

    seeds: list[str] = field(default_factory=list)
    mode: str = "auto"

    max_pages: int | None = None
    max_depth: int = -1  # -1 means unlimited
    concurrency: int = 32
    per_host_concurrency: int = 4
    delay: float = 0.0
    adaptive: bool = True
    timeout: float = 15.0
    max_retries: int = 2
    max_body_bytes: int = 2 * 1024 * 1024
    max_queue: int = 200_000

    respect_robots: bool = True
    discover_sitemaps: bool = True
    max_sitemaps: int = 50
    max_sitemap_urls: int = 50_000

    same_domain: bool = True
    allowed_domains: list[str] = field(default_factory=list)
    include_patterns: list[str] = field(default_factory=list)
    exclude_patterns: list[str] = field(default_factory=list)

    user_agent: str = DEFAULT_USER_AGENT
    follow_redirects: bool = True
    max_redirects: int = 5
    allowed_content_types: list[str] = field(default_factory=lambda: list(DEFAULT_CONTENT_TYPES))
    respect_nofollow: bool = True
    extract_text: bool = True
    dedup_content: bool = True
    near_dup: bool = False
    store_html: str | None = None

    output: str | None = None
    output_format: str = "jsonl"
    resume: bool = False

    impersonate: str | None = None

    # ID-scraping mode
    url_template: str = ""
    id_type: str = "numeric"
    id_length: int = 6
    id_count: int = 100
    id_case: str = "lower"
    success_string: str = ""
    success_regex: str = ""
    fail_string: str = ""
    fail_regex: str = ""

    # Proxy list (http/https/socks4/socks5, optional user:pass@)
    proxies: list[str] = field(default_factory=list)

    # Stealth: header realism, custom headers/cookies, proxy sessions, pacing
    stealth_randomize: str | None = None  # None | version | accept_language | all
    stealth_accept_language: str | None = None
    stealth_dnt: bool = False
    stealth_sec_gpc: bool = False
    headers: list[str] = field(default_factory=list)
    cookie: str = ""
    cookie_file: str | None = None
    send_referer: bool = True
    proxy_strategy: str = "sticky"
    proxy_sticky_ttl: float = 600.0
    proxy_sticky_max_requests: int = 50
    proxy_failure_threshold: int = 3
    proxy_cooldown: float = 30.0
    proxy_max_cooldown: float = 600.0
    pacing_rate: float = 0.0
    pacing_burst: float = 2.0
    pacing_jitter: float = 0.25
    pacing_jitter_mode: str = "uniform"
    pacing_ramp_seconds: float = 0.0
    pacing_ramp_start_fraction: float = 0.25
    pacing_ramp_curve: str = "linear"
    max_rpm: float = 0.0
    max_rpm_host: float = 0.0
    host_rules: list[str] = field(default_factory=list)

    # Detection / resilience
    detect_blocks: bool = True
    soft_404: bool = True
    session_realism: bool = True
    conditional_requests: bool = True
    session_max_uses: int = 50
    rotate_on_block: bool = True
    warmup: bool = False

    # Structured extraction
    extract: list[str] = field(default_factory=list)
    extract_file: str | None = None
    jsonld: bool = True

    # URL filters / crawler traps
    max_url_length: int = 2048
    max_path_segments: int = 20
    max_query_params: int = 50
    trap_filter: bool = True
    filter_similar: bool = False
    filter_similar_threshold: int = 10
    ignore_query_params: bool = False

    # Budgets
    max_duration: float = 0.0
    max_pages_per_domain: int = 0
    stale_pages: int = 0
    max_bytes: int = 0
    max_errors: int = 0

    # Frontier strategy, sitemaps and robots hardening
    strategy: str = "bfs"
    sitemap_only: bool = False
    sitemap_since: str | None = None
    sitemap_priority: bool = True
    robots_403_allow: bool = False
    max_crawl_delay: float = 0.0
    robots_agents: list[str] = field(default_factory=list)

    # JS endpoint extraction / assets
    js_crawl: bool = False
    js_max_bytes: int = 512 * 1024
    assets: bool = False

    # ID-scraping mode extras
    id_match_errors: bool = False

    # Cache, checkpoint state, WARC/CDX, rejected log, report
    cache_dir: str | None = None
    cache_ttl: float = 3600.0
    state_file: str | None = None
    checkpoint_interval: float = 5.0
    recheck: bool = False
    warc: str | None = None
    cdx: str | None = None
    warc_max_size: int = 0
    rejected_log: str | None = None
    report: str | None = None

    # Optional JS rendering via a local headless Chrome/Chromium
    render: str = "never"  # never | auto | always
    render_budget_ms: int = 5000
    render_timeout: float = 15.0
    chrome_path: str | None = None
    render_block_images: bool = True

    # Output mode
    output_mode: str = "overwrite"  # overwrite | append | create
    fields: list[str] = field(default_factory=list)

    # Main-content extraction, Markdown and feeds
    main_content: bool = False
    markdown: bool = False
    feeds: bool = False

    # Content filters (applied after parsing)
    lang_filter: list[str] = field(default_factory=list)
    content_include: str = ""
    content_exclude: str = ""
    min_words: int = 0
    max_words: int = 0

    # Private-network guard (SSRF): auto-allowed when a seed is private
    allow_private: bool = False
    block_private: bool = False

    # Screenshots via headless Chrome
    screenshots: str | None = None
    screenshot_width: int = 1280
    screenshot_height: int = 900
    screenshot_format: str = "png"  # png | jpeg

    # Link graph export (JSONL edges) and HTML report
    edges: str | None = None
    report_html: str | None = None

    # Retry / backoff tuning
    retry_status: list[int] = field(default_factory=lambda: [408, 425, 429, 500, 502, 503, 504, 522, 524])
    backoff_base: float = 0.5
    backoff_cap: float = 30.0
    backoff_mode: str = "full"  # full | equal | decorrelated | none
    max_retry_after: float = 60.0
    connect_timeout: float = 5.0

    def __post_init__(self) -> None:
        self._auto_private = False
        for f in fields(self):
            if f.type != "bool":
                continue
            value = getattr(self, f.name)
            if isinstance(value, str):
                low = value.strip().lower()
                if low in ("1", "true", "yes", "on"):
                    setattr(self, f.name, True)
                elif low in ("0", "false", "no", "off", ""):
                    setattr(self, f.name, False)
            elif isinstance(value, int) and not isinstance(value, bool):
                setattr(self, f.name, bool(value))
        if isinstance(self.seeds, str):
            self.seeds = [s for s in self.seeds.replace(",", "\n").splitlines() if s.strip()]
        if isinstance(self.proxies, str):
            self.proxies = [s for s in self.proxies.replace(",", "\n").splitlines() if s.strip()]
        if isinstance(self.headers, str):
            self.headers = [s.strip() for s in self.headers.splitlines() if s.strip()]
        if isinstance(self.allowed_domains, str):
            self.allowed_domains = [s for s in self.allowed_domains.replace(",", "\n").splitlines() if s.strip()]
        if isinstance(self.include_patterns, str):
            self.include_patterns = [s for s in self.include_patterns.splitlines() if s.strip()]
        if isinstance(self.exclude_patterns, str):
            self.exclude_patterns = [s for s in self.exclude_patterns.splitlines() if s.strip()]
        if isinstance(self.allowed_content_types, str):
            self.allowed_content_types = [s.strip() for s in self.allowed_content_types.split(",") if s.strip()]
        if isinstance(self.extract, str):
            self.extract = [s.strip() for s in self.extract.splitlines() if s.strip()]
        if isinstance(self.robots_agents, str):
            self.robots_agents = [s.strip() for s in self.robots_agents.splitlines() if s.strip()]
        if isinstance(self.host_rules, str):
            self.host_rules = [s.strip() for s in self.host_rules.splitlines() if s.strip()]
        if isinstance(self.fields, str):
            self.fields = [s.strip() for s in self.fields.split(",") if s.strip()]
        self.mode = str(self.mode or "auto").lower()
        if self.mode not in ("auto", "manual", "ids"):
            raise ValueError(f"unknown mode: {self.mode!r}")
        self.seeds = [
            (text if "://" in text else "https://" + text)
            for text in (str(s).strip() for s in (self.seeds or []) if s is not None)
            if text
        ]
        self.allowed_domains = [str(d).strip().lower() for d in (self.allowed_domains or []) if d and str(d).strip()]
        self.include_patterns = [str(p) for p in (self.include_patterns or []) if p]
        self.exclude_patterns = [str(p) for p in (self.exclude_patterns or []) if p]
        self.allowed_content_types = [str(c).strip().lower() for c in (self.allowed_content_types or []) if c and str(c).strip()]
        if not self.allowed_content_types:
            self.allowed_content_types = list(DEFAULT_CONTENT_TYPES)
        if self.max_pages is None:
            self.max_pages = int(_num(self.id_count, 100)) if self.mode == "ids" else 500
        self.max_pages = max(1, int(self.max_pages))
        self.concurrency = max(1, int(_num(self.concurrency, 32)))
        self.per_host_concurrency = max(1, int(_num(self.per_host_concurrency, 4)))
        self.delay = max(0.0, float(_num(self.delay, 0.0)))
        self.timeout = max(0.5, float(_num(self.timeout, 15.0)))
        self.max_retries = max(0, int(_num(self.max_retries, 2)))
        self.max_body_bytes = max(1024, int(_num(self.max_body_bytes, 2 * 1024 * 1024)))
        self.max_redirects = max(0, int(_num(self.max_redirects, 0)))
        self.max_sitemaps = max(1, int(_num(self.max_sitemaps, 50)))
        self.max_sitemap_urls = max(1, int(_num(self.max_sitemap_urls, 50_000)))
        self.max_queue = max(100, int(_num(self.max_queue, 200_000)))
        self.output_format = str(self.output_format or "jsonl").lower()
        if self.output_format not in ("jsonl", "json", "csv"):
            raise ValueError(f"unknown output format: {self.output_format!r}")

        self.url_template = (self.url_template or "").strip()
        self.id_type = str(self.id_type or "numeric").lower()
        if self.id_type not in ID_TYPES:
            raise ValueError(f"unknown id type: {self.id_type!r}")
        self.id_case = str(self.id_case or "lower").lower()
        if self.id_case not in ID_CASES:
            raise ValueError(f"unknown id case: {self.id_case!r}")
        self.id_length = max(1, int(_num(self.id_length, 6)))
        self.id_count = max(1, int(_num(self.id_count, 100)))
        self.success_string = self.success_string or ""
        self.success_regex = self.success_regex or ""
        self.fail_string = self.fail_string or ""
        self.fail_regex = self.fail_regex or ""

        cleaned_proxies: list[str] = []
        for raw in self.proxies or []:
            if not raw or not str(raw).strip() or str(raw).strip().startswith("#"):
                continue
            norm = normalize_proxy(str(raw))
            if norm is None or parse_proxy(norm) is None:
                raise ValueError(f"invalid proxy: {_redact_proxy(str(raw))!r}")
            if norm not in cleaned_proxies:
                cleaned_proxies.append(norm)
        self.proxies = cleaned_proxies

        if self.stealth_randomize in ("", "none", "None"):
            self.stealth_randomize = None
        if self.stealth_randomize is not None and self.stealth_randomize not in ("version", "accept_language", "all"):
            raise ValueError(f"unknown stealth_randomize: {self.stealth_randomize!r}")
        self.stealth_accept_language = (self.stealth_accept_language or "").strip() or None
        if self.stealth_accept_language:
            if "\r" in self.stealth_accept_language or "\n" in self.stealth_accept_language:
                raise ValueError("stealth_accept_language must not contain CR/LF")
            try:
                self.stealth_accept_language.encode("ascii")
            except UnicodeEncodeError as exc:
                raise ValueError("stealth_accept_language must be ASCII") from exc

        cleaned_headers: list[str] = []
        for raw in self.headers or []:
            text = str(raw).strip()
            if not text:
                continue
            if "\r" in text or "\n" in text or ":" not in text:
                raise ValueError(f"invalid header (expected 'Name: Value' without CR/LF): {raw!r}")
            name, value = text.split(":", 1)
            name = name.strip()
            if not _HEADER_NAME_RE.match(name):
                raise ValueError(f"invalid header name: {name!r}")
            value = value.strip()
            try:
                name.encode("ascii")
                value.encode("ascii")
            except UnicodeEncodeError as exc:
                raise ValueError(f"header must be ASCII: {raw!r}") from exc
            cleaned_headers.append(f"{name}: {value}")
        self.headers = cleaned_headers
        self.user_agent = str(self.user_agent or DEFAULT_USER_AGENT).strip()
        if "\r" in self.user_agent or "\n" in self.user_agent:
            raise ValueError("user_agent must not contain CR/LF")
        try:
            self.user_agent.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("user_agent must be ASCII") from exc
        self.cookie = (self.cookie or "").strip()
        if "\r" in self.cookie or "\n" in self.cookie:
            raise ValueError("cookie must not contain CR/LF")
        try:
            self.cookie.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("cookie must be ASCII") from exc
        self.cookie_file = (self.cookie_file or "").strip() or None

        self.proxy_strategy = str(self.proxy_strategy or "sticky").lower()
        if self.proxy_strategy not in PROXY_STRATEGIES:
            raise ValueError(f"unknown proxy strategy: {self.proxy_strategy!r}")
        self.proxy_sticky_ttl = max(0.0, float(_num(self.proxy_sticky_ttl, 600.0)))
        self.proxy_sticky_max_requests = max(1, int(_num(self.proxy_sticky_max_requests, 50)))
        self.proxy_failure_threshold = max(1, int(_num(self.proxy_failure_threshold, 3)))
        self.proxy_cooldown = max(0.0, float(_num(self.proxy_cooldown, 30.0)))
        self.proxy_max_cooldown = max(self.proxy_cooldown, float(_num(self.proxy_max_cooldown, 600.0)))

        self.pacing_rate = max(0.0, float(_num(self.pacing_rate, 0.0)))
        self.pacing_burst = max(1.0, float(_num(self.pacing_burst, 2.0)))
        self.pacing_jitter = max(0.0, float(_num(self.pacing_jitter, 0.25)))
        self.pacing_jitter_mode = str(self.pacing_jitter_mode or "uniform").lower()
        if self.pacing_jitter_mode not in ("none", "uniform", "lognormal"):
            raise ValueError(f"unknown pacing_jitter_mode: {self.pacing_jitter_mode!r}")
        self.pacing_ramp_seconds = max(0.0, float(_num(self.pacing_ramp_seconds, 0.0)))
        self.pacing_ramp_start_fraction = min(1.0, max(0.0, float(_num(self.pacing_ramp_start_fraction, 0.25))))
        self.pacing_ramp_curve = str(self.pacing_ramp_curve or "linear").lower()
        if self.pacing_ramp_curve not in ("linear", "exponential", "smoothstep"):
            raise ValueError(f"unknown pacing_ramp_curve: {self.pacing_ramp_curve!r}")
        self.max_rpm = max(0.0, float(_num(self.max_rpm, 0.0)))
        self.max_rpm_host = max(0.0, float(_num(self.max_rpm_host, 0.0)))
        cleaned_rules: list[str] = []
        for raw in self.host_rules or []:
            text = str(raw).strip()
            if not text:
                continue
            parts = text.rsplit(":", 2)
            if len(parts) != 3:
                raise ValueError(f"invalid host rule (expected pattern:delay:parallelism): {raw!r}")
            pattern, delay_s, limit_s = parts
            try:
                delay_v = float(delay_s)
                limit_v = int(limit_s)
            except ValueError as exc:
                raise ValueError(f"invalid host rule numbers: {raw!r}") from exc
            if not pattern or delay_v < 0 or limit_v < 1:
                raise ValueError(f"invalid host rule: {raw!r}")
            cleaned_rules.append(f"{pattern}:{delay_v}:{limit_v}")
        self.host_rules = cleaned_rules

        self.session_max_uses = max(1, int(_num(self.session_max_uses, 50)))
        self.extract = [str(s).strip() for s in (self.extract or []) if str(s).strip()]
        self.extract_file = (self.extract_file or "").strip() or None

        self.max_url_length = max(0, int(_num(self.max_url_length, 2048)))
        self.max_path_segments = max(0, int(_num(self.max_path_segments, 20)))
        self.max_query_params = max(0, int(_num(self.max_query_params, 50)))
        self.filter_similar_threshold = max(2, int(_num(self.filter_similar_threshold, 10)))

        self.max_duration = max(0.0, float(_num(self.max_duration, 0.0)))
        self.max_pages_per_domain = max(0, int(_num(self.max_pages_per_domain, 0)))
        self.stale_pages = max(0, int(_num(self.stale_pages, 0)))
        self.max_bytes = max(0, int(_num(self.max_bytes, 0)))
        self.max_errors = max(0, int(_num(self.max_errors, 0)))

        self.strategy = str(self.strategy or "bfs").lower()
        if self.strategy not in ("bfs", "dfs", "priority"):
            raise ValueError(f"unknown strategy: {self.strategy!r}")
        self.sitemap_since = (self.sitemap_since or "").strip() or None
        self.max_crawl_delay = max(0.0, float(_num(self.max_crawl_delay, 0.0)))
        self.robots_agents = [str(a).strip() for a in (self.robots_agents or []) if str(a).strip()]

        self.js_max_bytes = max(1024, int(_num(self.js_max_bytes, 512 * 1024)))

        self.cache_dir = (self.cache_dir or "").strip() or None
        self.cache_ttl = max(0.0, float(_num(self.cache_ttl, 3600.0)))
        self.state_file = (self.state_file or "").strip() or None
        self.checkpoint_interval = max(0.1, float(_num(self.checkpoint_interval, 5.0)))
        self.warc = (self.warc or "").strip() or None
        self.cdx = (self.cdx or "").strip() or None
        self.warc_max_size = max(0, int(_num(self.warc_max_size, 0)))
        self.rejected_log = (self.rejected_log or "").strip() or None
        self.report = (self.report or "").strip() or None

        self.render = str(self.render or "never").lower()
        if self.render not in ("never", "auto", "always"):
            raise ValueError(f"unknown render mode: {self.render!r}")
        self.render_budget_ms = max(100, int(_num(self.render_budget_ms, 5000)))
        self.render_timeout = max(0.5, float(_num(self.render_timeout, 15.0)))
        self.chrome_path = (self.chrome_path or "").strip() or None

        self.output_mode = str(self.output_mode or "overwrite").lower()
        if self.output_mode not in ("overwrite", "append", "create"):
            raise ValueError(f"unknown output mode: {self.output_mode!r}")
        if self.resume and self.output_mode == "overwrite":
            self.output_mode = "append"
        self.fields = [str(f).strip() for f in (self.fields or []) if str(f).strip()]

        if self.markdown:
            self.main_content = True
        if isinstance(self.lang_filter, str):
            self.lang_filter = [s for s in self.lang_filter.replace(",", "\n").splitlines() if s.strip()]
        self.lang_filter = [str(lang).strip().lower() for lang in (self.lang_filter or []) if str(lang).strip()]
        self.content_include = (self.content_include or "").strip()
        self.content_exclude = (self.content_exclude or "").strip()
        for key in ("content_include", "content_exclude"):
            pattern = getattr(self, key)
            if pattern:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    raise ValueError(f"invalid {key} regex: {exc}") from exc
        self.min_words = max(0, int(_num(self.min_words, 0)))
        self.max_words = max(0, int(_num(self.max_words, 0)))
        if self.max_words and self.min_words and self.max_words < self.min_words:
            raise ValueError("max_words must be >= min_words")

        self.screenshots = (self.screenshots or "").strip() or None
        self.screenshot_width = min(10000, max(200, int(_num(self.screenshot_width, 1280))))
        self.screenshot_height = min(10000, max(200, int(_num(self.screenshot_height, 900))))
        self.screenshot_format = str(self.screenshot_format or "png").lower()
        if self.screenshot_format == "jpg":
            self.screenshot_format = "jpeg"
        if self.screenshot_format not in ("png", "jpeg"):
            raise ValueError(f"unknown screenshot format: {self.screenshot_format!r}")
        self.edges = (self.edges or "").strip() or None
        self.report_html = (self.report_html or "").strip() or None

        cleaned_status: list[int] = []
        raw_statuses: Any = self.retry_status
        if isinstance(raw_statuses, str):
            raw_statuses = [s for s in raw_statuses.replace(",", " ").split() if s.strip()]
        for raw in raw_statuses or []:
            try:
                code = int(raw)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"invalid retry status: {raw!r}") from exc
            if 100 <= code <= 599 and code not in cleaned_status:
                cleaned_status.append(code)
        if not cleaned_status:
            cleaned_status = [408, 425, 429, 500, 502, 503, 504, 522, 524]
        self.retry_status = cleaned_status
        self.backoff_base = max(0.0, float(_num(self.backoff_base, 0.5)))
        self.backoff_cap = max(0.0, float(_num(self.backoff_cap, 30.0)))
        self.backoff_mode = str(self.backoff_mode or "full").lower()
        if self.backoff_mode not in ("full", "equal", "decorrelated", "none"):
            raise ValueError(f"unknown backoff mode: {self.backoff_mode!r}")
        self.max_retry_after = max(0.0, float(_num(self.max_retry_after, 60.0)))
        self.connect_timeout = max(0.1, float(_num(self.connect_timeout, 5.0)))

        if self.mode == "ids":
            if self.url_template and ID_PLACEHOLDER in self.url_template and not self.seeds:
                self.seeds = [sample_url(self.url_template, self.id_type, self.id_length)]

        if not self.block_private and not self.allow_private and self.seeds:
            from .safety import host_is_metadata, host_is_private
            from .urls import host_of

            seed_hosts = [host_of(str(seed)) for seed in self.seeds]
            if all(host_is_private(host) and not host_is_metadata(host) for host in seed_hosts):
                self.allow_private = True
                self._auto_private = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CrawlConfig":
        known = {f.name for f in fields(cls)}
        clean = {k: v for k, v in (data or {}).items() if k in known}
        list_fields = {
            "seeds",
            "allowed_domains",
            "include_patterns",
            "exclude_patterns",
            "allowed_content_types",
            "proxies",
            "headers",
            "host_rules",
            "extract",
            "robots_agents",
            "fields",
            "lang_filter",
            "retry_status",
        }
        for key in list_fields:
            if key in clean and clean[key] is not None and not isinstance(clean[key], (list, tuple, set, str)):
                clean[key] = [clean[key]]
        if "seeds" in clean and isinstance(clean["seeds"], str):
            clean["seeds"] = [s for s in clean["seeds"].replace(",", "\n").splitlines() if s.strip()]
        if "allowed_domains" in clean and isinstance(clean["allowed_domains"], str):
            clean["allowed_domains"] = [s for s in clean["allowed_domains"].replace(",", "\n").splitlines() if s.strip()]
        if "include_patterns" in clean and isinstance(clean["include_patterns"], str):
            clean["include_patterns"] = [s for s in clean["include_patterns"].splitlines() if s.strip()]
        if "exclude_patterns" in clean and isinstance(clean["exclude_patterns"], str):
            clean["exclude_patterns"] = [s for s in clean["exclude_patterns"].splitlines() if s.strip()]
        if "allowed_content_types" in clean and isinstance(clean["allowed_content_types"], str):
            clean["allowed_content_types"] = [s.strip() for s in clean["allowed_content_types"].split(",") if s.strip()]
        if "proxies" in clean and isinstance(clean["proxies"], str):
            clean["proxies"] = [s for s in clean["proxies"].replace(",", "\n").splitlines() if s.strip()]
        for key in ("headers", "host_rules", "extract", "robots_agents"):
            if key in clean and isinstance(clean[key], str):
                clean[key] = [s.strip() for s in clean[key].splitlines() if s.strip()]
        if "fields" in clean and isinstance(clean["fields"], str):
            clean["fields"] = [s.strip() for s in clean["fields"].split(",") if s.strip()]
        if "lang_filter" in clean and isinstance(clean["lang_filter"], str):
            clean["lang_filter"] = [s.strip() for s in clean["lang_filter"].replace(",", "\n").splitlines() if s.strip()]
        if "retry_status" in clean and isinstance(clean["retry_status"], str):
            clean["retry_status"] = [s.strip() for s in clean["retry_status"].replace(",", " ").split() if s.strip()]
        return cls(**clean)

    def parsed_headers(self) -> dict[str, str]:
        """Custom headers as a dict (``Name: Value`` entries)."""
        out: dict[str, str] = {}
        for raw in self.headers:
            if ":" not in raw:
                continue
            name, value = raw.split(":", 1)
            out[name.strip()] = value.strip()
        return out

    def cookie_header(self) -> str:
        """Cookie header value from ``cookie`` and/or ``cookie_file``."""
        parts: list[str] = []
        if self.cookie:
            parts.append(self.cookie.strip().rstrip(";"))
        if self.cookie_file:
            try:
                with open(self.cookie_file, "r", encoding="utf-8") as fh:
                    for line in fh:
                        text = line.strip()
                        if not text or (text.startswith("#") and not text.startswith("#HttpOnly_")):
                            continue
                        if text.startswith("#HttpOnly_"):
                            text = text[len("#HttpOnly_") :]
                        if "\t" in text:
                            fields = text.split("\t")
                            if len(fields) >= 7:
                                parts.append(f"{fields[5].strip()}={fields[6].strip()}")
                            continue
                        if "=" in text:
                            parts.append(text.rstrip(";"))
            except OSError:
                pass
        header = "; ".join(p for p in parts if p)
        if "\r" in header or "\n" in header:
            raise ValueError("cookie header must not contain CR/LF")
        try:
            header.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("cookie header must be ASCII") from exc
        return header

    def to_dict(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    def public_dict(self) -> dict[str, Any]:
        """Config with credentials masked, safe to expose over the local API."""
        data = self.to_dict()
        if data.get("cookie"):
            data["cookie"] = "***"
        headers: list[str] = []
        for raw in data.get("headers") or []:
            if ":" in raw:
                name, _value = raw.split(":", 1)
                if name.strip().lower() in _SECRET_HEADERS:
                    headers.append(f"{name.strip()}: ***")
                    continue
            headers.append(raw)
        data["headers"] = headers
        data["proxies"] = [_redact_proxy(str(p)) for p in (data.get("proxies") or [])]
        return data

    def validate(self) -> list[str]:
        problems: list[str] = []
        if self.mode == "ids":
            if not self.url_template:
                problems.append("url_template is required in ids mode (e.g. https://example.com/item/{id})")
            elif ID_PLACEHOLDER not in self.url_template:
                problems.append("url_template must contain the {id} placeholder")
            else:
                sample = normalize_url(build_url(self.url_template, sample_url(self.url_template, self.id_type, self.id_length)))
                if sample is None:
                    problems.append(f"url_template is not a valid http(s) URL: {self.url_template!r}")
            for label, pattern in (("success_regex", self.success_regex), ("fail_regex", self.fail_regex)):
                if pattern:
                    try:
                        re.compile(pattern)
                    except re.error as exc:
                        problems.append(f"invalid {label}: {exc}")
        if not self.seeds:
            problems.append("at least one seed URL is required")
        for seed in self.seeds:
            if not (seed.startswith("http://") or seed.startswith("https://")):
                problems.append(f"seed is not an http(s) URL: {seed!r}")
        for pat in self.include_patterns + self.exclude_patterns:
            try:
                re.compile(pat)
            except re.error as exc:
                problems.append(f"invalid regex {pat!r}: {exc}")
        if self.extract or self.extract_file:
            try:
                from .extract import parse_extract_specs

                parse_extract_specs(self.extract, self.extract_file)
            except ValueError as exc:
                problems.append(str(exc))
        if self.cookie_file:
            import os

            if not os.path.isfile(self.cookie_file):
                problems.append(f"cookie file not found: {self.cookie_file}")
            else:
                try:
                    self.cookie_header()
                except ValueError as exc:
                    problems.append(str(exc))
        return problems
