"""Block/challenge detection, response policy and guardrails.

Self-contained (stdlib only) so it can be imported and tested on its own:

    from crawler.stealth_detection_response import (
        detect_block, DetectionGuard, DetectionPolicy, Guardrails,
        apply_to_limiter, penalize_proxy,
    )

The module deliberately stops at *detection and backing off*.  It never
solves a CAPTCHA, never submits a login form, never rotates proxies to get
past a CAPTCHA or an auth wall, and never suggests ignoring robots.txt.
"""

from __future__ import annotations

import html as html_lib
import random
import re
import time
from dataclasses import dataclass, field
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, Iterable, Mapping

__all__ = [
    "BLOCK_KINDS",
    "RETRYABLE_KINDS",
    "FORBIDDEN_ACTIONS",
    "BlockSignal",
    "PolicyDecision",
    "Guardrails",
    "GuardrailViolation",
    "DetectionPolicy",
    "HostBlockState",
    "DetectionGuard",
    "detect_block",
    "parse_retry_after",
    "apply_to_limiter",
    "penalize_proxy",
    "evaluate_response",
]

MAX_SCAN_BYTES = 256 * 1024
VISIBLE_SCAN_BYTES = 64 * 1024
MAX_VISIBLE_CHARS = 50_000

BLOCK_KINDS = frozenset(
    {"rate_limit", "unavailable", "challenge", "captcha", "waf_block", "auth_wall"}
)
RETRYABLE_KINDS = frozenset({"rate_limit", "unavailable"})

ERROR_CODES = {
    "rate_limit": "rate_limited",
    "challenge": "blocked_challenge",
    "captcha": "blocked_captcha",
    "waf_block": "blocked_waf",
    "auth_wall": "auth_wall",
    "soft_404": "soft_404",
}

FORBIDDEN_ACTIONS = frozenset(
    {
        "solve_captcha",
        "submit_captcha",
        "bypass_captcha",
        "login",
        "bypass_auth",
        "ignore_robots",
        "exploit_waf",
        "bruteforce",
    }
)


# ---------------------------------------------------------------------------
# Signal
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BlockSignal:
    """Result of inspecting one HTTP response."""

    kind: str = "none"
    provider: str | None = None
    technique: str = "none"
    confidence: float = 0.0
    status: int | None = None
    retry_after: float | None = None
    evidence: tuple[str, ...] = ()

    @property
    def is_block(self) -> bool:
        return self.kind in BLOCK_KINDS

    @property
    def is_soft_404(self) -> bool:
        return self.kind == "soft_404"

    @property
    def is_error(self) -> bool:
        return self.kind != "none"

    @property
    def retryable(self) -> bool:
        return self.kind in RETRYABLE_KINDS

    @property
    def error_code(self) -> str | None:
        if self.kind == "none":
            return None
        if self.kind == "unavailable":
            return f"http_{self.status}" if self.status else "http_503"
        return ERROR_CODES.get(self.kind, self.kind)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "provider": self.provider,
            "technique": self.technique,
            "confidence": round(self.confidence, 2),
            "status": self.status,
            "retry_after": self.retry_after,
            "evidence": list(self.evidence),
            "error_code": self.error_code,
        }


def _signal(
    kind: str,
    provider: str | None = None,
    technique: str = "none",
    confidence: float = 0.0,
    status: int | None = None,
    retry_after: float | None = None,
    evidence: Iterable[str] = (),
) -> BlockSignal:
    return BlockSignal(
        kind=kind,
        provider=provider,
        technique=technique,
        confidence=confidence,
        status=status,
        retry_after=retry_after,
        evidence=tuple(evidence),
    )


# ---------------------------------------------------------------------------
# Small parsing helpers
# ---------------------------------------------------------------------------


def parse_retry_after(value: str | None) -> float | None:
    """Parse ``Retry-After`` as delta-seconds or an HTTP-date (RFC 9110)."""
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return max(0.0, float(text))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, dt.timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return None


def _normalize_headers(headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if not headers:
        return out
    if hasattr(headers, "items"):
        items: Iterable[tuple[Any, Any]] = headers.items()
    else:
        try:
            items = list(headers)
        except TypeError:
            return out
    for key, value in items:
        if key is None:
            continue
        name = str(key).strip().lower()
        if isinstance(value, (list, tuple)):
            text = ", ".join(str(v) for v in value)
        else:
            text = str(value)
        if name in out:
            out[name] = out[name] + ", " + text
        else:
            out[name] = text
    return out


def _decode_body(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, str):
        return body[:MAX_SCAN_BYTES]
    if isinstance(body, (bytes, bytearray, memoryview)):
        raw = bytes(body[:MAX_SCAN_BYTES])
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")
    return str(body)[:MAX_SCAN_BYTES]


def _cookie_present(headers: Mapping[str, str], needle: str) -> bool:
    blob = headers.get("set-cookie", "") + " " + headers.get("cookie", "")
    return needle.lower() in blob.lower()


_SCRIPT_STYLE_RE = re.compile(
    r"<(?:script|style|noscript|template)\b[^>]*>.*?</(?:script|style|noscript|template)\s*>",
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)
_H1_RE = re.compile(r"<h1\b[^>]*>(.*?)</h1\s*>", re.IGNORECASE | re.DOTALL)


def _clean_fragment(fragment: str) -> str:
    text = _TAG_RE.sub(" ", fragment)
    text = html_lib.unescape(text)
    return _WS_RE.sub(" ", text).strip()


def _title(html: str) -> str:
    match = _TITLE_RE.search(html)
    return _clean_fragment(match.group(1)) if match else ""


def _h1s(html: str) -> list[str]:
    return [_clean_fragment(m.group(1)) for m in _H1_RE.finditer(html)][:5]


def _visible_text(html: str) -> str:
    text = _SCRIPT_STYLE_RE.sub(" ", html)
    text = _TAG_RE.sub(" ", text)
    text = html_lib.unescape(text)
    return _WS_RE.sub(" ", text).strip()[:MAX_VISIBLE_CHARS]


# ---------------------------------------------------------------------------
# Marker tables
# ---------------------------------------------------------------------------

_HUMAN_PHRASES = (
    "just a moment",
    "checking your browser",
    "checking if the site connection is secure",
    "verify you are human",
    "verify you are a human",
    "verify that you are human",
    "human verification",
    "confirm you are human",
    "prove you are human",
    "are you a robot",
    "robot or human",
    "please enable javascript and cookies",
    "enable javascript and cookies to continue",
    "please wait while we verify",
    "please wait while your request is being verified",
    "one more step",
    "complete the security check",
    "security check to access",
    "bot verification",
    "ddos protection",
    "attention required",
    "one moment, please",
)

_CHALLENGE_TITLE_HINTS = (
    "just a moment",
    "checking your browser",
    "attention required",
    "one moment",
    "please wait",
    "security check",
    "verify you are human",
    "verify you are a human",
    "robot or human",
    "are you a robot",
    "human verification",
    "ddos protection",
    "access denied",
    "request rejected",
    "request blocked",
    "captcha",
    "challenge",
    "bot verification",
)

_WAF_PHRASES = (
    "access denied",
    "request blocked",
    "request rejected",
    "you have been blocked",
    "your request has been blocked",
    "web application firewall",
    "automated requests are not allowed",
    "bot detected",
    "too many requests",
    "forbidden",
    "blocked by",
    "security check",
)

_AUTH_PHRASES = (
    "sign in to continue",
    "log in to continue",
    "login to continue",
    "subscribe to continue",
    "subscribe to read",
    "create an account to continue",
    "you must be logged in",
    "please sign in",
    "please log in",
    "members only",
    "this content is for subscribers",
    "already a subscriber",
    "login required",
    "authentication required",
    "sign in to view",
    "log in to view",
)

_AUTH_TITLE_RE = re.compile(
    r"^\s*(?:sign in|log in|login|subscribe|members only|authentication required|"
    r"please sign in|please log in|sign in to|log in to)\b",
    re.IGNORECASE,
)

_SOFT404_TITLE_RE = re.compile(
    r"^\s*(?:"
    r"404(?:\s*(?:error|not found|page not found))?"
    r"|error\s*404(?:\s*[-:|]?\s*(?:not found|page not found))?"
    r"|(?:http\s*)?404\s*[-:|]?\s*(?:not found|page not found)?"
    r"|(?:page|file|document|content|resource|url|item|post|article)\s+"
    r"(?:not found|does not exist|doesn't exist|cannot be found|can't be found|"
    r"is no longer available|no longer exists|unavailable)"
    r"|not found"
    r"|(?:sorry|oops)[,! ]+.{0,60}"
    r"(?:not found|404|doesn't exist|does not exist|cannot be found|can't be found|no longer available)"
    r"|this page (?:doesn't exist|does not exist|cannot be found|can't be found|is no longer available)"
    r"|page unavailable"
    r"|找不到(?:页面|网页)?|页面不存在|頁面不存在"
    r")\s*[.!]?\s*(?:[|·•\-–—:]\s*.{0,60})?\s*$",
    re.IGNORECASE,
)

_SOFT404_H1_RE = re.compile(
    r"^\s*(?:404(?:\s*(?:error|not found|page not found))?|error\s*404|"
    r"page not found|not found|this page (?:doesn't exist|does not exist|cannot be found|can't be found)|"
    r"找不到(?:页面|网页)?|页面不存在)\s*[.!]?\s*$",
    re.IGNORECASE,
)

_SOFT404_BODY_PHRASES = (
    "page not found",
    "404 not found",
    "error 404",
    "does not exist",
    "doesn't exist",
    "no longer available",
    "cannot be found",
    "can't be found",
    "page cannot be found",
    "we couldn't find",
    "we can't find",
    "the page you requested",
    "this page is not available",
    "page unavailable",
    "找不到页面",
    "页面不存在",
)

_SOFT404_SHORT_RE = re.compile(
    r"^\s*(?:404(?:\s*(?:error|not found|page not found))?|error\s*404|"
    r"not found|page not found|file not found|page unavailable)\s*[.!]?\s*$",
    re.IGNORECASE,
)

_AKAMAI_REF_RE = re.compile(
    r"reference\s*(?:#|&#35;|:)\s*\d+(?:\.|&#46;)[0-9a-f]{6,}",
    re.IGNORECASE,
)
_SHAPE_HEADER_RE = re.compile(r"^x-[a-z0-9]{8}-[abcdfz]$")
_HCAPTCHA_RE = re.compile(r"\bh-captcha(?!-response)", re.IGNORECASE)
_MYRA_RE = re.compile(r"/x-myracloud-[0-9a-f]{32}/", re.IGNORECASE)


def _has_challenge_title(title_low: str) -> bool:
    return any(hint in title_low for hint in _CHALLENGE_TITLE_HINTS)


def _looks_like_soft_404(
    title_low: str, h1_low: list[str], visible_low: str, visible_len: int
) -> bool:
    title_hit = (
        bool(title_low)
        and len(title_low) <= 100
        and bool(_SOFT404_TITLE_RE.match(title_low))
    )
    h1_hit = any(_SOFT404_H1_RE.match(h) for h in h1_low)
    body_hit = any(phrase in visible_low for phrase in _SOFT404_BODY_PHRASES)
    if title_hit and visible_len < 1200:
        return True
    if h1_hit and body_hit and visible_len < 800:
        return True
    if visible_len < 200 and body_hit:
        return True
    return False


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def detect_block(
    status: int | None,
    headers: Mapping[str, str] | Iterable[tuple[str, str]] | None,
    body: bytes | str | None,
) -> BlockSignal:
    """Classify one response as a block/challenge/CAPTCHA/soft-404 or ``none``.

    Header signals are authoritative.  Body markers are gated by status and
    page shape so that a normal page which merely embeds a CAPTCHA widget or
    a Cloudflare beacon is not misclassified.
    """
    h = _normalize_headers(headers)
    raw = _decode_body(body)
    low = raw.lower()
    try:
        status_int = int(status) if status is not None else None
    except (TypeError, ValueError):
        status_int = None
    retry_after = parse_retry_after(h.get("retry-after"))
    content_type = h.get("content-type", "").lower()
    is_html = (
        "html" in content_type
        or "xml" in content_type
        or "<html" in low[:4096]
        or "<!doctype html" in low[:4096]
        or "<title" in low[:8192]
        or "<body" in low[:8192]
    )
    title = _title(raw) if is_html else ""
    title_low = title.lower()
    scan = raw[:VISIBLE_SCAN_BYTES]
    h1_low = [x.lower() for x in _h1s(scan)] if is_html else []
    visible = _visible_text(scan) if is_html else ""
    visible_low = visible.lower()
    visible_len = len(visible)
    thin = visible_len < 1500
    blocking_status = status_int in (202, 403, 405, 429, 503, 999)

    title_phrase = any(p in title_low for p in _HUMAN_PHRASES)
    visible_phrase = any(p in visible_low for p in _HUMAN_PHRASES)
    human_phrase = title_phrase or visible_phrase
    challenge_context = blocking_status or human_phrase or (thin and _has_challenge_title(title_low))
    captcha_context = blocking_status or human_phrase

    # ---- 1. Authoritative headers -----------------------------------------
    cf_mitigated = h.get("cf-mitigated", "").strip().lower()
    if cf_mitigated == "challenge":
        return _signal(
            "challenge", "cloudflare", "javascript", 1.0, status_int, retry_after,
            ("header:cf-mitigated=challenge",),
        )
    if h.get("x-px-authorization"):
        return _signal(
            "challenge", "perimeterx", "javascript", 0.95, status_int, retry_after,
            ("header:x-px-authorization",),
        )
    datadome_header = h.get("x-datadome", "").strip().lower()
    if datadome_header and datadome_header != "protected":
        return _signal(
            "challenge", "datadome", "javascript", 0.9, status_int, retry_after,
            ("header:x-datadome",),
        )
    if datadome_header != "protected":
        if h.get("x-datadome-cid"):
            return _signal(
                "challenge", "datadome", "javascript", 0.85, status_int, retry_after,
                ("header:x-datadome-cid",),
            )
        if h.get("x-dd-b", "").strip() in ("1", "2"):
            return _signal(
                "challenge", "datadome", "javascript", 0.85, status_int, retry_after,
                ("header:x-dd-b",),
            )
    if h.get("x-kasada") or h.get("x-kasada-challenge"):
        return _signal(
            "challenge", "kasada", "javascript", 0.95, status_int, retry_after,
            ("header:x-kasada",),
        )
    waf_action = h.get("x-amzn-waf-action", "").strip().lower()
    if waf_action and waf_action not in ("allow", "none"):
        kind = "captcha" if waf_action == "captcha" else "challenge"
        return _signal(
            kind, "aws_waf", "captcha" if kind == "captcha" else "javascript", 0.95,
            status_int, retry_after, (f"header:x-amzn-waf-action={waf_action}",),
        )
    for name in h:
        if _SHAPE_HEADER_RE.match(name):
            return _signal(
                "challenge", "shape", "javascript", 0.8, status_int, retry_after,
                (f"header:{name}",),
            )

    # ---- 2. Auth / legal statuses -----------------------------------------
    if status_int in (401, 407):
        return _signal(
            "auth_wall", "generic", "auth", 0.95, status_int, retry_after,
            (f"status:{status_int}",),
        )
    if status_int == 451:
        return _signal(
            "waf_block", "generic", "waf", 0.9, status_int, retry_after,
            ("status:451",),
        )

    # A long 2xx page with no challenge title/phrase is ordinary content;
    # skip the vendor-marker scan (the expensive part on large pages).
    body_checks = (
        blocking_status
        or thin
        or human_phrase
        or _has_challenge_title(title_low)
    )
    if not body_checks and status_int is not None and 200 <= status_int < 300:
        return _signal("none", None, "none", 0.0, status_int, retry_after, ())

    # ---- 3. Vendor body markers (gated) -----------------------------------
    # Cloudflare
    if "_cf_chl_opt" in low or "cf_chl_opt" in low:
        return _signal(
            "challenge", "cloudflare", "javascript", 0.95, status_int, retry_after,
            ("body:_cf_chl_opt",),
        )
    if ("just a moment" in title_low or "just a moment" in visible_low) and (
        "challenge-platform" in low
        or "cf-chl" in low
        or "cf_chl" in low
        or "enable javascript and cookies" in low
        or "checking your browser" in low
    ):
        return _signal(
            "challenge", "cloudflare", "javascript", 0.9, status_int, retry_after,
            ("body:cloudflare_interstitial",),
        )
    if (
        "used cloudflare to restrict access" in low
        or 'data-translate="block_headline"' in low
        or 'data-translate="error_desc"' in low
        or "::cloudflare_error_" in low
        or "::captcha_box::" in low
        or "::im_under_attack_box::" in low
        or "::cf_widget_box::" in low
    ) and (blocking_status or title_phrase or visible_phrase):
        return _signal(
            "waf_block", "cloudflare", "waf", 0.95, status_int, retry_after,
            ("body:cloudflare_block",),
        )
    if "attention required! | cloudflare" in title_low or "attention required | cloudflare" in title_low:
        return _signal(
            "waf_block", "cloudflare", "waf", 0.95, status_int, retry_after,
            ("title:attention_required_cloudflare",),
        )
    if (
        "error 1020" in low
        or "error 1015" in low
        or "error 1006" in low
        or "error 1009" in low
    ) and blocking_status:
        return _signal(
            "waf_block", "cloudflare", "waf", 0.9, status_int, retry_after,
            ("body:cloudflare_error_code",),
        )
    if (
        "checking your browser before accessing" in low
        or "enable javascript and cookies to continue" in low
        or "checking if the site connection is secure" in low
    ) and (blocking_status or title_phrase or visible_phrase or thin):
        return _signal(
            "challenge", "cloudflare", "javascript", 0.9, status_int, retry_after,
            ("body:cloudflare_check",),
        )
    if ("cf-turnstile" in low or "challenges.cloudflare.com/turnstile" in low) and captcha_context:
        return _signal(
            "captcha", "turnstile", "captcha", 0.9, status_int, retry_after,
            ("body:cf-turnstile",),
        )

    # Akamai
    if "access denied" in title_low and "reference" in low and _AKAMAI_REF_RE.search(low):
        return _signal(
            "waf_block", "akamai", "waf", 0.95, status_int, retry_after,
            ("body:akamai_reference",),
        )
    if "bmak.sensor_data" in low and challenge_context:
        return _signal(
            "challenge", "akamai", "javascript", 0.9, status_int, retry_after,
            ("body:bmak.sensor_data",),
        )
    if h.get("server", "").strip().lower() in ("akamaighost", "akamainetstorage") and blocking_status:
        return _signal(
            "waf_block", "akamai", "waf", 0.8, status_int, retry_after,
            ("header:server=akamai",),
        )
    if h.get("akamai-cache-status", "").strip().lower().startswith("error") and blocking_status:
        return _signal(
            "waf_block", "akamai", "waf", 0.85, status_int, retry_after,
            ("header:akamai-cache-status=error",),
        )
    if _cookie_present(h, "_abck=") and blocking_status:
        return _signal(
            "waf_block", "akamai", "waf", 0.75, status_int, retry_after,
            ("cookie:_abck",),
        )

    # PerimeterX / HUMAN
    if "px-captcha" in low or "/captcha/captcha.js" in low or "_pxaction" in low:
        if "px-captcha" in low or "robot or human" in title_low or "robot or human" in visible_low:
            return _signal(
                "captcha", "perimeterx", "captcha", 0.9, status_int, retry_after,
                ("body:px-captcha",),
            )
        return _signal(
            "challenge", "perimeterx", "javascript", 0.9, status_int, retry_after,
            ("body:_pxAction",),
        )
    if "_pxappid" in low and challenge_context:
        return _signal(
            "challenge", "perimeterx", "javascript", 0.9, status_int, retry_after,
            ("body:_pxAppId",),
        )
    if (_cookie_present(h, "_px3=") or _cookie_present(h, "_pxhd=")) and blocking_status:
        return _signal(
            "challenge", "perimeterx", "javascript", 0.75, status_int, retry_after,
            ("cookie:_px3",),
        )

    # DataDome
    if "captcha-delivery.com" in low:
        return _signal(
            "captcha", "datadome", "captcha", 0.9, status_int, retry_after,
            ("body:captcha-delivery.com",),
        )
    if _cookie_present(h, "datadome=") and blocking_status:
        return _signal(
            "challenge", "datadome", "javascript", 0.75, status_int, retry_after,
            ("cookie:datadome",),
        )

    # Imperva / Incapsula
    if "_incapsula_resource" in low:
        return _signal(
            "challenge", "imperva", "javascript", 0.9, status_int, retry_after,
            ("body:_Incapsula_Resource",),
        )
    if (
        h.get("x-cdn", "").strip().lower() == "incapsula" or h.get("x-iinfo")
    ) and blocking_status:
        return _signal(
            "waf_block", "imperva", "waf", 0.85, status_int, retry_after,
            ("header:incapsula",),
        )
    if (
        _cookie_present(h, "incap_ses_")
        or _cookie_present(h, "visid_incap_")
        or _cookie_present(h, "reese84=")
    ) and blocking_status:
        return _signal(
            "waf_block", "imperva", "waf", 0.75, status_int, retry_after,
            ("cookie:incapsula",),
        )

    # Kasada
    if "__kasada" in low or "kasada.js" in low:
        return _signal(
            "challenge", "kasada", "javascript", 0.9, status_int, retry_after,
            ("body:kasada",),
        )

    # AWS WAF
    if "gokuprops" in low or "awswaf.com" in low or "/awswaf/" in low:
        return _signal(
            "challenge", "aws_waf", "javascript", 0.9, status_int, retry_after,
            ("body:awswaf",),
        )
    if _cookie_present(h, "aws-waf-token=") and blocking_status:
        return _signal(
            "challenge", "aws_waf", "javascript", 0.75, status_int, retry_after,
            ("cookie:aws-waf-token",),
        )
    if h.get("server", "").strip().lower() == "awselb/2.0" and status_int == 403:
        return _signal(
            "waf_block", "aws_waf", "waf", 0.8, status_int, retry_after,
            ("header:server=awselb",),
        )

    # Smaller / regional vendors
    if "sucuri website firewall" in low:
        return _signal(
            "waf_block", "sucuri", "waf", 0.95, status_int, retry_after,
            ("body:sucuri",),
        )
    if "what code is in the image?" in low:
        return _signal(
            "captcha", "f5", "captcha", 0.95, status_int, retry_after,
            ("body:f5_captcha",),
        )
    if (
        "request rejected" in title_low
        and "the requested url was rejected" in low
        and "your support id is" in low
    ):
        return _signal(
            "waf_block", "f5", "waf", 0.95, status_int, retry_after,
            ("body:f5_rejected",),
        )
    if "anubis_challenge" in low or "/.within.website/x/cmd/anubis/" in low:
        return _signal(
            "challenge", "anubis", "javascript", 0.95, status_int, retry_after,
            ("body:anubis",),
        )
    if "please wait while your request is being verified" in low:
        return _signal(
            "challenge", "imunify360", "javascript", 0.95, status_int, retry_after,
            ("body:imunify360",),
        )
    if "/.well-known/ddos-guard/js-challenge/" in low:
        return _signal(
            "challenge", "ddos_guard", "javascript", 0.95, status_int, retry_after,
            ("body:ddos_guard",),
        )
    if h.get("server", "").strip().lower() == "ddos-guard" and blocking_status:
        return _signal(
            "waf_block", "ddos_guard", "waf", 0.8, status_int, retry_after,
            ("header:server=ddos-guard",),
        )
    if "lsrecaptcha-form" in low:
        return _signal(
            "captcha", "litespeed", "captcha", 0.95, status_int, retry_after,
            ("body:lsrecaptcha",),
        )
    if "/x-myracloud-" in low and _MYRA_RE.search(low):
        return _signal(
            "challenge", "myra", "javascript", 0.9, status_int, retry_after,
            ("body:myracloud",),
        )
    if "protected by reblaze" in low:
        return _signal(
            "waf_block", "reblaze", "waf", 0.95, status_int, retry_after,
            ("body:reblaze",),
        )
    if (_cookie_present(h, "rbzid=") or _cookie_present(h, "rbzsessionid=")) and blocking_status:
        return _signal(
            "waf_block", "reblaze", "waf", 0.75, status_int, retry_after,
            ("cookie:reblaze",),
        )
    if ("cheqsdk" in low or "cheqzone.com" in low) and challenge_context:
        return _signal(
            "challenge", "cheq", "javascript", 0.85, status_int, retry_after,
            ("body:cheq",),
        )
    if "shapesecurity." in low and challenge_context:
        return _signal(
            "challenge", "shape", "javascript", 0.85, status_int, retry_after,
            ("body:shapesecurity",),
        )

    # CAPTCHA vendors
    if (
        "g-recaptcha" in low
        or "grecaptcha" in low
        or "recaptcha/api" in low
        or "recaptcha.net" in low
        or "google.com/recaptcha" in low
    ) and captcha_context:
        return _signal(
            "captcha", "recaptcha", "captcha", 0.9, status_int, retry_after,
            ("body:recaptcha",),
        )
    if (_HCAPTCHA_RE.search(low) or "hcaptcha.com" in low) and captcha_context:
        return _signal(
            "captcha", "hcaptcha", "captcha", 0.9, status_int, retry_after,
            ("body:hcaptcha",),
        )
    if ("arkoselabs.com" in low or "funcaptcha" in low) and captcha_context:
        return _signal(
            "captcha", "funcaptcha", "captcha", 0.9, status_int, retry_after,
            ("body:funcaptcha",),
        )
    if ("geetest.com" in low or "geetest." in low) and captcha_context:
        return _signal(
            "captcha", "geetest", "captcha", 0.85, status_int, retry_after,
            ("body:geetest",),
        )

    # ---- 4. Generic phrases ------------------------------------------------
    challenge_phrase = any(p in title_low for p in _HUMAN_PHRASES) or (
        visible_phrase and (blocking_status or thin)
    )
    if challenge_phrase:
        return _signal(
            "challenge", "generic", "javascript", 0.75, status_int, retry_after,
            ("body:challenge_phrase",),
        )

    waf_phrase = any(p in title_low for p in _WAF_PHRASES) or (
        blocking_status and any(p in visible_low for p in _WAF_PHRASES)
    )
    if waf_phrase and (blocking_status or thin):
        return _signal(
            "waf_block", "generic", "waf", 0.7, status_int, retry_after,
            ("body:waf_phrase",),
        )

    auth_phrase = any(p in visible_low for p in _AUTH_PHRASES) or any(
        p in low for p in _AUTH_PHRASES
    )
    password_input = 'type="password"' in low or "type='password'" in low
    if _AUTH_TITLE_RE.match(title_low) and (thin or password_input or auth_phrase):
        return _signal(
            "auth_wall", "generic", "auth", 0.85, status_int, retry_after,
            ("title:auth_wall",),
        )
    if auth_phrase and (password_input or (thin and visible_len < 1000)):
        return _signal(
            "auth_wall", "generic", "auth", 0.8, status_int, retry_after,
            ("body:auth_wall",),
        )

    # ---- 5. Status fallbacks ----------------------------------------------
    if status_int == 429:
        return _signal(
            "rate_limit", "generic", "rate_limit", 0.95, status_int, retry_after,
            ("status:429",),
        )
    if status_int == 503:
        return _signal(
            "unavailable", "generic", "none", 0.9, status_int, retry_after,
            ("status:503",),
        )
    if status_int in (500, 502, 504):
        return _signal(
            "unavailable", "generic", "none", 0.85, status_int, retry_after,
            (f"status:{status_int}",),
        )
    if status_int == 403:
        return _signal(
            "waf_block", "generic", "waf", 0.7, status_int, retry_after,
            ("status:403",),
        )
    if status_int == 999:
        return _signal(
            "waf_block", "generic", "waf", 0.8, status_int, retry_after,
            ("status:999",),
        )

    # ---- 6. Soft-404 on 2xx ------------------------------------------------
    if status_int is not None and 200 <= status_int < 300:
        if is_html and _looks_like_soft_404(title_low, h1_low, visible_low, visible_len):
            return _signal(
                "soft_404", "generic", "soft_404", 0.8, status_int, retry_after,
                ("body:soft_404",),
            )
        if (
            not is_html
            and content_type.startswith("text/")
            and len(raw.strip()) < 200
            and (_SOFT404_SHORT_RE.match(raw.strip()) or any(p in low for p in _SOFT404_BODY_PHRASES))
        ):
            return _signal(
                "soft_404", "generic", "soft_404", 0.75, status_int, retry_after,
                ("body:soft_404_text",),
            )

    return _signal("none", None, "none", 0.0, status_int, retry_after, ())


# ---------------------------------------------------------------------------
# Guardrails
# ---------------------------------------------------------------------------


class GuardrailViolation(RuntimeError):
    """Raised when a policy decision would cross a hard guardrail."""


@dataclass(frozen=True)
class Guardrails:
    """Hard limits this module will not cross.

    ``validate()`` refuses to construct a policy with the core guardrails
    disabled, so a caller cannot accidentally opt into CAPTCHA solving,
    auth bypass or ignoring robots.txt through this module.
    """

    respect_robots: bool = True
    never_solve_captchas: bool = True
    never_bypass_auth: bool = True
    max_host_pause: float = 900.0
    max_retries_on_rate_limit: int = 2
    allow_proxy_rotation_on_captcha: bool = False
    allow_proxy_rotation_on_auth: bool = False

    def validate(self) -> None:
        if not self.respect_robots:
            raise GuardrailViolation("respect_robots cannot be disabled")
        if not self.never_solve_captchas:
            raise GuardrailViolation("never_solve_captchas cannot be disabled")
        if not self.never_bypass_auth:
            raise GuardrailViolation("never_bypass_auth cannot be disabled")
        if self.allow_proxy_rotation_on_captcha:
            raise GuardrailViolation("proxy rotation on CAPTCHA is not allowed")
        if self.allow_proxy_rotation_on_auth:
            raise GuardrailViolation("proxy rotation on auth walls is not allowed")
        if self.max_host_pause <= 0:
            raise GuardrailViolation("max_host_pause must be positive")
        if self.max_retries_on_rate_limit < 0:
            raise GuardrailViolation("max_retries_on_rate_limit must be >= 0")

    def assert_robots_allowed(self, allowed: bool) -> None:
        if self.respect_robots and not allowed:
            raise GuardrailViolation("robots.txt disallows this URL; refusing to fetch")

    def check(self, signal: BlockSignal, decision: "PolicyDecision") -> None:
        if decision.action in FORBIDDEN_ACTIONS:
            raise GuardrailViolation(f"forbidden action: {decision.action}")
        if signal.kind == "captcha":
            if decision.retry:
                raise GuardrailViolation("never retry a CAPTCHA page")
            if decision.rotate_proxy and not self.allow_proxy_rotation_on_captcha:
                raise GuardrailViolation("never rotate proxies to get past a CAPTCHA")
        if signal.kind == "auth_wall":
            if decision.retry:
                raise GuardrailViolation("never retry an auth wall")
            if decision.rotate_proxy and not self.allow_proxy_rotation_on_auth:
                raise GuardrailViolation("never rotate proxies to bypass auth")
        if signal.kind == "soft_404" and decision.retry:
            raise GuardrailViolation("never retry a soft-404")


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PolicyDecision:
    """What the fetcher/engine should do after one response."""

    action: str = "continue"  # continue | retry | pause_host | stop_host | drop
    retry: bool = False
    delay: float = 0.0
    host_pause: float = 0.0
    delay_multiplier: float = 1.0
    concurrency_delta: int = 0
    rotate_proxy: bool = False
    stop_host: bool = False
    record_error: str | None = None
    reason: str = ""
    signal_kind: str = "none"
    provider: str | None = None
    max_delay: float = 30.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "retry": self.retry,
            "delay": round(self.delay, 3),
            "host_pause": round(self.host_pause, 3),
            "delay_multiplier": self.delay_multiplier,
            "concurrency_delta": self.concurrency_delta,
            "rotate_proxy": self.rotate_proxy,
            "stop_host": self.stop_host,
            "record_error": self.record_error,
            "reason": self.reason,
            "signal_kind": self.signal_kind,
            "provider": self.provider,
        }


@dataclass
class DetectionPolicy:
    """Stateless decision table for one block signal.

    * rate limit -> honour ``Retry-After``, equal-jitter backoff, bounded
      retries, lower per-host concurrency; proxy rotation is opt-in via
      ``rotate_proxy_on_rate_limit``.
    * challenge / WAF block -> never retry the URL, pause the host with an
      escalating cooldown, lower concurrency, slow down, rotate proxy.
    * CAPTCHA -> never retry, never rotate proxies, pause/stop the host.
    * auth wall -> never retry, never rotate proxies, drop; stop the host
      after repeated walls.
    * soft-404 -> drop and record ``soft_404``; no backoff.
    * 5xx -> bounded backoff retry; 503 also pauses the host.
    """

    guardrails: Guardrails = field(default_factory=Guardrails)
    base_backoff: float = 1.0
    max_backoff: float = 60.0
    max_retry_after: float = 300.0
    max_retries: int = 2
    challenge_pause: float = 60.0
    block_pause: float = 120.0
    max_host_pause: float = 900.0
    max_consecutive_blocks: int = 3
    max_auth_walls: int = 2
    max_delay: float = 30.0
    rotate_proxy_on_rate_limit: bool = False
    rng: random.Random | None = None

    def __post_init__(self) -> None:
        self.guardrails.validate()
        self.max_host_pause = min(
            max(1.0, float(self.max_host_pause)),
            float(self.guardrails.max_host_pause),
        )
        self.base_backoff = max(0.0, float(self.base_backoff))
        self.max_backoff = max(self.base_backoff, float(self.max_backoff))
        self.max_retry_after = max(0.0, float(self.max_retry_after))
        self.max_retries = max(0, int(self.max_retries))
        self.challenge_pause = max(0.0, float(self.challenge_pause))
        self.block_pause = max(0.0, float(self.block_pause))
        self.max_consecutive_blocks = max(1, int(self.max_consecutive_blocks))
        self.max_auth_walls = max(1, int(self.max_auth_walls))
        self.max_delay = max(0.0, float(self.max_delay))

    @property
    def rate_limit_retries(self) -> int:
        return min(self.max_retries, int(self.guardrails.max_retries_on_rate_limit))

    def _random(self) -> Any:
        return self.rng if self.rng is not None else random

    def _backoff(self, attempt: int) -> float:
        cap = min(self.max_backoff, self.base_backoff * (2 ** max(0, attempt)))
        if cap <= 0:
            return 0.0
        half = cap / 2.0
        return half + self._random().uniform(0.0, half)

    def _pause(self, base: float, consecutive: int) -> float:
        if base <= 0:
            return 0.0
        raw = base * (2 ** max(0, consecutive - 1))
        raw = min(self.max_host_pause, raw)
        return min(self.max_host_pause, raw * self._random().uniform(0.85, 1.15))

    def decide(
        self,
        signal: BlockSignal,
        *,
        attempt: int = 0,
        has_proxy: bool = False,
        consecutive: int = 1,
        consecutive_auth: int = 0,
    ) -> PolicyDecision:
        kind = signal.kind
        attempt = max(0, int(attempt))
        consecutive = max(1, int(consecutive))
        consecutive_auth = max(0, int(consecutive_auth))
        common = {
            "signal_kind": kind,
            "provider": signal.provider,
            "max_delay": self.max_delay,
        }

        if kind == "none":
            decision = PolicyDecision(action="continue", reason="no block detected", **common)

        elif kind == "soft_404":
            decision = PolicyDecision(
                action="drop",
                record_error=signal.error_code,
                reason="soft-404 page; do not parse as content",
                **common,
            )

        elif kind == "auth_wall":
            stop = consecutive_auth >= self.max_auth_walls or consecutive >= self.max_consecutive_blocks
            decision = PolicyDecision(
                action="stop_host" if stop else "drop",
                stop_host=stop,
                host_pause=self.max_host_pause if stop else 0.0,
                rotate_proxy=False,
                record_error=signal.error_code,
                reason="auth wall; never bypass auth or rotate proxies",
                **common,
            )

        elif kind == "rate_limit":
            stop = consecutive >= self.max_consecutive_blocks
            retry_after = signal.retry_after
            rotate = has_proxy and self.rotate_proxy_on_rate_limit
            if stop:
                decision = PolicyDecision(
                    action="stop_host",
                    stop_host=True,
                    host_pause=self.max_host_pause,
                    delay_multiplier=2.0,
                    concurrency_delta=-1,
                    rotate_proxy=rotate,
                    record_error=signal.error_code,
                    reason="repeated rate limits; circuit breaker stopped host",
                    **common,
                )
            elif retry_after is not None and retry_after > self.max_retry_after:
                decision = PolicyDecision(
                    action="pause_host",
                    host_pause=min(retry_after, self.max_host_pause),
                    delay_multiplier=2.0,
                    concurrency_delta=-1,
                    rotate_proxy=rotate,
                    record_error=signal.error_code,
                    reason=f"Retry-After {retry_after:.0f}s exceeds max_retry_after",
                    **common,
                )
            else:
                delay = self._backoff(attempt)
                if retry_after is not None:
                    delay = max(delay, retry_after)
                retry = attempt < self.rate_limit_retries
                decision = PolicyDecision(
                    action="retry" if retry else "pause_host",
                    retry=retry,
                    delay=delay if retry else 0.0,
                    host_pause=min(self.max_host_pause, max(delay, retry_after or 0.0)),
                    delay_multiplier=2.0,
                    concurrency_delta=-1,
                    rotate_proxy=rotate,
                    record_error=signal.error_code,
                    reason="rate limited; honour Retry-After and back off",
                    **common,
                )

        elif kind == "unavailable":
            retry = attempt < self.max_retries
            delay = self._backoff(attempt)
            is_503 = signal.status == 503
            decision = PolicyDecision(
                action="retry" if retry else "drop",
                retry=retry,
                delay=delay if retry else 0.0,
                host_pause=min(self.max_host_pause, delay) if is_503 else 0.0,
                delay_multiplier=1.5 if is_503 else 1.0,
                concurrency_delta=-1 if is_503 else 0,
                rotate_proxy=False,
                record_error=signal.error_code,
                reason=(
                    "server unavailable; back off and retry"
                    if retry
                    else "server unavailable; retries exhausted"
                ),
                **common,
            )

        elif kind in ("challenge", "captcha", "waf_block"):
            base = self.challenge_pause if kind in ("challenge", "captcha") else self.block_pause
            stop = consecutive >= self.max_consecutive_blocks
            pause = self._pause(base, consecutive)
            rotate = has_proxy and kind != "captcha"
            decision = PolicyDecision(
                action="stop_host" if stop else "pause_host",
                retry=False,
                host_pause=self.max_host_pause if stop else pause,
                delay_multiplier=2.0,
                concurrency_delta=-1,
                rotate_proxy=rotate,
                stop_host=stop,
                record_error=signal.error_code,
                reason=(
                    "CAPTCHA: pause/stop host, never solve or rotate proxies"
                    if kind == "captcha"
                    else f"{kind}: pause host, slow down and rotate proxy"
                ),
                **common,
            )

        else:
            decision = PolicyDecision(
                action="drop",
                record_error=signal.error_code or kind,
                reason=f"unknown signal kind: {kind}",
                **common,
            )

        self.guardrails.check(signal, decision)
        return decision


# ---------------------------------------------------------------------------
# Stateful per-host guard
# ---------------------------------------------------------------------------


@dataclass
class HostBlockState:
    consecutive_blocks: int = 0
    consecutive_auth: int = 0
    total_blocks: int = 0
    challenges: int = 0
    captchas: int = 0
    waf_blocks: int = 0
    rate_limits: int = 0
    auth_walls: int = 0
    soft_404s: int = 0
    last_kind: str = "none"
    last_provider: str | None = None
    last_at: float = 0.0
    paused_until: float = 0.0
    stopped: bool = False


class DetectionGuard:
    """Per-host block memory: escalating pauses and a circuit breaker."""

    def __init__(self, policy: DetectionPolicy | None = None) -> None:
        self.policy = policy or DetectionPolicy()
        self._hosts: dict[str, HostBlockState] = {}
        self._stopped: set[str] = set()

    def _state(self, host: str) -> HostBlockState:
        st = self._hosts.get(host)
        if st is None:
            st = HostBlockState()
            self._hosts[host] = st
        return st

    def observe(
        self,
        host: str,
        signal: BlockSignal,
        *,
        attempt: int = 0,
        has_proxy: bool = False,
        now: float | None = None,
    ) -> PolicyDecision:
        now = time.monotonic() if now is None else float(now)
        st = self._state(host)
        kind = signal.kind

        if host in self._stopped:
            decision = PolicyDecision(
                action="stop_host",
                stop_host=True,
                record_error=signal.error_code,
                reason="host already stopped by circuit breaker",
                signal_kind=kind,
                provider=signal.provider,
                max_delay=self.policy.max_delay,
            )
            self.policy.guardrails.check(signal, decision)
            return decision

        if kind == "none":
            st.consecutive_blocks = 0
            st.consecutive_auth = 0
            st.last_kind = "none"
            st.last_provider = None
            st.last_at = now
            return self.policy.decide(
                signal,
                attempt=attempt,
                has_proxy=has_proxy,
                consecutive=0,
                consecutive_auth=0,
            )

        if kind in ("soft_404", "unavailable"):
            if kind == "soft_404":
                st.soft_404s += 1
            st.last_kind = kind
            st.last_provider = signal.provider
            st.last_at = now
            return self.policy.decide(
                signal,
                attempt=attempt,
                has_proxy=has_proxy,
                consecutive=max(1, st.consecutive_blocks),
                consecutive_auth=st.consecutive_auth,
            )

        st.consecutive_blocks += 1
        st.total_blocks += 1
        if kind == "auth_wall":
            st.consecutive_auth += 1
            st.auth_walls += 1
        else:
            st.consecutive_auth = 0
            if kind == "rate_limit":
                st.rate_limits += 1
            elif kind == "challenge":
                st.challenges += 1
            elif kind == "captcha":
                st.captchas += 1
            elif kind == "waf_block":
                st.waf_blocks += 1
        st.last_kind = kind
        st.last_provider = signal.provider
        st.last_at = now

        decision = self.policy.decide(
            signal,
            attempt=attempt,
            has_proxy=has_proxy,
            consecutive=st.consecutive_blocks,
            consecutive_auth=st.consecutive_auth,
        )
        if decision.host_pause > 0:
            st.paused_until = max(st.paused_until, now + decision.host_pause)
        if decision.stop_host:
            st.stopped = True
            self._stopped.add(host)
        return decision

    def record_success(self, host: str) -> None:
        st = self._hosts.get(host)
        if st is not None:
            st.consecutive_blocks = 0
            st.consecutive_auth = 0
            st.last_kind = "none"
            st.last_provider = None

    def is_stopped(self, host: str) -> bool:
        return host in self._stopped

    def stopped_hosts(self) -> set[str]:
        return set(self._stopped)

    def snapshot(self, now: float | None = None) -> dict[str, dict[str, Any]]:
        now = time.monotonic() if now is None else float(now)
        return {
            host: {
                "consecutive_blocks": st.consecutive_blocks,
                "consecutive_auth": st.consecutive_auth,
                "total_blocks": st.total_blocks,
                "challenges": st.challenges,
                "captchas": st.captchas,
                "waf_blocks": st.waf_blocks,
                "rate_limits": st.rate_limits,
                "auth_walls": st.auth_walls,
                "soft_404s": st.soft_404s,
                "last_kind": st.last_kind,
                "last_provider": st.last_provider,
                "paused_for": round(max(0.0, st.paused_until - now), 1),
                "stopped": st.stopped,
            }
            for host, st in self._hosts.items()
        }


# ---------------------------------------------------------------------------
# Duck-typed integration helpers
# ---------------------------------------------------------------------------


def apply_to_limiter(limiter: Any, host: str, decision: PolicyDecision) -> None:
    """Apply a decision to ``fetcher.HostLimiter`` without importing it."""
    if decision.host_pause > 0 and hasattr(limiter, "pause"):
        try:
            limiter.pause(host, decision.host_pause)
        except Exception:
            pass
    hosts = getattr(limiter, "hosts", None)
    if not isinstance(hosts, dict):
        return
    st = hosts.get(host)
    if st is None:
        return
    if decision.delay_multiplier and decision.delay_multiplier != 1.0:
        base = float(getattr(limiter, "base_delay", 0.0) or 0.0)
        current = float(getattr(st, "delay", base) or 0.0)
        new_delay = current * float(decision.delay_multiplier) + 0.1
        st.delay = max(base, min(float(decision.max_delay), new_delay))
    if decision.concurrency_delta:
        limit = int(getattr(st, "limit", 1) or 1)
        st.limit = max(1, limit + int(decision.concurrency_delta))


def penalize_proxy(
    pool: Any,
    proxy: str | None,
    decision: PolicyDecision,
    *,
    host: str | None = None,
    outcome: str = "host_block",
) -> None:
    """Mark the proxy/host binding unhealthy when the policy asks for rotation.

    Works with the existing ``ProxyPool.report(proxy, ok)`` and with the
    keyword-only ``ProxySessionPool.report(proxy, *, ok=..., host=...,
    outcome=...)``; also calls ``rotate_host(host)`` when available so a
    sticky binding is dropped.
    """
    if not decision.rotate_proxy or pool is None:
        return
    report = getattr(pool, "report", None)
    if callable(report) and proxy:
        try:
            report(proxy, ok=False, outcome=outcome, host=host)
        except TypeError:
            try:
                report(proxy, False)
            except Exception:
                pass
        except Exception:
            pass
    rotate_host = getattr(pool, "rotate_host", None)
    if host and callable(rotate_host):
        try:
            rotate_host(host)
        except Exception:
            pass


def evaluate_response(
    status: int | None,
    headers: Mapping[str, str] | Iterable[tuple[str, str]] | None,
    body: bytes | str | None,
    guard: DetectionGuard,
    host: str,
    *,
    attempt: int = 0,
    has_proxy: bool = False,
) -> tuple[BlockSignal, PolicyDecision]:
    """Convenience: detect a block and feed it to the per-host guard."""
    signal = detect_block(status, headers, body)
    decision = guard.observe(
        host, signal, attempt=attempt, has_proxy=has_proxy
    )
    return signal, decision
