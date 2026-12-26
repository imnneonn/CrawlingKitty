"""Session, cookie and navigation realism for CrawlingKitty.

Self-contained module (stdlib + lxml only) that manages per-session cookie
jars, Referer chains and Fetch Metadata headers, conditional requests
(ETag / Last-Modified), warm-up navigation plans and detection-response
backoff.  It performs no network I/O itself: the fetcher calls
``SessionPool.headers_for`` before a request and ``SessionPool.record_response``
after it, and the engine passes the parent URL as the referrer.

Boundaries: this module only makes ordinary HTTP requests look like coherent
browser sessions and backs off when a site signals rate limiting or a block.
It does not solve CAPTCHAs, bypass authentication or paywalls, or attack sites.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import random
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import urljoin, urlsplit, urlunsplit

DEFAULT_CRAWLER_UA = "CrawlingKitty/1.0 (+local research crawler)"
GENERIC_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5"
CHROME_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,"
    "image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
)
EDGE_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,"
    "*/*;q=0.8,application/signed-exchange;v=b3;q=0.9"
)
FIREFOX_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
SAFARI_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

CHROME_HEADER_ORDER = (
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "Upgrade-Insecure-Requests",
    "User-Agent",
    "Accept",
    "Sec-Fetch-Site",
    "Sec-Fetch-Mode",
    "Sec-Fetch-User",
    "Sec-Fetch-Dest",
    "Referer",
    "Accept-Language",
    "If-None-Match",
    "If-Modified-Since",
    "Cookie",
)
FIREFOX_HEADER_ORDER = (
    "User-Agent",
    "Accept",
    "Accept-Language",
    "Upgrade-Insecure-Requests",
    "Sec-Fetch-Dest",
    "Sec-Fetch-Mode",
    "Sec-Fetch-Site",
    "Sec-Fetch-User",
    "Referer",
    "Priority",
    "Te",
    "If-None-Match",
    "If-Modified-Since",
    "Cookie",
)
SAFARI_HEADER_ORDER = (
    "sec-fetch-dest",
    "user-agent",
    "accept",
    "sec-fetch-site",
    "sec-fetch-mode",
    "referer",
    "accept-language",
    "if-none-match",
    "if-modified-since",
    "cookie",
)
GENERIC_HEADER_ORDER = (
    "User-Agent",
    "Accept",
    "Accept-Language",
    "Referer",
    "If-None-Match",
    "If-Modified-Since",
    "Cookie",
)

_HEADER_CANON = {
    "user-agent": "User-Agent",
    "accept": "Accept",
    "accept-language": "Accept-Language",
    "accept-encoding": "Accept-Encoding",
    "referer": "Referer",
    "cookie": "Cookie",
    "if-none-match": "If-None-Match",
    "if-modified-since": "If-Modified-Since",
    "upgrade-insecure-requests": "Upgrade-Insecure-Requests",
    "sec-fetch-site": "Sec-Fetch-Site",
    "sec-fetch-mode": "Sec-Fetch-Mode",
    "sec-fetch-user": "Sec-Fetch-User",
    "sec-fetch-dest": "Sec-Fetch-Dest",
    "sec-ch-ua": "sec-ch-ua",
    "sec-ch-ua-mobile": "sec-ch-ua-mobile",
    "sec-ch-ua-platform": "sec-ch-ua-platform",
    "priority": "Priority",
    "te": "Te",
    "origin": "Origin",
}

_DEST_MODE = {
    "document": "navigate",
    "iframe": "navigate",
    "frame": "navigate",
    "style": "no-cors",
    "script": "no-cors",
    "image": "no-cors",
    "font": "no-cors",
    "empty": "cors",
}

_DEST_ACCEPT = {
    "style": "text/css,*/*;q=0.1",
    "script": "*/*",
    "image": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
    "font": "*/*",
}

_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "ne.jp", "com.br", "com.cn", "com.mx", "co.in",
    "co.za", "com.tr", "com.sg", "com.hk", "com.tw", "co.kr",
}


# --------------------------------------------------------------------- URLs
def _split(url: str | None):
    try:
        return urlsplit((url or "").strip())
    except ValueError:
        return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def host_of(url: str) -> str:
    parts = _split(url)
    if parts is None or not parts.hostname:
        return ""
    return parts.hostname.lower()


def origin_of(url: str) -> str:
    parts = _split(url)
    if parts is None or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return ""
    scheme = parts.scheme.lower()
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    default = 443 if scheme == "https" else 80
    if port is not None and port != default:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def origin_root(url: str) -> str:
    origin = origin_of(url)
    return origin + "/" if origin else ""


def _clean_url(url: str) -> str:
    parts = _split(url)
    if parts is None:
        return url
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    netloc = host
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is not None:
        default = 443 if scheme == "https" else 80 if scheme == "http" else None
        if port != default:
            netloc = f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def _site_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    if not host or _is_ip(host) or "." not in host:
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def same_origin(a: str, b: str) -> bool:
    oa = origin_of(a)
    return bool(oa) and oa == origin_of(b)


def same_site(a: str, b: str) -> bool:
    pa, pb = _split(a), _split(b)
    if pa is None or pb is None or not pa.hostname or not pb.hostname:
        return False
    if pa.scheme.lower() != pb.scheme.lower():
        return False
    return _site_domain(pa.hostname) == _site_domain(pb.hostname)


def referer_for(referrer: str | None, target: str, policy: str = "strict-origin-when-cross-origin") -> str | None:
    """Return the ``Referer`` header value for *target* given *referrer*."""
    ref, tgt = _split(referrer), _split(target)
    if ref is None or tgt is None:
        return None
    if ref.scheme.lower() not in ("http", "https") or not ref.hostname:
        return None
    if tgt.scheme.lower() not in ("http", "https") or not tgt.hostname:
        return None
    policy = (policy or "strict-origin-when-cross-origin").lower()
    if policy == "no-referrer":
        return None
    full = _clean_url(referrer or "")
    if policy == "unsafe-url":
        return full
    if policy == "origin":
        return origin_of(referrer or "") + "/"
    if policy == "same-origin":
        return full if same_origin(referrer or "", target) else None
    if policy == "no-referrer-when-downgrade":
        if ref.scheme.lower() == "https" and tgt.scheme.lower() != "https":
            return None
        return full
    if policy == "origin-when-cross-origin":
        return full if same_origin(referrer or "", target) else origin_of(referrer or "") + "/"
    if same_origin(referrer or "", target):
        return full
    if ref.scheme.lower() == "https" and tgt.scheme.lower() != "https":
        return None
    return origin_of(referrer or "") + "/"


def site_relation(referrer: str | None, target: str) -> str:
    """Return the ``Sec-Fetch-Site`` value for a request from *referrer*."""
    ref = _split(referrer)
    if ref is None or ref.scheme.lower() not in ("http", "https") or not ref.hostname:
        return "none"
    if same_origin(referrer or "", target):
        return "same-origin"
    if same_site(referrer or "", target):
        return "same-site"
    return "cross-site"


# ----------------------------------------------------------------- profiles
@dataclass(frozen=True)
class BrowserProfile:
    """Coherent header set for one browser family (or the honest generic UA)."""

    name: str
    family: str
    user_agent: str
    accept: str
    accept_language: str = "en-US,en;q=0.9"
    accept_encoding: str = "gzip, deflate, br, zstd"
    sec_ch_ua: str | None = None
    sec_ch_ua_mobile: str | None = None
    sec_ch_ua_platform: str | None = None
    send_client_hints: bool = False
    send_fetch_metadata: bool = True
    send_sec_fetch_user: bool = True
    upgrade_insecure_requests: bool = True
    static_headers: tuple[tuple[str, str], ...] = ()
    header_order: tuple[str, ...] = GENERIC_HEADER_ORDER


def _version_from(name: str, prefix: str, default: int) -> int:
    match = re.search(re.escape(prefix) + r"(\d+)", name)
    return int(match.group(1)) if match else default


def _safari_version(name: str) -> str:
    if name in ("safari", "safari_beta"):
        return "26.0.1"
    if name in ("safari_ios", "safari_ios_beta"):
        return "26.0"
    match = re.search(r"safari(\d+)", name)
    if not match:
        return "26.0.1"
    digits = match.group(1)
    if len(digits) == 2:
        return f"{digits}.0"
    if len(digits) == 3:
        return f"{digits[:2]}.{digits[2]}"
    return f"{digits[:2]}.{digits[2]}.{digits[3:]}"


def profile_for(
    impersonate: str | None = None,
    user_agent: str | None = None,
    accept_language: str | None = None,
) -> BrowserProfile:
    """Build a header profile coherent with curl_cffi's *impersonate* target.

    With no impersonation the profile stays honest: the configured crawler UA,
    no ``Sec-Fetch-*`` headers and no client hints.
    """
    imp = (impersonate or "").strip().lower()
    lang = accept_language or "en-US,en;q=0.9"
    ua_override = (user_agent or "").strip() or None

    if not imp:
        return BrowserProfile(
            name="generic",
            family="generic",
            user_agent=ua_override or DEFAULT_CRAWLER_UA,
            accept=GENERIC_ACCEPT,
            accept_language=lang,
            send_client_hints=False,
            send_fetch_metadata=False,
            send_sec_fetch_user=False,
            upgrade_insecure_requests=False,
            header_order=GENERIC_HEADER_ORDER,
        )

    if imp.startswith("chrome"):
        mobile = imp == "chrome_android"
        version = 131 if mobile else _version_from(imp, "chrome", 150)
        if mobile:
            ua = (
                "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
                f"(KHTML, like Gecko) Chrome/{version}.0.0.0 Mobile Safari/537.36"
            )
            platform, mobile_flag = "Android", "?1"
        else:
            ua = (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                f"(KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36"
            )
            platform, mobile_flag = "macOS", "?0"
        return BrowserProfile(
            name=imp,
            family="chrome",
            user_agent=ua_override or ua,
            accept=CHROME_ACCEPT,
            accept_language=lang,
            sec_ch_ua=f'"Not;A=Brand";v="8", "Chromium";v="{version}", "Google Chrome";v="{version}"',
            sec_ch_ua_mobile=mobile_flag,
            sec_ch_ua_platform=f'"{platform}"',
            send_client_hints=True,
            send_fetch_metadata=True,
            send_sec_fetch_user=True,
            upgrade_insecure_requests=True,
            header_order=CHROME_HEADER_ORDER,
        )

    if imp.startswith("edge"):
        if imp == "edge":
            version = 101
            ua = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/101.0.4951.64 Safari/537.36 Edg/101.0.1210.47"
            )
            sec_ch_ua = '" Not A;Brand";v="99", "Chromium";v="101", "Microsoft Edge";v="101"'
            accept = EDGE_ACCEPT
        else:
            version = _version_from(imp, "edge", 101)
            ua = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                f"(KHTML, like Gecko) Chrome/{version}.0.0.0 Safari/537.36 Edg/{version}.0.0.0"
            )
            sec_ch_ua = f'" Not A;Brand";v="99", "Chromium";v="{version}", "Microsoft Edge";v="{version}"'
            accept = CHROME_ACCEPT
        return BrowserProfile(
            name=imp,
            family="edge",
            user_agent=ua_override or ua,
            accept=accept,
            accept_language=lang,
            sec_ch_ua=sec_ch_ua,
            sec_ch_ua_mobile="?0",
            sec_ch_ua_platform='"Windows"',
            send_client_hints=True,
            send_fetch_metadata=True,
            send_sec_fetch_user=True,
            upgrade_insecure_requests=True,
            header_order=CHROME_HEADER_ORDER,
        )

    if imp.startswith("firefox") or imp.startswith("tor"):
        version = 145 if imp.startswith("tor") else _version_from(imp, "firefox", 147)
        ua = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:"
            f"{version}.0) Gecko/20100101 Firefox/{version}.0"
        )
        return BrowserProfile(
            name=imp,
            family="firefox",
            user_agent=ua_override or ua,
            accept=FIREFOX_ACCEPT,
            accept_language=lang,
            send_client_hints=False,
            send_fetch_metadata=True,
            send_sec_fetch_user=True,
            upgrade_insecure_requests=True,
            static_headers=(("Priority", "u=0, i"), ("Te", "trailers")),
            header_order=FIREFOX_HEADER_ORDER,
        )

    if imp.startswith("safari"):
        version = _safari_version(imp)
        ios = imp.startswith("safari_ios")
        if ios:
            ua = (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
                f"(KHTML, like Gecko) Version/{version} Mobile/15E148 Safari/604.1"
            )
        else:
            ua = (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                f"(KHTML, like Gecko) Version/{version} Safari/605.1.15"
            )
        return BrowserProfile(
            name=imp,
            family="safari",
            user_agent=ua_override or ua,
            accept=SAFARI_ACCEPT,
            accept_language=lang,
            accept_encoding="gzip, deflate, br",
            send_client_hints=False,
            send_fetch_metadata=True,
            send_sec_fetch_user=False,
            upgrade_insecure_requests=False,
            header_order=SAFARI_HEADER_ORDER,
        )

    return BrowserProfile(
        name=imp,
        family="generic",
        user_agent=ua_override or DEFAULT_CRAWLER_UA,
        accept=GENERIC_ACCEPT,
        accept_language=lang,
        send_client_hints=False,
        send_fetch_metadata=False,
        send_sec_fetch_user=False,
        upgrade_insecure_requests=False,
        header_order=GENERIC_HEADER_ORDER,
    )


def accept_for_dest(profile: BrowserProfile, dest: str) -> str:
    dest = (dest or "document").lower()
    if dest in ("document", "iframe", "frame"):
        return profile.accept
    return _DEST_ACCEPT.get(dest, "*/*")


def navigation_headers(
    profile: BrowserProfile,
    url: str,
    *,
    referrer: str | None = None,
    direct: bool = False,
    dest: str = "document",
    method: str = "GET",
    user_initiated: bool = True,
    conditional: Mapping[str, str] | None = None,
    cookie: str | None = None,
    extra: Mapping[str, str] | None = None,
    referer_header: str | None = None,
) -> dict[str, str]:
    """Build an ordered, browser-shaped header dict for one request.

    ``referer_header`` pins the ``Referer`` value across redirect hops (browsers
    keep the original header), while ``Sec-Fetch-Site`` is still derived from
    the original ``referrer`` and the current hop URL.
    """
    parts = _split(url)
    if parts is None or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not an http(s) URL: {url!r}")
    scheme = parts.scheme.lower()
    method = (method or "GET").upper()
    dest = (dest or "document").lower()
    mode = _DEST_MODE.get(dest, "no-cors")

    referer_value: str | None = None
    site = "none"
    if not direct and (referrer or referer_header):
        referer_value = referer_header if referer_header is not None else referer_for(referrer, url)
        site = site_relation(referrer, url) if referrer else "none"

    values: dict[str, str] = {}
    values["user-agent"] = profile.user_agent
    values["accept"] = accept_for_dest(profile, dest)
    values["accept-language"] = profile.accept_language

    if profile.send_client_hints and scheme == "https":
        if profile.sec_ch_ua:
            values["sec-ch-ua"] = profile.sec_ch_ua
        if profile.sec_ch_ua_mobile:
            values["sec-ch-ua-mobile"] = profile.sec_ch_ua_mobile
        if profile.sec_ch_ua_platform:
            values["sec-ch-ua-platform"] = profile.sec_ch_ua_platform

    if profile.upgrade_insecure_requests and dest in ("document", "iframe", "frame") and method in ("GET", "HEAD"):
        values["upgrade-insecure-requests"] = "1"

    if profile.send_fetch_metadata:
        values["sec-fetch-site"] = site
        values["sec-fetch-mode"] = mode
        if mode == "navigate" and user_initiated and profile.send_sec_fetch_user:
            values["sec-fetch-user"] = "?1"
        values["sec-fetch-dest"] = dest

    if referer_value:
        values["referer"] = referer_value

    for name, value in profile.static_headers:
        values[name.lower()] = value

    if conditional and method in ("GET", "HEAD"):
        for name, value in conditional.items():
            key = str(name).lower()
            if key in ("if-none-match", "if-modified-since") and value:
                values[key] = str(value)

    if cookie:
        values["cookie"] = cookie

    extra_names: dict[str, str] = {}
    if extra:
        for name, value in extra.items():
            key = str(name).lower()
            values[key] = str(value)
            extra_names[key] = str(name)

    ordered: dict[str, str] = {}
    seen: set[str] = set()
    for name in profile.header_order:
        key = name.lower()
        if key in values and key not in seen:
            ordered[name] = values[key]
            seen.add(key)
    for key, value in values.items():
        if key not in seen:
            ordered[extra_names.get(key, _HEADER_CANON.get(key, key))] = value
            seen.add(key)
    return ordered


# --------------------------------------------------------------- cookie jar
_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_COOKIE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_COMBINED_SET_COOKIE_RE = re.compile(r",\s*(?=[^;,=\s]+=)")


def _default_cookie_path(request_path: str) -> str:
    if not request_path or not request_path.startswith("/"):
        return "/"
    if request_path.count("/") <= 1:
        return "/"
    return request_path[: request_path.rfind("/")]


def _path_match(request_path: str, cookie_path: str) -> bool:
    if request_path == cookie_path:
        return True
    if request_path.startswith(cookie_path):
        if cookie_path.endswith("/"):
            return True
        if len(request_path) > len(cookie_path) and request_path[len(cookie_path)] == "/":
            return True
    return False


_PUBLIC_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp",
        "com.au", "net.au", "org.au", "co.nz", "com.br", "com.cn", "com.hk",
        "com.tw", "com.sg", "com.my", "com.ph", "com.vn", "co.id", "co.in",
        "co.kr", "co.za", "co.il", "co.th", "com.tr", "com.mx", "com.ar",
        "com.pl", "com.ua", "co.at", "or.at", "github.io", "appspot.com",
    }
)


def _domain_match(host: str, domain: str) -> bool:
    if host == domain:
        return True
    return not _is_ip(host) and host.endswith("." + domain)


@dataclass
class Cookie:
    name: str
    value: str
    domain: str
    path: str
    host_only: bool
    secure: bool = False
    http_only: bool = False
    expires: float | None = None
    created: float = 0.0
    last_access: float = 0.0


class CookieJar:
    """Small RFC 6265-style cookie jar scoped to one logical session."""

    def __init__(
        self,
        *,
        max_cookies_per_domain: int = 50,
        max_cookies_total: int = 3000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.max_cookies_per_domain = max(1, int(max_cookies_per_domain))
        self.max_cookies_total = max(1, int(max_cookies_total))
        self._clock = clock
        self._cookies: dict[tuple[str, str, str], Cookie] = {}

    def __len__(self) -> int:
        return len(self._cookies)

    def __bool__(self) -> bool:
        return bool(self._cookies)

    def _now(self, now: float | None) -> float:
        return self._clock() if now is None else now

    def clear(self) -> None:
        self._cookies.clear()

    def update_from_set_cookie(self, values: Iterable[str] | str, request_url: str, now: float | None = None) -> int:
        if isinstance(values, str):
            values = [values]
        changed = 0
        for raw in values or []:
            if self._set_one(str(raw), request_url, now):
                changed += 1
        return changed

    def _set_one(self, header: str, request_url: str, now: float | None = None) -> bool:
        parts = _split(request_url)
        if parts is None or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return False
        now = self._now(now)
        segments = header.split(";")
        first = segments[0].strip()
        if "=" not in first:
            return False
        name, value = first.split("=", 1)
        name, value = name.strip(), value.strip()
        if not name or not _COOKIE_NAME_RE.match(name):
            return False
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        if _COOKIE_CTRL_RE.search(value):
            return False

        attrs: dict[str, str] = {}
        for segment in segments[1:]:
            segment = segment.strip()
            if not segment:
                continue
            if "=" in segment:
                key, val = segment.split("=", 1)
                attrs.setdefault(key.strip().lower(), val.strip())
            else:
                attrs.setdefault(segment.lower(), "")

        host = parts.hostname.lower()
        scheme = parts.scheme.lower()
        domain_attr = attrs.get("domain", "").strip().lower().lstrip(".")
        if domain_attr:
            if _is_ip(host):
                if domain_attr != host:
                    return False
            elif not _domain_match(host, domain_attr):
                return False
            elif "." not in domain_attr or domain_attr in _PUBLIC_SUFFIXES:
                return False
            domain, host_only = domain_attr, False
        else:
            domain, host_only = host, True

        path_attr = attrs.get("path", "")
        path = path_attr if path_attr.startswith("/") else _default_cookie_path(parts.path or "/")
        secure = "secure" in attrs
        if secure and scheme != "https":
            return False
        if name.startswith("__Secure-") and not (secure and scheme == "https"):
            return False
        if name.startswith("__Host-") and not (secure and host_only and path == "/"):
            return False

        expires: float | None = None
        max_age_raw = attrs.get("max-age")
        if max_age_raw is not None:
            try:
                max_age = int(max_age_raw.strip())
            except ValueError:
                max_age = None
            if max_age is not None:
                if max_age <= 0:
                    self._cookies.pop((domain, path, name), None)
                    return True
                expires = now + max_age
        if expires is None and "expires" in attrs:
            try:
                dt = parsedate_to_datetime(attrs["expires"])
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                expires = dt.timestamp()
            except (TypeError, ValueError, OverflowError):
                expires = None
            if expires is not None and expires <= now:
                self._cookies.pop((domain, path, name), None)
                return True

        key = (domain, path, name)
        existing = self._cookies.get(key)
        created = existing.created if existing is not None else now
        self._cookies[key] = Cookie(
            name=name,
            value=value,
            domain=domain,
            path=path,
            host_only=host_only,
            secure=secure,
            http_only="httponly" in attrs,
            expires=expires,
            created=created,
            last_access=now,
        )
        self._enforce_limits(domain)
        return True

    def _enforce_limits(self, domain: str) -> None:
        domain_keys = [key for key in self._cookies if key[0] == domain]
        if len(domain_keys) > self.max_cookies_per_domain:
            domain_keys.sort(key=lambda key: self._cookies[key].created)
            for key in domain_keys[: len(domain_keys) - self.max_cookies_per_domain]:
                self._cookies.pop(key, None)
        if len(self._cookies) > self.max_cookies_total:
            keys = sorted(
                self._cookies,
                key=lambda key: (self._cookies[key].last_access, self._cookies[key].created),
            )
            for key in keys[: len(self._cookies) - self.max_cookies_total]:
                self._cookies.pop(key, None)

    def cookie_header(self, url: str, now: float | None = None) -> str:
        parts = _split(url)
        if parts is None or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return ""
        now = self._now(now)
        host = parts.hostname.lower()
        scheme = parts.scheme.lower()
        path = parts.path or "/"
        matched: list[Cookie] = []
        expired: list[tuple[str, str, str]] = []
        for key, cookie in self._cookies.items():
            if cookie.expires is not None and cookie.expires <= now:
                expired.append(key)
                continue
            if cookie.secure and scheme != "https":
                continue
            if cookie.host_only:
                if host != cookie.domain:
                    continue
            elif not _domain_match(host, cookie.domain):
                continue
            if not _path_match(path, cookie.path):
                continue
            matched.append(cookie)
        for key in expired:
            self._cookies.pop(key, None)
        matched.sort(key=lambda cookie: (-len(cookie.path), cookie.created))
        for cookie in matched:
            cookie.last_access = now
        return "; ".join(f"{cookie.name}={cookie.value}" for cookie in matched)

    def snapshot(self) -> list[dict[str, Any]]:
        now = self._clock()
        return [
            {
                "name": cookie.name,
                "domain": cookie.domain,
                "path": cookie.path,
                "host_only": cookie.host_only,
                "secure": cookie.secure,
                "http_only": cookie.http_only,
                "expires_in": None if cookie.expires is None else round(max(0.0, cookie.expires - now), 1),
            }
            for cookie in self._cookies.values()
        ]


def split_combined_set_cookie(value: str) -> list[str]:
    """Split a comma-joined ``Set-Cookie`` header without breaking ``Expires``."""
    if not value:
        return []
    return [part.strip() for part in _COMBINED_SET_COOKIE_RE.split(value) if part.strip()]


def set_cookie_values(headers: Any) -> list[str]:
    """Extract individual ``Set-Cookie`` values from any header container."""
    if headers is None:
        return []
    get_list = getattr(headers, "get_list", None)
    if callable(get_list):
        try:
            values = get_list("set-cookie")
            if values:
                return [str(value) for value in values]
        except Exception:
            pass
    raw: Any = None
    items = getattr(headers, "items", None)
    if callable(items):
        try:
            for key, value in items():
                if str(key).lower() == "set-cookie":
                    raw = value
                    break
        except Exception:
            raw = None
    else:
        try:
            for key, value in headers:
                if str(key).lower() == "set-cookie":
                    raw = value
                    break
        except Exception:
            raw = None
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(value) for value in raw]
    return split_combined_set_cookie(str(raw))


def normalize_headers(headers: Any) -> dict[str, str]:
    """Lower-case a header container into a plain dict (drops ``Set-Cookie``)."""
    out: dict[str, str] = {}
    if headers is None:
        return out
    items = getattr(headers, "items", None)
    if callable(items):
        try:
            for key, value in items():
                name = str(key).lower()
                if name != "set-cookie":
                    out[name] = str(value)
            return out
        except Exception:
            pass
    try:
        for key, value in headers:
            name = str(key).lower()
            if name != "set-cookie":
                out[name] = str(value)
    except Exception:
        pass
    return out


# --------------------------------------------------------- conditional cache
@dataclass
class CacheEntry:
    etag: str | None = None
    last_modified: str | None = None
    body: bytes | None = None
    content_type: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    stored_at: float = 0.0
    checked_at: float = 0.0
    hits: int = 0


@dataclass(frozen=True)
class CachedResponse:
    url: str
    body: bytes
    headers: dict[str, str]
    content_type: str
    etag: str | None = None
    last_modified: str | None = None


class ConditionalCache:
    """Per-session ETag / Last-Modified store with an optional body cache."""

    def __init__(
        self,
        *,
        max_entries: int = 2000,
        max_body_bytes: int = 512 * 1024,
        max_total_bytes: int = 32 * 1024 * 1024,
        require_body: bool = True,
        enabled: bool = True,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.max_entries = max(1, int(max_entries))
        self.max_body_bytes = max(0, int(max_body_bytes))
        self.max_total_bytes = max(0, int(max_total_bytes))
        self.require_body = bool(require_body)
        self.enabled = bool(enabled)
        self._clock = clock
        self._entries: OrderedDict[tuple[str, str], CacheEntry] = OrderedDict()
        self._total_bytes = 0

    def __len__(self) -> int:
        return len(self._entries)

    def _drop(self, key: tuple[str, str]) -> None:
        entry = self._entries.pop(key, None)
        if entry is not None and entry.body is not None:
            self._total_bytes = max(0, self._total_bytes - len(entry.body))

    def _evict(self) -> None:
        while self._entries and (
            len(self._entries) > self.max_entries or self._total_bytes > self.max_total_bytes
        ):
            _, entry = self._entries.popitem(last=False)
            if entry.body is not None:
                self._total_bytes = max(0, self._total_bytes - len(entry.body))

    def clear(self) -> None:
        self._entries.clear()
        self._total_bytes = 0

    def conditional_headers(self, sid: str, url: str, method: str = "GET") -> dict[str, str]:
        if not self.enabled or (method or "GET").upper() not in ("GET", "HEAD"):
            return {}
        key = (sid or "", url)
        entry = self._entries.get(key)
        if entry is None:
            return {}
        if self.require_body and entry.body is None:
            return {}
        out: dict[str, str] = {}
        if entry.etag:
            out["If-None-Match"] = entry.etag
        if entry.last_modified:
            out["If-Modified-Since"] = entry.last_modified
        if out:
            self._entries.move_to_end(key)
        return out

    def store(
        self,
        sid: str,
        url: str,
        status: int | None,
        headers: Any = None,
        body: bytes | None = b"",
        method: str = "GET",
    ) -> None:
        if not self.enabled:
            return
        method = (method or "GET").upper()
        if method not in ("GET", "HEAD"):
            return
        key = (sid or "", url)
        h = normalize_headers(headers)
        now = self._clock()

        if status == 304:
            entry = self._entries.get(key)
            if entry is not None:
                if h.get("etag"):
                    entry.etag = h["etag"]
                if h.get("last-modified"):
                    entry.last_modified = h["last-modified"]
                entry.checked_at = now
                self._entries.move_to_end(key)
            return

        if status in (200, 203):
            cache_control = h.get("cache-control", "").lower()
            if "no-store" in cache_control:
                self._drop(key)
                return
            vary = [part.strip() for part in h.get("vary", "").split(",")]
            if "*" in vary:
                self._drop(key)
                return
            etag = h.get("etag") or None
            last_modified = h.get("last-modified") or None
            if not etag and not last_modified:
                self._drop(key)
                return
            if method == "HEAD" and self.require_body:
                return
            data: bytes | None = None
            if method == "GET" and body:
                data = bytes(body)
                if len(data) > self.max_body_bytes:
                    data = None
            if self.require_body and data is None:
                self._drop(key)
                return
            stored_headers = {
                name: h[name]
                for name in (
                    "content-type",
                    "content-language",
                    "cache-control",
                    "expires",
                    "etag",
                    "last-modified",
                )
                if name in h
            }
            self._drop(key)
            entry = CacheEntry(
                etag=etag,
                last_modified=last_modified,
                body=data,
                content_type=h.get("content-type", ""),
                headers=stored_headers,
                stored_at=now,
                checked_at=now,
            )
            self._entries[key] = entry
            self._total_bytes += len(data) if data else 0
            self._entries.move_to_end(key)
            self._evict()
            return

        if status in (404, 410):
            self._drop(key)

    def resolve_304(self, sid: str, url: str, headers: Any = None) -> CachedResponse | None:
        key = (sid or "", url)
        entry = self._entries.get(key)
        if entry is None or entry.body is None:
            return None
        h = normalize_headers(headers)
        merged = dict(entry.headers)
        for name in (
            "content-type",
            "content-language",
            "cache-control",
            "expires",
            "etag",
            "last-modified",
            "date",
            "vary",
        ):
            if name in h:
                merged[name] = h[name]
        if not merged.get("content-type") and entry.content_type:
            merged["content-type"] = entry.content_type
        if h.get("etag"):
            entry.etag = h["etag"]
            merged["etag"] = h["etag"]
        if h.get("last-modified"):
            entry.last_modified = h["last-modified"]
            merged["last-modified"] = h["last-modified"]
        entry.checked_at = self._clock()
        entry.hits += 1
        self._entries.move_to_end(key)
        return CachedResponse(
            url=url,
            body=entry.body,
            headers=merged,
            content_type=merged.get("content-type", entry.content_type),
            etag=entry.etag,
            last_modified=entry.last_modified,
        )

    def drop(self, sid: str, url: str) -> None:
        self._drop((sid or "", url))

    def stats(self) -> dict[str, int]:
        return {
            "entries": len(self._entries),
            "bytes": self._total_bytes,
            "hits": sum(entry.hits for entry in self._entries.values()),
        }

    def save(self, path: str) -> None:
        payload = {"version": 1, "entries": []}
        for (sid, url), entry in self._entries.items():
            payload["entries"].append(
                {
                    "sid": sid,
                    "url": url,
                    "etag": entry.etag,
                    "last_modified": entry.last_modified,
                    "body": base64.b64encode(entry.body).decode("ascii") if entry.body is not None else None,
                    "content_type": entry.content_type,
                    "headers": dict(entry.headers),
                    "stored_at": entry.stored_at,
                    "checked_at": entry.checked_at,
                    "hits": entry.hits,
                }
            )
        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        os.replace(tmp, path)

    def load(self, path: str) -> int:
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        self.clear()
        count = 0
        for raw in payload.get("entries", []):
            try:
                sid = str(raw.get("sid", ""))
                url = str(raw.get("url", ""))
                if not url:
                    continue
                body = base64.b64decode(raw["body"]) if raw.get("body") else None
                if body is not None and len(body) > self.max_body_bytes:
                    body = None
                if self.require_body and body is None:
                    continue
                entry = CacheEntry(
                    etag=raw.get("etag"),
                    last_modified=raw.get("last_modified"),
                    body=body,
                    content_type=str(raw.get("content_type", "")),
                    headers={str(k): str(v) for k, v in (raw.get("headers") or {}).items()},
                    stored_at=float(raw.get("stored_at") or 0.0),
                    checked_at=float(raw.get("checked_at") or 0.0),
                    hits=int(raw.get("hits") or 0),
                )
            except (KeyError, TypeError, ValueError):
                continue
            self._entries[(sid, url)] = entry
            self._total_bytes += len(body) if body else 0
            count += 1
        self._evict()
        return count


# ------------------------------------------------------ detection responses
@dataclass(frozen=True)
class ResponseDecision:
    status: int | None
    kind: str
    retryable: bool
    retire_session: bool
    retry_after: float | None
    backoff_seconds: float
    reason: str = ""
    soft_block: bool = False
    cached_response: CachedResponse | None = None


def retry_after_seconds(value: Any) -> float | None:
    if value is None:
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


_CHALLENGE_BODY_MARKERS = (
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "checking your browser before accessing",
    "incapsula incident id",
    "request unsuccessful. incapsula",
    "px-captcha",
    "captcha-delivery.com",
    "the requested url was rejected. please consult with your administrator",
    "please verify you are a human",
    "verify you are human",
)


def is_challenge_page(headers: Any = None, body: Any = None) -> bool:
    """Conservative soft-block classifier (strong markers only)."""
    h = normalize_headers(headers)
    if "challenge" in h.get("cf-mitigated", "").lower():
        return True
    if h.get("x-amzn-waf-action", "").lower() in ("captcha", "challenge"):
        return True
    if "challenge" in h.get("x-vercel-mitigated", "").lower():
        return True
    if not body:
        return False
    if isinstance(body, bytes):
        text = body[:16384].decode("utf-8", "ignore")
    else:
        text = str(body)[:16384]
    low = text.lower()
    if not low.strip():
        return False
    if "just a moment" in low and any(
        marker in low
        for marker in ("cf-chl", "challenge-platform", "enable javascript and cookies", "cloudflare")
    ):
        return True
    for marker in _CHALLENGE_BODY_MARKERS:
        if marker in low:
            return True
    if "are you a robot" in low and any(marker in low for marker in ("captcha", "verify", "cloudflare")):
        return True
    if "access denied" in low and ("reference #" in low or "akamai" in h.get("server", "").lower()):
        return True
    if "ddos-guard" in low and ("checking" in low or "ddos-guard" in h.get("server", "").lower()):
        return True
    return False


def assess_response(
    status: int | None,
    headers: Any = None,
    body: Any = None,
    *,
    attempt: int = 0,
    rng: Any = None,
    base_backoff: float = 1.0,
    max_backoff: float = 60.0,
) -> ResponseDecision:
    """Classify a response and recommend backoff / session retirement."""
    rng = rng or random
    h = normalize_headers(headers)
    retry_after = retry_after_seconds(h.get("retry-after"))
    attempt = max(0, int(attempt))

    def backoff(base: float, cap: float | None = None) -> float:
        ceiling = max(0.0, min(float(cap if cap is not None else max_backoff), float(max_backoff)))
        return round(rng.uniform(0.5, 1.0) * min(ceiling, base * (2**attempt)), 3)

    if status is None:
        return ResponseDecision(
            status=None,
            kind="transient",
            retryable=True,
            retire_session=False,
            retry_after=None,
            backoff_seconds=backoff(base_backoff),
            reason="network_error",
        )
    status = int(status)

    if status == 304:
        return ResponseDecision(
            status=status,
            kind="not_modified",
            retryable=False,
            retire_session=False,
            retry_after=None,
            backoff_seconds=0.0,
            reason="not_modified",
        )

    if 200 <= status < 300:
        if is_challenge_page(h, body):
            return ResponseDecision(
                status=status,
                kind="challenge",
                retryable=True,
                retire_session=True,
                retry_after=retry_after,
                backoff_seconds=retry_after if retry_after is not None else backoff(5.0),
                reason="soft_block_challenge",
                soft_block=True,
            )
        return ResponseDecision(
            status=status,
            kind="ok",
            retryable=False,
            retire_session=False,
            retry_after=None,
            backoff_seconds=0.0,
            reason="ok",
        )

    if status == 429:
        return ResponseDecision(
            status=status,
            kind="rate_limited",
            retryable=True,
            retire_session=False,
            retry_after=retry_after,
            backoff_seconds=retry_after if retry_after is not None else backoff(2.0),
            reason="rate_limited",
        )

    if status in (401, 403, 407, 451):
        return ResponseDecision(
            status=status,
            kind="blocked",
            retryable=False,
            retire_session=True,
            retry_after=retry_after,
            backoff_seconds=retry_after if retry_after is not None else backoff(5.0),
            reason=f"http_{status}",
        )

    if status == 503:
        if is_challenge_page(h, body):
            return ResponseDecision(
                status=status,
                kind="challenge",
                retryable=True,
                retire_session=True,
                retry_after=retry_after,
                backoff_seconds=retry_after if retry_after is not None else backoff(5.0),
                reason="soft_block_challenge",
                soft_block=True,
            )
        return ResponseDecision(
            status=status,
            kind="transient",
            retryable=True,
            retire_session=False,
            retry_after=retry_after,
            backoff_seconds=retry_after if retry_after is not None else backoff(base_backoff),
            reason="http_503",
        )

    if status in (408, 425, 500, 502, 504) or status >= 500:
        return ResponseDecision(
            status=status,
            kind="transient",
            retryable=True,
            retire_session=False,
            retry_after=retry_after,
            backoff_seconds=retry_after if retry_after is not None else backoff(base_backoff),
            reason=f"http_{status}",
        )

    if 300 <= status < 400:
        return ResponseDecision(
            status=status,
            kind="ok",
            retryable=False,
            retire_session=False,
            retry_after=None,
            backoff_seconds=0.0,
            reason="redirect",
        )

    return ResponseDecision(
        status=status,
        kind="client_error",
        retryable=False,
        retire_session=False,
        retry_after=None,
        backoff_seconds=0.0,
        reason=f"http_{status}",
    )


# ------------------------------------------------------------- session pool
def _mask_proxy(proxy: str | None) -> str | None:
    if not proxy:
        return proxy
    text = str(proxy)
    if "://" not in text or "@" not in text:
        return text
    scheme, rest = text.split("://", 1)
    host = rest.rsplit("@", 1)[1]
    return f"{scheme}://***@{host}"


@dataclass
class SessionState:
    id: str
    profile: BrowserProfile
    cookies: CookieJar
    proxy: str | None = None
    host: str = ""
    uses: int = 0
    successes: int = 0
    errors: int = 0
    error_score: float = 0.0
    created_at: float = 0.0
    last_used: float = 0.0
    last_url: str | None = None
    retired: bool = False
    retired_reason: str = ""

    def mark_good(self, decrement: float = 0.5) -> None:
        self.successes += 1
        self.error_score = max(0.0, self.error_score - decrement)

    def mark_bad(self, increment: float = 1.0) -> None:
        self.errors += 1
        self.error_score += increment

    def retire(self, reason: str = "") -> None:
        self.retired = True
        self.retired_reason = reason or "retired"


class SessionPool:
    """Per-host logical sessions: cookie jar + profile + sticky proxy."""

    def __init__(
        self,
        profile: BrowserProfile | Sequence[BrowserProfile] | None = None,
        *,
        impersonate: str | None = None,
        user_agent: str | None = None,
        accept_languages: Sequence[str] | None = None,
        max_sessions: int = 8,
        max_uses: int = 50,
        max_error_score: float = 3.0,
        proxy_allocator: Callable[[], str | None] | None = None,
        conditional_cache: ConditionalCache | None = None,
        rotate_on_block: bool = True,
        rng: Any = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if profile is None:
            base = profile_for(impersonate, user_agent=user_agent)
            profiles = (
                [replace(base, accept_language=lang) for lang in accept_languages]
                if accept_languages
                else [base]
            )
        elif isinstance(profile, BrowserProfile):
            profiles = [profile]
        else:
            profiles = list(profile)
        if not profiles:
            raise ValueError("at least one BrowserProfile is required")
        self.profiles = profiles
        self.max_sessions = max(1, int(max_sessions))
        self.max_uses = max(1, int(max_uses))
        self.max_error_score = max(0.5, float(max_error_score))
        self.proxy_allocator = proxy_allocator
        self.cache = conditional_cache if conditional_cache is not None else ConditionalCache()
        self.rotate_on_block = bool(rotate_on_block)
        self.rng = rng or random.Random()
        self._clock = clock
        self._by_host: dict[str, SessionState] = {}
        self._active: dict[str, SessionState] = {}
        self._counter = 0
        self.retired_count = 0

    def _create(self, host: str) -> SessionState:
        self._counter += 1
        sid = f"s{self._counter}"
        profile = self.profiles[(self._counter - 1) % len(self.profiles)]
        proxy = None
        if self.proxy_allocator is not None:
            try:
                proxy = self.proxy_allocator()
            except Exception:
                proxy = None
        now = self._clock()
        session = SessionState(
            id=sid,
            profile=profile,
            cookies=CookieJar(clock=self._clock),
            proxy=proxy,
            host=host,
            created_at=now,
            last_used=now,
        )
        self._active[sid] = session
        return session

    def _retire(self, session: SessionState, reason: str) -> None:
        if session.retired:
            return
        session.retire(reason)
        self.retired_count += 1
        self._active.pop(session.id, None)
        if self._by_host.get(session.host) is session:
            self._by_host.pop(session.host, None)

    def _evict(self, keep: str) -> None:
        while len(self._active) > self.max_sessions:
            candidates = [s for s in self._active.values() if s.id != keep]
            if not candidates:
                break
            victim = min(candidates, key=lambda s: s.last_used)
            self._retire(victim, "evicted")

    def session_for(self, url_or_host: str, *, new: bool = False) -> SessionState:
        host = host_of(url_or_host) if "://" in (url_or_host or "") else (url_or_host or "").lower()
        if not host:
            host = "_"
        current = self._by_host.get(host)
        if (
            current is not None
            and not new
            and not current.retired
            and current.uses < self.max_uses
            and current.error_score < self.max_error_score
        ):
            current.last_used = self._clock()
            return current
        if current is not None:
            if new:
                reason = "requested"
            elif current.retired:
                reason = current.retired_reason or "retired"
            elif current.uses >= self.max_uses:
                reason = "max_uses"
            else:
                reason = "error_score"
            self._retire(current, reason)
        session = self._create(host)
        self._by_host[host] = session
        self._evict(keep=session.id)
        return session

    def headers_for(
        self,
        session: SessionState,
        url: str,
        *,
        method: str = "GET",
        referrer: str | None = None,
        direct: bool = False,
        dest: str = "document",
        user_initiated: bool = True,
        conditional: bool = True,
        extra: Mapping[str, str] | None = None,
        referer_header: str | None = None,
    ) -> dict[str, str]:
        cond = self.cache.conditional_headers(session.id, url, method) if conditional else {}
        cookie = session.cookies.cookie_header(url)
        return navigation_headers(
            session.profile,
            url,
            referrer=referrer,
            direct=direct,
            dest=dest,
            method=method,
            user_initiated=user_initiated,
            conditional=cond,
            cookie=cookie,
            extra=extra,
            referer_header=referer_header,
        )

    def record_response(
        self,
        session: SessionState,
        url: str,
        *,
        status: int | None,
        headers: Any = None,
        body: bytes | None = None,
        method: str = "GET",
        attempt: int = 0,
        rng: Any = None,
    ) -> ResponseDecision:
        now = self._clock()
        values = set_cookie_values(headers)
        if values:
            session.cookies.update_from_set_cookie(values, url, now=now)
        self.cache.store(session.id, url, status, headers, body if body is not None else b"", method)
        session.uses += 1
        session.last_used = now
        session.last_url = url
        decision = assess_response(status, headers, body, attempt=attempt, rng=rng or self.rng)
        if decision.kind in ("ok", "not_modified"):
            session.mark_good()
        elif decision.kind == "transient":
            session.mark_bad(1.0)
        elif decision.kind in ("blocked", "challenge"):
            session.mark_bad(2.0)
            if self.rotate_on_block and decision.retire_session:
                self._retire(session, decision.reason or decision.kind)
        if status == 304:
            cached = self.cache.resolve_304(session.id, url, headers)
            if cached is not None:
                decision = replace(decision, cached_response=cached)
        return decision

    def rotate(self, session: SessionState, reason: str = "manual") -> SessionState:
        host = session.host
        self._retire(session, reason)
        return self.session_for(host, new=True)

    def resolve_not_modified(self, session: SessionState | str, url: str, headers: Any = None) -> CachedResponse | None:
        sid = session.id if isinstance(session, SessionState) else str(session)
        return self.cache.resolve_304(sid, url, headers)

    def snapshot(self) -> dict[str, Any]:
        return {
            "sessions": [
                {
                    "id": s.id,
                    "host": s.host,
                    "profile": s.profile.name,
                    "proxy": _mask_proxy(s.proxy),
                    "uses": s.uses,
                    "successes": s.successes,
                    "errors": s.errors,
                    "error_score": round(s.error_score, 2),
                    "cookies": len(s.cookies),
                    "retired": s.retired,
                    "retired_reason": s.retired_reason,
                    "last_url": s.last_url,
                }
                for s in self._active.values()
            ],
            "retired": self.retired_count,
            "cache": self.cache.stats(),
        }


# ------------------------------------------------------------------ warm-up
@dataclass(frozen=True)
class WarmupStep:
    url: str
    referer: str | None = None
    dest: str = "document"
    delay: float = 0.0
    label: str = "navigation"
    user_initiated: bool = True


def subresource_urls(
    html: bytes | str | None,
    base_url: str,
    *,
    kinds: Sequence[str] = ("style", "script"),
    limit: int = 4,
) -> list[tuple[str, str]]:
    """Extract same-origin subresource URLs from *html* in browser priority order."""
    if not html or limit <= 0:
        return []
    try:
        from lxml import html as lxml_html

        doc = lxml_html.fromstring(html)
    except Exception:
        return []
    base_origin = origin_of(base_url)
    if not base_origin:
        return []
    wanted = [kind for kind in kinds if kind in ("style", "script", "image")]
    found: dict[str, list[tuple[str, str]]] = {kind: [] for kind in wanted}

    def add(kind: str, raw: str | None) -> None:
        if kind not in found:
            return
        try:
            absolute = urljoin(base_url, (raw or "").strip())
        except ValueError:
            return
        parts = _split(absolute)
        if parts is None or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return
        clean = _clean_url(absolute)
        if origin_of(clean) != base_origin:
            return
        if any(clean == existing for existing, _ in found[kind]):
            return
        found[kind].append((clean, kind))

    if "style" in found:
        for element in doc.xpath("//link[@href]"):
            rel = (element.get("rel") or "").lower().split()
            if "stylesheet" in rel:
                add("style", element.get("href"))
    if "script" in found:
        for element in doc.xpath("//script[@src]"):
            add("script", element.get("src"))
    if "image" in found:
        for element in doc.xpath("//img[@src]"):
            add("image", element.get("src"))

    out: list[tuple[str, str]] = []
    for kind in wanted:
        for item in found[kind]:
            out.append(item)
            if len(out) >= limit:
                return out
    return out


def warmup_steps(
    seed_url: str,
    *,
    root_first: bool = True,
    html: bytes | str | None = None,
    include_subresources: bool = False,
    max_subresources: int = 4,
    rng: Any = None,
    allowed: Callable[[str], bool] | None = None,
) -> list[WarmupStep]:
    """Plan a browser-like warm-up: origin root, optional subresources, seed."""
    rng = rng or random
    parts = _split(seed_url)
    if parts is None or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return []
    seed = _clean_url(seed_url)
    root = origin_root(seed)
    steps: list[WarmupStep] = []

    def add(
        url: str,
        referer: str | None,
        dest: str,
        delay: float,
        label: str,
        user_initiated: bool,
    ) -> None:
        if allowed is not None and not allowed(url):
            return
        steps.append(
            WarmupStep(
                url=url,
                referer=referer,
                dest=dest,
                delay=round(delay, 3),
                label=label,
                user_initiated=user_initiated,
            )
        )

    if root_first:
        add(root, None, "document", 0.0, "warmup-root", True)
        if include_subresources and html:
            for url, dest in subresource_urls(html, seed, limit=max_subresources):
                add(url, root, dest, rng.uniform(0.03, 0.15), f"warmup-{dest}", False)
        if seed != root:
            add(seed, root, "document", rng.uniform(0.1, 0.4), "warmup-seed", True)
    else:
        add(seed, None, "document", 0.0, "warmup-seed", True)
        if include_subresources and html:
            for url, dest in subresource_urls(html, seed, limit=max_subresources):
                add(url, root, dest, rng.uniform(0.03, 0.15), f"warmup-{dest}", False)
    return steps
