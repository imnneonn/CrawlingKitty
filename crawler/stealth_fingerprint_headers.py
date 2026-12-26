"""Browser fingerprint and header realism for CrawlingKitty.

Produces complete, ordered, internally consistent HTTP header sets for the
browser profiles curl_cffi can impersonate (Chrome, Edge, Firefox, Safari,
Tor), plus an honest crawler profile for non-impersonated runs.

The header table is captured from curl_cffi 0.16.3's native impersonation
targets, so the headers always agree with the TLS/HTTP2 fingerprint of the
target being impersonated.  Optional randomization rotates whole profiles
(headers + impersonate target) or only Accept-Language; it never changes the
declared browser version independently of the TLS fingerprint.

Self-contained: stdlib + optional curl_cffi.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass, replace
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

try:  # pragma: no cover - exercised implicitly when curl_cffi is installed
    from curl_cffi import CurlOpt as _CurlOpt
except Exception:  # pragma: no cover
    _CurlOpt = None

__all__ = [
    "BrowserProfile",
    "CRAWLER_FAMILY",
    "DEFAULT_CRAWLER_ACCEPT",
    "DEFAULT_CRAWLER_ACCEPT_ENCODING",
    "FAMILIES",
    "build_headers",
    "canonical_target",
    "crawler_profile",
    "curl_options_for",
    "get_profile",
    "headers_for",
    "list_profiles",
    "profiles_sharing_tls",
    "random_accept_language",
    "random_profile",
    "sec_fetch_site",
    "validate_headers",
    "validate_profile",
]

CRAWLER_FAMILY = "crawler"
FAMILIES = ("chrome", "edge", "firefox", "safari", "tor", "crawler")
DEFAULT_CRAWLER_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5"
)
DEFAULT_CRAWLER_ACCEPT_ENCODING = "gzip, deflate, br, zstd"
DEFAULT_CRAWLER_USER_AGENT = "CrawlingKitty/1.0 (+local research crawler)"

# Ordered (name, value) pairs captured from curl_cffi 0.16.3's native
# impersonation targets over HTTPS.  One quirk is corrected: chrome131_android
# ships sec-ch-ua-mobile: ?0 with a Mobile UA; real Android Chrome sends ?1.
_NATIVE_HEADERS: dict[str, tuple[tuple[str, str], ...]] = {
    "chrome99": (
        ('sec-ch-ua', '" Not A;Brand";v="99", "Chromium";v="99", "Google Chrome";v="99"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.51 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome100": (
        ('sec-ch-ua', '" Not A;Brand";v="99", "Chromium";v="100", "Google Chrome";v="100"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.4896.75 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome101": (
        ('sec-ch-ua', '" Not A;Brand";v="99", "Chromium";v="101", "Google Chrome";v="101"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/101.0.4951.67 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome104": (
        ('sec-ch-ua', '"Chromium";v="104", " Not A;Brand";v="99", "Google Chrome";v="104"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome107": (
        ('sec-ch-ua', '"Google Chrome";v="107", "Chromium";v="107", "Not=A?Brand";v="24"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/107.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome110": (
        ('sec-ch-ua', '"Chromium";v="110", "Not A(Brand";v="24", "Google Chrome";v="110"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/110.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome116": (
        ('sec-ch-ua', '"Chromium";v="116", "Not)A;Brand";v="24", "Google Chrome";v="116"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome119": (
        ('sec-ch-ua', '"Google Chrome";v="119", "Chromium";v="119", "Not?A_Brand";v="24"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome120": (
        ('sec-ch-ua', '"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome123": (
        ('sec-ch-ua', '"Google Chrome";v="123", "Not:A-Brand";v="8", "Chromium";v="123"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome124": (
        ('sec-ch-ua', '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome131": (
        ('sec-ch-ua', '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome133a": (
        ('sec-ch-ua', '"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome136": (
        ('sec-ch-ua', '"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome142": (
        ('sec-ch-ua', '"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome145": (
        ('sec-ch-ua', '"Not:A-Brand";v="99", "Google Chrome";v="145", "Chromium";v="145"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome146": (
        ('sec-ch-ua', '"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome150": (
        ('sec-ch-ua', '"Not;A=Brand";v="8", "Chromium";v="150", "Google Chrome";v="150"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"macOS"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome99_android": (
        ('sec-ch-ua', '" Not A;Brand";v="99", "Chromium";v="99", "Google Chrome";v="99"'),
        ('sec-ch-ua-mobile', '?1'),
        ('sec-ch-ua-platform', '"Android"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Linux; Android 12; Pixel 6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.58 Mobile Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "chrome131_android": (
        ('sec-ch-ua', '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"'),
        ('sec-ch-ua-mobile', '?1'),
        ('sec-ch-ua-platform', '"Android"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "edge99": (
        ('sec-ch-ua', '" Not A;Brand";v="99", "Chromium";v="99", "Microsoft Edge";v="99"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.51 Safari/537.36 Edg/99.0.1150.30'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "edge101": (
        ('sec-ch-ua', '" Not A;Brand";v="99", "Chromium";v="101", "Microsoft Edge";v="101"'),
        ('sec-ch-ua-mobile', '?0'),
        ('sec-ch-ua-platform', '"Windows"'),
        ('Upgrade-Insecure-Requests', '1'),
        ('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/101.0.4951.64 Safari/537.36 Edg/101.0.1210.47'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-User', '?1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Accept-Language', 'en-US,en;q=0.9'),
    ),
    "safari153": (
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.3 Safari/605.1.15'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Accept-Language', 'en-us'),
        ('Accept-Encoding', 'gzip, deflate, br'),
    ),
    "safari155": (
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.5 Safari/605.1.15'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Accept-Language', 'en-GB,en-US;q=0.9,en;q=0.8'),
        ('Accept-Encoding', 'gzip, deflate, br'),
    ),
    "safari170": (
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Sec-Fetch-Site', 'none'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('user-agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15'),
        ('Accept-Language', 'en-US,en;q=0.9'),
        ('Sec-Fetch-Dest', 'document'),
    ),
    "safari172_ios": (
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Sec-Fetch-Site', 'none'),
        ('Accept-Encoding', 'gzip, deflate, br'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('User-Agent', 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1'),
        ('Accept-Language', 'en-US,en;q=0.9'),
        ('Sec-Fetch-Dest', 'document'),
    ),
    "safari180": (
        ('sec-fetch-dest', 'document'),
        ('user-agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15'),
        ('accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('sec-fetch-site', 'none'),
        ('sec-fetch-mode', 'navigate'),
        ('accept-language', 'en-US,en;q=0.9'),
        ('accept-encoding', 'gzip, deflate, br'),
    ),
    "safari180_ios": (
        ('sec-fetch-dest', 'document'),
        ('user-agent', 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1'),
        ('accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('sec-fetch-site', 'none'),
        ('sec-fetch-mode', 'navigate'),
        ('accept-language', 'en-US,en;q=0.9'),
        ('accept-encoding', 'gzip, deflate, br'),
    ),
    "safari184": (
        ('sec-fetch-dest', 'document'),
        ('user-agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15'),
        ('accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('sec-fetch-site', 'none'),
        ('sec-fetch-mode', 'navigate'),
        ('accept-language', 'en-US,en;q=0.9'),
        ('accept-encoding', 'gzip, deflate, br'),
    ),
    "safari184_ios": (
        ('sec-fetch-dest', 'document'),
        ('user-agent', 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1'),
        ('accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('sec-fetch-site', 'none'),
        ('sec-fetch-mode', 'navigate'),
        ('accept-language', 'en-US,en;q=0.9'),
        ('accept-encoding', 'gzip, deflate, br'),
    ),
    "safari260": (
        ('sec-fetch-dest', 'document'),
        ('user-agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15'),
        ('accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('sec-fetch-site', 'none'),
        ('sec-fetch-mode', 'navigate'),
        ('accept-language', 'en-US,en;q=0.9'),
        ('accept-encoding', 'gzip, deflate, br, zstd'),
    ),
    "safari2601": (
        ('sec-fetch-dest', 'document'),
        ('user-agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0.1 Safari/605.1.15'),
        ('accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('sec-fetch-site', 'none'),
        ('sec-fetch-mode', 'navigate'),
        ('accept-language', 'en-US,en;q=0.9'),
        ('accept-encoding', 'gzip, deflate, br'),
    ),
    "safari260_ios": (
        ('sec-fetch-dest', 'document'),
        ('user-agent', 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1'),
        ('accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('sec-fetch-site', 'none'),
        ('sec-fetch-mode', 'navigate'),
        ('accept-language', 'en-US,en;q=0.9'),
        ('accept-encoding', 'gzip, deflate, br, zstd'),
    ),
    "firefox133": (
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Accept-Language', 'en-US,en;q=0.5'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Upgrade-Insecure-Requests', '1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-User', '?1'),
        ('Priority', 'u=0, i'),
        ('Te', 'trailers'),
    ),
    "firefox135": (
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:135.0) Gecko/20100101 Firefox/135.0'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Accept-Language', 'en-US,en;q=0.5'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Upgrade-Insecure-Requests', '1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-User', '?1'),
        ('Priority', 'u=0, i'),
        ('Te', 'trailers'),
    ),
    "firefox144": (
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:144.0) Gecko/20100101 Firefox/144.0'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Accept-Language', 'en-US,en;q=0.5'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Upgrade-Insecure-Requests', '1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-User', '?1'),
        ('Priority', 'u=0, i'),
        ('Te', 'trailers'),
    ),
    "firefox147": (
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:147.0) Gecko/20100101 Firefox/147.0'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Accept-Language', 'en-US,en;q=0.9'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Upgrade-Insecure-Requests', '1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-User', '?1'),
        ('Priority', 'u=0, i'),
        ('Te', 'trailers'),
    ),
    "tor145": (
        ('User-Agent', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0'),
        ('Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'),
        ('Accept-Language', 'en-US,en;q=0.5'),
        ('Accept-Encoding', 'gzip, deflate, br, zstd'),
        ('Sec-GPC', '1'),
        ('Upgrade-Insecure-Requests', '1'),
        ('Sec-Fetch-Dest', 'document'),
        ('Sec-Fetch-Mode', 'navigate'),
        ('Sec-Fetch-Site', 'none'),
        ('Sec-Fetch-User', '?1'),
        ('Priority', 'u=0, i'),
        ('Te', 'trailers'),
    ),
}

# curl_cffi aliases (including deprecated names it still lists in its type
# hints but no longer ships as native targets).
_ALIASES: dict[str, str] = {
    "chrome": "chrome150",
    "edge": "edge101",
    "safari": "safari2601",
    "safari_ios": "safari260_ios",
    "safari_beta": "safari2601",
    "safari_ios_beta": "safari260_ios",
    "chrome_android": "chrome131_android",
    "firefox": "firefox147",
    "tor": "tor145",
    "safari15_3": "safari153",
    "safari15_5": "safari155",
    "safari17_0": "safari170",
    "safari17_2_ios": "safari172_ios",
    "safari18_0": "safari180",
    "safari18_0_ios": "safari180_ios",
    "safari18_4": "safari184",
    "safari18_4_ios": "safari184_ios",
}

# Targets that share a TLS ClientHello (JA3) family, from a local ClientHello
# probe of curl_cffi 0.16.3.  Every other target is its own family.
_TLS_FAMILIES: dict[str, str] = {
    "firefox135": "firefox135-147",
    "firefox144": "firefox135-147",
    "firefox147": "firefox135-147",
}

# Full header order per browser family, including optional headers
# (Referer, Cookie, DNT, Sec-GPC, Priority) in the positions real browsers use.
# Used both to order built headers and as CurlOpt.HTTPHEADER_ORDER.
_ORDER_TEMPLATES: dict[str, tuple[str, ...]] = {
    "chrome": (
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "DNT",
        "Sec-GPC",
        "Upgrade-Insecure-Requests",
        "User-Agent",
        "Accept",
        "Sec-Fetch-Site",
        "Sec-Fetch-Mode",
        "Sec-Fetch-User",
        "Sec-Fetch-Dest",
        "Referer",
        "Accept-Encoding",
        "Accept-Language",
        "Cookie",
        "Priority",
    ),
    "firefox": (
        "User-Agent",
        "Accept",
        "Accept-Language",
        "Accept-Encoding",
        "Referer",
        "DNT",
        "Sec-GPC",
        "Cookie",
        "Upgrade-Insecure-Requests",
        "Sec-Fetch-Dest",
        "Sec-Fetch-Mode",
        "Sec-Fetch-Site",
        "Sec-Fetch-User",
        "Priority",
        "Te",
    ),
    "tor": (
        "User-Agent",
        "Accept",
        "Accept-Language",
        "Accept-Encoding",
        "Referer",
        "DNT",
        "Sec-GPC",
        "Cookie",
        "Upgrade-Insecure-Requests",
        "Sec-Fetch-Dest",
        "Sec-Fetch-Mode",
        "Sec-Fetch-Site",
        "Sec-Fetch-User",
        "Priority",
        "Te",
    ),
    "safari18": (
        "sec-fetch-dest",
        "user-agent",
        "accept",
        "referer",
        "sec-fetch-site",
        "sec-fetch-mode",
        "accept-language",
        "dnt",
        "sec-gpc",
        "priority",
        "accept-encoding",
        "cookie",
    ),
    "safari17": (
        "Accept",
        "Referer",
        "Sec-Fetch-Site",
        "Accept-Encoding",
        "Sec-Fetch-Mode",
        "User-Agent",
        "Accept-Language",
        "DNT",
        "Sec-GPC",
        "Sec-Fetch-Dest",
        "Cookie",
    ),
    "safari15": (
        "User-Agent",
        "Accept",
        "Referer",
        "Accept-Language",
        "DNT",
        "Sec-GPC",
        "Accept-Encoding",
        "Cookie",
    ),
    "crawler": (
        "User-Agent",
        "Accept",
        "Accept-Language",
        "Referer",
        "Accept-Encoding",
    ),
}

# Modern targets used for rotation; legacy targets stay available by name.
_MODERN_TARGETS: dict[str, tuple[str, ...]] = {
    "chrome": (
        "chrome120",
        "chrome123",
        "chrome124",
        "chrome131",
        "chrome133a",
        "chrome136",
        "chrome142",
        "chrome145",
        "chrome146",
        "chrome150",
    ),
    "edge": ("edge101",),
    "firefox": ("firefox133", "firefox135", "firefox144", "firefox147"),
    "safari": ("safari180", "safari184", "safari260", "safari2601"),
    "tor": ("tor145",),
}
_MODERN_MOBILE_TARGETS: dict[str, tuple[str, ...]] = {
    "chrome": ("chrome131_android",),
    "safari": ("safari180_ios", "safari184_ios", "safari260_ios"),
}
_FAMILY_WEIGHTS: tuple[tuple[str, int], ...] = (
    ("chrome", 45),
    ("safari", 25),
    ("firefox", 20),
    ("edge", 10),
)

_LOCALES: tuple[str, ...] = (
    "en-US",
    "en-GB",
    "en-CA",
    "en-AU",
    "en-NZ",
    "en-IE",
    "de-DE",
    "de-AT",
    "de-CH",
    "fr-FR",
    "fr-CA",
    "fr-BE",
    "es-ES",
    "es-MX",
    "es-AR",
    "it-IT",
    "nl-NL",
    "nl-BE",
    "pt-BR",
    "pt-PT",
    "pl-PL",
    "sv-SE",
    "da-DK",
    "fi-FI",
    "nb-NO",
    "cs-CZ",
    "hu-HU",
    "ro-RO",
    "tr-TR",
    "ja-JP",
    "ko-KR",
    "zh-CN",
    "zh-TW",
)

# platform key -> (UA platform token, sec-ch-ua-platform value)
_PLATFORM_TOKENS: dict[str, tuple[str, str]] = {
    "macos": ("Macintosh; Intel Mac OS X 10_15_7", "macOS"),
    "windows": ("Windows NT 10.0; Win64; x64", "Windows"),
    "linux": ("X11; Linux x86_64", "Linux"),
    "android": ("Linux; Android 10; K", "Android"),
}

_TWO_PART_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "com.br",
        "com.cn",
        "com.hk",
        "com.tw",
        "com.sg",
        "com.my",
        "com.ph",
        "com.vn",
        "co.id",
        "co.in",
        "co.kr",
        "co.za",
        "co.il",
        "co.th",
        "com.tr",
        "com.mx",
        "com.ar",
        "com.pl",
        "com.ua",
        "co.at",
        "or.at",
    }
)


@dataclass(frozen=True)
class BrowserProfile:
    """One consistent browser identity: headers + the impersonate target."""

    name: str
    family: str
    impersonate: str | None
    user_agent: str
    platform: str
    mobile: bool
    browser_version: str
    accept_language: str
    accept_encoding: str
    sec_ch_ua: str | None
    headers: tuple[tuple[str, str], ...]
    order: tuple[str, ...]
    tls_family: str
    is_crawler: bool = False

    @property
    def header_order(self) -> str:
        """Comma-separated order string for ``CurlOpt.HTTPHEADER_ORDER``."""
        return ",".join(self.order)

    def headers_dict(self, **kwargs: Any) -> dict[str, str]:
        """Build the per-request ordered header dict for this profile."""
        return build_headers(self, **kwargs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "family": self.family,
            "impersonate": self.impersonate,
            "user_agent": self.user_agent,
            "platform": self.platform,
            "mobile": self.mobile,
            "browser_version": self.browser_version,
            "accept_language": self.accept_language,
            "accept_encoding": self.accept_encoding,
            "sec_ch_ua": self.sec_ch_ua,
            "header_order": self.header_order,
            "tls_family": self.tls_family,
            "is_crawler": self.is_crawler,
        }


def _header_get(headers: Iterable[tuple[str, str]], name: str) -> str | None:
    lname = name.lower()
    for key, value in headers:
        if key.lower() == lname:
            return value
    return None


def _family_for(target: str) -> str:
    if target.startswith("chrome"):
        return "chrome"
    if target.startswith("edge"):
        return "edge"
    if target.startswith("firefox"):
        return "firefox"
    if target.startswith("safari"):
        return "safari"
    if target.startswith("tor"):
        return "tor"
    return CRAWLER_FAMILY


def _order_key_for(target: str) -> str:
    if target.startswith("safari"):
        if target in ("safari153", "safari155"):
            return "safari15"
        if target in ("safari170", "safari172_ios"):
            return "safari17"
        return "safari18"
    if target.startswith("firefox"):
        return "firefox"
    if target.startswith("tor"):
        return "tor"
    return "chrome"


def _version_from_ua(family: str, ua: str) -> str:
    if family == "edge":
        match = re.search(r"Edg/(\d+)", ua)
        if match:
            return match.group(1)
    if family in ("chrome", "edge"):
        match = re.search(r"Chrome/(\d+)", ua)
        if match:
            return match.group(1)
    if family in ("firefox", "tor"):
        match = re.search(r"Firefox/(\d+)", ua)
        if match:
            return match.group(1)
    if family == "safari":
        match = re.search(r"Version/(\d+(?:\.\d+)?)", ua)
        if match:
            return match.group(1)
    return ""


def _platform_from_ua(family: str, ua: str, sec_ch_platform: str | None) -> str:
    if sec_ch_platform:
        return sec_ch_platform.strip('"')
    if "iPhone" in ua or "iPad" in ua:
        return "iOS"
    if "Android" in ua:
        return "Android"
    if "Macintosh" in ua:
        return "macOS"
    if "Windows NT" in ua:
        return "Windows"
    if "X11; Linux" in ua or "Linux" in ua:
        return "Linux"
    return ""


def _profile_from_target(target: str) -> BrowserProfile:
    headers = _NATIVE_HEADERS[target]
    family = _family_for(target)
    ua = _header_get(headers, "User-Agent") or ""
    sec_ch_ua = _header_get(headers, "sec-ch-ua")
    sec_ch_platform = _header_get(headers, "sec-ch-ua-platform")
    sec_ch_mobile = _header_get(headers, "sec-ch-ua-mobile")
    platform = _platform_from_ua(family, ua, sec_ch_platform)
    mobile = (sec_ch_mobile == "?1") if sec_ch_mobile is not None else ("Mobile" in ua)
    return BrowserProfile(
        name=target,
        family=family,
        impersonate=target,
        user_agent=ua,
        platform=platform,
        mobile=mobile,
        browser_version=_version_from_ua(family, ua),
        accept_language=_header_get(headers, "Accept-Language") or "",
        accept_encoding=_header_get(headers, "Accept-Encoding") or "",
        sec_ch_ua=sec_ch_ua,
        headers=headers,
        order=_ORDER_TEMPLATES[_order_key_for(target)],
        tls_family=_TLS_FAMILIES.get(target, target),
    )


_PROFILES: dict[str, BrowserProfile] = {
    target: _profile_from_target(target) for target in _NATIVE_HEADERS
}


def canonical_target(name: str | None) -> str | None:
    """Resolve a curl_cffi target or alias to a canonical profile name.

    Returns ``None`` for ``None``, ``""`` and ``"crawler"``.  Raises
    ``ValueError`` for unknown names.
    """
    if name is None:
        return None
    key = str(name).strip().lower()
    if not key or key == CRAWLER_FAMILY:
        return None
    if key in _NATIVE_HEADERS:
        return key
    if key in _ALIASES:
        return _ALIASES[key]
    try:
        from curl_cffi.requests.impersonate import resolve_latest_browser_type

        resolved = resolve_latest_browser_type(key)
    except Exception:
        resolved = key
    if resolved in _NATIVE_HEADERS:
        return resolved
    raise ValueError(
        f"unknown browser profile {name!r}; known targets: {', '.join(sorted(_NATIVE_HEADERS))}"
    )


def list_profiles(family: str | None = None) -> list[str]:
    """List canonical target names, optionally filtered by browser family."""
    if family is None:
        return list(_NATIVE_HEADERS)
    fam = family.strip().lower()
    return [target for target in _NATIVE_HEADERS if _family_for(target) == fam]


def profiles_sharing_tls(target: str) -> list[str]:
    """Targets whose TLS ClientHello (JA3 family) matches *target*."""
    canonical = canonical_target(target)
    if canonical is None:
        return []
    family = _PROFILES[canonical].tls_family
    return [name for name, profile in _PROFILES.items() if profile.tls_family == family]


def crawler_profile(
    user_agent: str = DEFAULT_CRAWLER_USER_AGENT,
    accept_language: str = "en-US,en;q=0.9",
    accept: str = DEFAULT_CRAWLER_ACCEPT,
) -> BrowserProfile:
    """Honest non-browser profile for runs without ``--impersonate``."""
    ua = (user_agent or "").strip() or DEFAULT_CRAWLER_USER_AGENT
    headers = (
        ("User-Agent", ua),
        ("Accept", accept),
        ("Accept-Language", accept_language),
        ("Accept-Encoding", DEFAULT_CRAWLER_ACCEPT_ENCODING),
    )
    return BrowserProfile(
        name=CRAWLER_FAMILY,
        family=CRAWLER_FAMILY,
        impersonate=None,
        user_agent=ua,
        platform="",
        mobile=False,
        browser_version="",
        accept_language=accept_language,
        accept_encoding=DEFAULT_CRAWLER_ACCEPT_ENCODING,
        sec_ch_ua=None,
        headers=headers,
        order=_ORDER_TEMPLATES["crawler"],
        tls_family=CRAWLER_FAMILY,
        is_crawler=True,
    )


def random_accept_language(
    profile_or_family: "BrowserProfile | str" = "chrome",
    rng: random.Random | None = None,
) -> str:
    """Pick a realistic Accept-Language value, keeping the family's q-value."""
    r = rng if rng is not None else random
    if isinstance(profile_or_family, BrowserProfile):
        family = profile_or_family.family
        match = re.search(r";q=(0\.\d+)", profile_or_family.accept_language)
        q = match.group(1) if match else "0.9"
    else:
        family = str(profile_or_family).strip().lower()
        q = "0.5" if family == "firefox" else "0.9"
    if family == "tor":
        return "en-US,en;q=0.5"
    locale = r.choice(_LOCALES)
    lang = locale.split("-", 1)[0]
    return f"{locale},{lang};q={q}"


def _with_accept_language(profile: BrowserProfile, accept_language: str) -> BrowserProfile:
    new_headers = tuple(
        (name, accept_language if name.lower() == "accept-language" else value)
        for name, value in profile.headers
    )
    return replace(profile, accept_language=accept_language, headers=new_headers)


def _with_platform(profile: BrowserProfile, platform: str) -> BrowserProfile:
    if profile.family not in ("chrome", "edge"):
        raise ValueError(
            f"platform override is only supported for chrome/edge profiles, not {profile.family!r}"
        )
    key = platform.strip().lower()
    if key not in _PLATFORM_TOKENS:
        raise ValueError(
            f"unknown platform {platform!r}; expected one of macOS, Windows, Linux, Android"
        )
    if key == "android" and profile.family == "edge":
        raise ValueError("Android platform override is not supported for edge profiles")
    token, ch_platform = _PLATFORM_TOKENS[key]
    ua = profile.user_agent
    new_ua = re.sub(
        r"(Mozilla/5\.0 \()[^)]*(\) AppleWebKit/)",
        lambda m: m.group(1) + token + m.group(2),
        ua,
        count=1,
    )
    if new_ua == ua and token not in ua:
        raise ValueError("could not rewrite the User-Agent platform token")
    mobile = key == "android"
    if mobile:
        if "Mobile " not in new_ua:
            new_ua = new_ua.replace(" Safari/", " Mobile Safari/", 1)
    else:
        new_ua = new_ua.replace(" Mobile Safari/", " Safari/", 1)
    new_headers: list[tuple[str, str]] = []
    for name, value in profile.headers:
        lname = name.lower()
        if lname == "user-agent":
            value = new_ua
        elif lname == "sec-ch-ua-platform":
            value = f'"{ch_platform}"'
        elif lname == "sec-ch-ua-mobile":
            value = "?1" if mobile else "?0"
        new_headers.append((name, value))
    return replace(
        profile,
        user_agent=new_ua,
        platform=ch_platform,
        mobile=mobile,
        headers=tuple(new_headers),
    )


def random_profile(
    family: str | None = None,
    *,
    platform: str | None = None,
    mobile: bool | None = None,
    include_legacy: bool = False,
    rng: random.Random | None = None,
) -> BrowserProfile:
    """Pick a random whole profile (headers + impersonate target).

    The returned profile carries its own ``impersonate`` target, so the TLS
    fingerprint always matches the declared browser version.
    """
    r = rng if rng is not None else random
    fam = (family or "").strip().lower() or None
    if fam is None:
        names = [name for name, _ in _FAMILY_WEIGHTS]
        weights = [weight for _, weight in _FAMILY_WEIGHTS]
        fam = r.choices(names, weights=weights, k=1)[0]
    if fam not in ("chrome", "edge", "firefox", "safari", "tor"):
        raise ValueError(f"unknown browser family {family!r}")
    plat = platform.strip().lower() if platform else None
    if mobile is None:
        mobile = plat in ("android", "ios")
    if mobile:
        pool = (
            tuple(t for t in _NATIVE_HEADERS if _family_for(t) == fam and _PROFILES[t].mobile)
            if include_legacy
            else _MODERN_MOBILE_TARGETS.get(fam, ())
        )
    else:
        pool = (
            tuple(t for t in _NATIVE_HEADERS if _family_for(t) == fam and not _PROFILES[t].mobile)
            if include_legacy
            else _MODERN_TARGETS.get(fam, ())
        )
    candidates = list(pool)
    if plat is not None:
        filtered = [t for t in candidates if _PROFILES[t].platform.lower() == plat]
        if filtered:
            candidates = filtered
        elif fam in ("chrome", "edge") and not mobile:
            desktop = [t for t in candidates if not _PROFILES[t].mobile]
            if desktop:
                return _with_platform(_PROFILES[r.choice(desktop)], platform or plat)
            candidates = []
        else:
            candidates = []
    if not candidates:
        raise ValueError(
            f"no {fam} profile matches platform={platform!r} mobile={mobile!r}"
        )
    return _PROFILES[r.choice(candidates)]


def get_profile(
    impersonate: str | None = None,
    *,
    accept_language: str | None = None,
    platform: str | None = None,
    randomize: str | None = None,
    family: str | None = None,
    rng: random.Random | None = None,
) -> BrowserProfile:
    """Resolve an impersonate target/alias into a consistent profile.

    ``randomize``:
      * ``None`` — deterministic profile for *impersonate* (crawler profile
        when *impersonate* is ``None``/``"crawler"``).
      * ``"version"`` / ``"profile"`` — rotate to a random target in the same
        browser family; the returned profile's ``impersonate`` is the new
        target, so TLS and headers stay consistent.
      * ``"accept_language"`` — keep the target, randomize Accept-Language.
      * ``"all"`` — rotate the profile and randomize Accept-Language.
    """
    mode = (randomize or "").strip().lower() or None
    if mode not in (None, "version", "profile", "accept_language", "all"):
        raise ValueError(
            f"unknown randomize mode {randomize!r}; expected version, profile, accept_language, all or None"
        )
    target = canonical_target(impersonate)
    if target is None:
        if mode in ("version", "profile", "all"):
            profile = random_profile(family=family, platform=platform, rng=rng)
        else:
            profile = crawler_profile(
                DEFAULT_CRAWLER_USER_AGENT,
                accept_language=accept_language or "en-US,en;q=0.9",
            )
            return profile
    else:
        profile = _PROFILES[target]
        if mode in ("version", "profile", "all"):
            fam = (family or profile.family).strip().lower()
            if fam != profile.family:
                raise ValueError(
                    f"family {family!r} does not match target {target!r} ({profile.family})"
                )
            profile = random_profile(
                family=fam,
                platform=platform,
                mobile=profile.mobile,
                rng=rng,
            )
        elif platform is not None:
            profile = _with_platform(profile, platform)
    if accept_language is not None:
        profile = _with_accept_language(profile, accept_language)
    elif mode in ("accept_language", "all"):
        profile = _with_accept_language(
            profile, random_accept_language(profile, rng=rng)
        )
    return profile


def _check_header(name: str, value: str) -> None:
    if not name or any(ch in name for ch in "\r\n:"):
        raise ValueError(f"invalid header name: {name!r}")
    if any(ch in value for ch in "\r\n"):
        raise ValueError(f"invalid header value for {name!r}: contains CR/LF")
    try:
        name.encode("ascii")
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"header {name!r} must be ASCII") from exc


def _registrable_domain(host: str) -> str:
    host = host.lower().rstrip(".")
    if not host or re.fullmatch(r"[\d.]+", host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in _TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _effective_port(parts: Any) -> int | None:
    try:
        if parts.port is not None:
            return parts.port
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def sec_fetch_site(url: str, referer: str | None) -> str:
    """Compute ``Sec-Fetch-Site`` for a navigation from *referer* to *url*."""
    if not referer:
        return "none"
    try:
        target = urlsplit(url)
        ref = urlsplit(referer)
    except ValueError:
        return "cross-site"
    if not target.hostname or not ref.hostname:
        return "cross-site"
    if (
        (target.scheme or "").lower() == (ref.scheme or "").lower()
        and target.hostname.lower() == ref.hostname.lower()
        and _effective_port(target) == _effective_port(ref)
    ):
        return "same-origin"
    if _registrable_domain(target.hostname) == _registrable_domain(ref.hostname):
        return "same-site"
    return "cross-site"


def _referer_for_policy(referer: str, url: str | None) -> str | None:
    """Apply the default ``strict-origin-when-cross-origin`` referrer policy."""
    ref = referer.split("#", 1)[0]
    if not url:
        return ref
    try:
        target = urlsplit(url)
        ref_parts = urlsplit(ref)
    except ValueError:
        return ref
    if not target.hostname or not ref_parts.hostname:
        return ref
    if (ref_parts.scheme or "").lower() == "https" and (target.scheme or "").lower() == "http":
        return None
    if sec_fetch_site(url, ref) == "same-origin":
        return ref
    return f"{ref_parts.scheme}://{ref_parts.netloc}/"


def _cased_name(profile: BrowserProfile, name: str) -> str:
    lname = name.lower()
    for candidate in profile.order:
        if candidate.lower() == lname:
            return candidate
    return name


def build_headers(
    profile_or_target: "BrowserProfile | str | None",
    *,
    url: str | None = None,
    referer: str | None = None,
    site: str | None = None,
    user_activated: bool = True,
    accept_language: str | None = None,
    dnt: bool = False,
    sec_gpc: bool | None = None,
    extra: Mapping[str, str] | None = None,
    accept: str | None = None,
) -> dict[str, str]:
    """Build the ordered per-request header dict for a profile.

    *url* and *referer* drive ``Referer`` (trimmed per the default
    ``strict-origin-when-cross-origin`` policy) and ``Sec-Fetch-Site``.
    ``user_activated=False`` drops ``Sec-Fetch-User`` (e.g. redirect hops).
    """
    if isinstance(profile_or_target, BrowserProfile):
        profile = profile_or_target
    else:
        profile = get_profile(profile_or_target)

    values: dict[str, tuple[str, str]] = {}

    def put(name: str, value: str, *, profile_case: bool = True) -> None:
        _check_header(name, value)
        key = name.lower()
        existing = values.get(key)
        if existing is not None:
            name = existing[0]
        elif profile_case:
            name = _cased_name(profile, name)
        values[key] = (name, value)

    def drop(name: str) -> None:
        values.pop(name.lower(), None)

    for name, value in profile.headers:
        put(name, value)

    if accept_language is not None:
        put("Accept-Language", accept_language)
    if accept is not None:
        put("Accept", accept)

    if referer:
        effective_referer = _referer_for_policy(referer, url)
        if effective_referer:
            put("Referer", effective_referer)
        if site is None:
            site = sec_fetch_site(url, referer) if url else "same-origin"
    else:
        effective_referer = None
        if site is None:
            site = "none"
    if "sec-fetch-site" in values:
        put("Sec-Fetch-Site", site)
    if "sec-fetch-user" in values and not user_activated:
        drop("Sec-Fetch-User")

    if dnt:
        put("DNT", "1")
    if sec_gpc is True:
        put("Sec-GPC", "1")
    elif sec_gpc is False:
        drop("Sec-GPC")

    if extra:
        for name, value in extra.items():
            put(str(name), str(value), profile_case=False)

    out: dict[str, str] = {}
    seen: set[str] = set()
    for name in profile.order:
        key = name.lower()
        if key in values and key not in seen:
            k, v = values[key]
            out[k] = v
            seen.add(key)
    for key, (k, v) in values.items():
        if key not in seen:
            out[k] = v
            seen.add(key)
    return out


def headers_for(
    impersonate: str | None = None,
    *,
    accept_language: str | None = None,
    platform: str | None = None,
    randomize: str | None = None,
    family: str | None = None,
    rng: random.Random | None = None,
    url: str | None = None,
    referer: str | None = None,
    site: str | None = None,
    user_activated: bool = True,
    dnt: bool = False,
    sec_gpc: bool | None = None,
    extra: Mapping[str, str] | None = None,
    accept: str | None = None,
) -> dict[str, str]:
    """Convenience: ``build_headers(get_profile(...), ...)``."""
    profile = get_profile(
        impersonate,
        accept_language=accept_language,
        platform=platform,
        randomize=randomize,
        family=family,
        rng=rng,
    )
    return build_headers(
        profile,
        url=url,
        referer=referer,
        site=site,
        user_activated=user_activated,
        dnt=dnt,
        sec_gpc=sec_gpc,
        extra=extra,
        accept=accept,
    )


def curl_options_for(profile: BrowserProfile) -> dict[Any, Any]:
    """Session-level curl options placing headers in browser order.

    Merge into the ``curl_options`` dict passed to ``AsyncSession(...)``.
    Returns an empty dict when curl_cffi (or ``HTTPHEADER_ORDER``) is absent.
    """
    if _CurlOpt is None:
        return {}
    order_opt = getattr(_CurlOpt, "HTTPHEADER_ORDER", None)
    if order_opt is None:
        return {}
    return {order_opt: profile.header_order}


def _ua_matches_platform(ua: str, platform: str) -> bool:
    if platform == "macOS":
        return "Macintosh" in ua
    if platform == "Windows":
        return "Windows NT" in ua
    if platform == "Linux":
        return "X11; Linux" in ua or ("Linux" in ua and "Android" not in ua)
    if platform == "Android":
        return "Android" in ua
    if platform == "iOS":
        return "iPhone" in ua or "iPad" in ua
    return False


def validate_profile(profile: BrowserProfile) -> list[str]:
    """Return a list of consistency problems (empty means valid)."""
    problems: list[str] = []
    headers = list(profile.headers)
    lower = {name.lower(): value for name, value in headers}
    if len(lower) != len(headers):
        problems.append("duplicate header names in profile")
    for name, value in headers:
        try:
            _check_header(name, value)
        except ValueError as exc:
            problems.append(str(exc))

    if profile.is_crawler:
        if not profile.user_agent:
            problems.append("crawler profile needs a User-Agent")
        if any(name.startswith("sec-ch-ua") for name in lower):
            problems.append("crawler profile must not send sec-ch-ua client hints")
        if any(name.startswith("sec-fetch-") for name in lower):
            problems.append("crawler profile must not send Sec-Fetch-* headers")
        if lower.get("accept-language") != profile.accept_language:
            problems.append("Accept-Language header disagrees with profile.accept_language")
        if lower.get("accept-encoding") != profile.accept_encoding:
            problems.append("Accept-Encoding header disagrees with profile.accept_encoding")
        return problems

    keys = [name.lower() for name in lower]
    expected = [name.lower() for name in profile.order if name.lower() in lower]
    if keys != expected:
        problems.append(
            f"header order does not match the {profile.family} template: {keys} != {expected}"
        )
    if profile.header_order != ",".join(profile.order):
        problems.append("header_order string does not match profile.order")

    ua = profile.user_agent
    family = profile.family
    if family in ("chrome", "edge"):
        match = re.search(r"Chrome/(\d+)", ua)
        if not match:
            problems.append("Chrome/Edge UA is missing Chrome/<major>")
        else:
            major = match.group(1)
            if int(major) >= 104 and f"Chrome/{major}.0.0.0" not in ua:
                problems.append(f"Chrome UA must use the reduced form Chrome/{major}.0.0.0")
            ch = profile.sec_ch_ua or ""
            brands = dict(re.findall(r'"([^"]+)";v="([^"]+)"', ch))
            if not brands:
                problems.append("sec-ch-ua is missing or malformed")
            else:
                if brands.get("Chromium") != major:
                    problems.append(
                        f"sec-ch-ua Chromium version {brands.get('Chromium')!r} != UA major {major!r}"
                    )
                if family == "chrome":
                    if brands.get("Google Chrome") != major:
                        problems.append(
                            f"sec-ch-ua Google Chrome version {brands.get('Google Chrome')!r} != UA major {major!r}"
                        )
                else:
                    edge_match = re.search(r"Edg/(\d+)", ua)
                    if not edge_match:
                        problems.append("Edge UA is missing Edg/<major>")
                    elif brands.get("Microsoft Edge") != edge_match.group(1):
                        problems.append(
                            f"sec-ch-ua Microsoft Edge version {brands.get('Microsoft Edge')!r} != UA Edg major {edge_match.group(1)!r}"
                        )
            ch_platform = lower.get("sec-ch-ua-platform", "").strip('"')
            if ch_platform != profile.platform:
                problems.append(
                    f"sec-ch-ua-platform {ch_platform!r} != profile platform {profile.platform!r}"
                )
            if not _ua_matches_platform(ua, profile.platform):
                problems.append(f"User-Agent does not match platform {profile.platform!r}")
            ch_mobile = lower.get("sec-ch-ua-mobile")
            if ch_mobile != ("?1" if profile.mobile else "?0"):
                problems.append(
                    f"sec-ch-ua-mobile {ch_mobile!r} disagrees with mobile={profile.mobile}"
                )
            if ("Mobile" in ua) != profile.mobile:
                problems.append("User-Agent Mobile token disagrees with profile.mobile")
            if "upgrade-insecure-requests" not in lower:
                problems.append("Chrome/Edge profile is missing Upgrade-Insecure-Requests")
            for name in ("Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest"):
                if name.lower() not in lower:
                    problems.append(f"Chrome/Edge profile is missing {name}")
    elif family in ("firefox", "tor"):
        if any(name.startswith("sec-ch-ua") for name in lower):
            problems.append(f"{family} profile must not send sec-ch-ua client hints")
        ff = re.search(r"Firefox/(\d+)\.0", ua)
        rv = re.search(r"rv:(\d+)\.0", ua)
        if not ff:
            problems.append("Firefox UA is missing Firefox/<major>.0")
        if not rv:
            problems.append("Firefox UA is missing rv:<major>.0")
        if ff and rv and ff.group(1) != rv.group(1):
            problems.append(f"Firefox UA version {ff.group(1)} != rv {rv.group(1)}")
        if family == "tor" and lower.get("sec-gpc") != "1":
            problems.append("Tor profile should send Sec-GPC: 1")
        for name in (
            "Upgrade-Insecure-Requests",
            "Sec-Fetch-Dest",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Site",
            "Sec-Fetch-User",
            "Priority",
        ):
            if name.lower() not in lower:
                problems.append(f"{family} profile is missing {name}")
    elif family == "safari":
        if any(name.startswith("sec-ch-ua") for name in lower):
            problems.append("Safari profile must not send sec-ch-ua client hints")
        if "sec-fetch-user" in lower:
            problems.append("Safari does not send Sec-Fetch-User")
        if not re.search(r"Version/\d+(?:\.\d+)?", ua) or "Safari/60" not in ua:
            problems.append("Safari UA is missing Version/<x> or Safari/60x")
        if profile.name in ("safari153", "safari155"):
            if any(name.startswith("sec-fetch-") for name in lower):
                problems.append("Safari 15.x does not send Sec-Fetch-* headers")
        else:
            for name in ("Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site"):
                if name.lower() not in lower:
                    problems.append(f"Safari profile is missing {name}")
        if not _ua_matches_platform(ua, profile.platform):
            problems.append(f"User-Agent does not match platform {profile.platform!r}")
    else:
        problems.append(f"unknown profile family {family!r}")

    ae = lower.get("accept-encoding", "")
    if ae != profile.accept_encoding:
        problems.append("Accept-Encoding header disagrees with profile.accept_encoding")
    if not re.fullmatch(r"gzip, deflate, br(?:, zstd)?", ae):
        problems.append(f"unexpected Accept-Encoding value {ae!r}")
    if lower.get("accept-language") != profile.accept_language:
        problems.append("Accept-Language header disagrees with profile.accept_language")
    if not profile.accept_language:
        problems.append("profile has no Accept-Language")
    return problems


def validate_headers(
    headers: Mapping[str, str],
    profile: BrowserProfile | None = None,
    *,
    url: str | None = None,
    referer: str | None = None,
) -> list[str]:
    """Check a built header dict for ordering and fetch-metadata consistency."""
    problems: list[str] = []
    names = [str(name) for name in headers.keys()]
    lower = [name.lower() for name in names]
    if len(set(lower)) != len(lower):
        problems.append("duplicate header names")
    for name, value in headers.items():
        try:
            _check_header(str(name), str(value))
        except ValueError as exc:
            problems.append(str(exc))
    lmap = {str(name).lower(): str(value) for name, value in headers.items()}

    if profile is not None:
        order = [name.lower() for name in profile.order]
        known = [name for name in lower if name in order]
        expected = [name for name in order if name in set(known)]
        if known != expected:
            problems.append(
                f"headers are not in {profile.family} order: {known} != {expected}"
            )
        first_unknown = next((i for i, name in enumerate(lower) if name not in order), None)
        if first_unknown is not None and any(name in order for name in lower[first_unknown:]):
            problems.append("unknown headers must come after browser-ordered headers")
        if profile.family in ("chrome", "edge"):
            if "sec-ch-ua" not in lmap:
                problems.append("Chrome/Edge headers are missing sec-ch-ua")
        elif profile.family in ("firefox", "safari", "tor"):
            if any(name.startswith("sec-ch-ua") for name in lower):
                problems.append(f"{profile.family} headers must not include sec-ch-ua")

    if "sec-fetch-site" in lmap:
        site = lmap["sec-fetch-site"]
        if site not in ("none", "same-origin", "same-site", "cross-site"):
            problems.append(f"invalid Sec-Fetch-Site value {site!r}")
        if "referer" in lmap and site == "none":
            problems.append("Referer present but Sec-Fetch-Site is none")
        if url and referer:
            expected_site = sec_fetch_site(url, referer)
            if site != expected_site:
                problems.append(
                    f"Sec-Fetch-Site {site!r} != expected {expected_site!r}"
                )
    if "sec-fetch-mode" in lmap and lmap["sec-fetch-mode"] != "navigate":
        problems.append(
            f"unexpected Sec-Fetch-Mode {lmap['sec-fetch-mode']!r} for a document request"
        )
    if "sec-fetch-dest" in lmap and lmap["sec-fetch-dest"] != "document":
        problems.append(
            f"unexpected Sec-Fetch-Dest {lmap['sec-fetch-dest']!r} for a document request"
        )
    if "sec-fetch-user" in lmap and lmap["sec-fetch-user"] != "?1":
        problems.append(f"invalid Sec-Fetch-User value {lmap['sec-fetch-user']!r}")
    if url and referer:
        expected_ref = _referer_for_policy(referer, url)
        if expected_ref is None:
            if "referer" in lmap:
                problems.append("Referer must be omitted on an HTTPS to HTTP downgrade")
        elif "referer" in lmap and lmap["referer"] != expected_ref:
            problems.append("Referer does not follow strict-origin-when-cross-origin")
    return problems
