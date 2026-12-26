"""URL normalisation, scope checks and small host helpers."""

from __future__ import annotations

import posixpath
import re
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

# Well-known tracking parameters that never change the page identity.
_TRACKING_PARAMS = {
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "srsltid",
    "_ga",
    "_gl",
    "mkt_tok",
    "vero_id",
    "oly_anon_id",
    "oly_enc_id",
    "rb_clickid",
    "wickedid",
    "yclid",
}

_TRACKING_PREFIXES = ("utm_", "pk_", "mtm_", "hsa_")

_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_PCT_RE = re.compile(r"%([0-9a-fA-F]{2})")
_SLASHES_RE = re.compile(r"/{2,}")

# A small public-suffix heuristic for common multi-label suffixes. This is
# intentionally tiny; it only decides crawl scope, not security boundaries.
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.tr", "com.mx", "com.ar", "com.co", "com.pe", "com.sg", "com.hk", "com.tw",
    "co.kr", "co.in", "co.za", "co.il", "co.id", "co.th",
    "com.pl", "com.ua", "com.ru", "com.es", "com.pt", "com.gr", "com.cy",
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
    "herokuapp.com", "appspot.com", "blogspot.com", "wordpress.com",
}


def _normalize_percent(text: str) -> str:
    """Normalise percent-encoding without decoding reserved characters."""

    def repl(match: re.Match[str]) -> str:
        value = int(match.group(1), 16)
        ch = chr(value)
        if ch in _UNRESERVED:
            return ch
        return "%" + match.group(1).upper()

    text = _PCT_RE.sub(repl, text)
    # Quote anything that is not already safe (spaces, non-ASCII, etc.).
    return quote(text, safe="/:@!$&'()*+,;=-._~%")


def normalize_host(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        pass
    return host


def _normalize_path(path: str) -> str:
    if not path:
        return "/"
    trailing = path.endswith("/")
    path = _SLASHES_RE.sub("/", path)
    path = _normalize_percent(path)
    # Resolve dot segments without touching percent-encoded ones.
    normalized = posixpath.normpath(path)
    if normalized == ".":
        normalized = "/"
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    if trailing and normalized != "/" and not normalized.endswith("/"):
        normalized += "/"
    return normalized


def _normalize_query(query: str) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    kept: list[tuple[str, str]] = []
    for key, value in pairs:
        lk = key.lower()
        if lk in _TRACKING_PARAMS or lk.startswith(_TRACKING_PREFIXES):
            continue
        kept.append((key, value))
    if not kept:
        return ""
    return urlencode(kept, doseq=True, safe="/:@!$'()*;,=-._~")


def normalize_url(url: str, base: str | None = None) -> str | None:
    """Return a canonical http(s) URL, or ``None`` if it cannot be crawled."""

    if not url:
        return None
    url = re.sub(r"[\t\r\n\x00-\x1f]", "", url).strip()
    if not url:
        return None
    if base:
        try:
            url = urljoin(base, url)
        except ValueError:
            return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    host = normalize_host(parts.hostname or "")
    if not host:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    host_out = f"[{host}]" if ":" in host else host
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host_out}:{port}"
    else:
        netloc = host_out
    path = _normalize_path(parts.path)
    query = _normalize_query(parts.query)
    return urlunsplit((scheme, netloc, path, query, ""))


def url_origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def host_of(url: str) -> str:
    try:
        return normalize_host(urlsplit(url).hostname or "")
    except ValueError:
        return ""


def registrable_domain(host: str) -> str:
    host = normalize_host(host)
    if not host:
        return ""
    if host.replace(".", "").isdigit() or ":" in host:
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def host_matches(host: str, domain: str) -> bool:
    host = normalize_host(host)
    domain = normalize_host(domain)
    if not host or not domain:
        return False
    return host == domain or host.endswith("." + domain)


def is_in_scope(
    url: str,
    seed_hosts: set[str],
    seed_domains: set[str],
    same_domain: bool,
    allowed_domains: list[str],
) -> bool:
    host = host_of(url)
    if not host:
        return False
    for domain in allowed_domains:
        if host_matches(host, domain):
            return True
    if not same_domain:
        return True
    if host in seed_hosts:
        return True
    return any(host_matches(host, d) for d in seed_domains)


def strip_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
