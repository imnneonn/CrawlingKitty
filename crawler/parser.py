"""HTML parsing: links, metadata, text extraction and content fingerprints."""

from __future__ import annotations

import codecs
import hashlib
import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser as _StdHTMLParser
from typing import Any
from urllib.parse import urljoin

from lxml import etree, html

from .content import extract_main_content
from .extract import extract_fields, parse_jsonld
from .feeds import discover_feed_links
from .urls import normalize_url

_WS_RE = re.compile(r"\s+")
_META_CHARSET_RE = re.compile(rb"""<meta[^>]+charset\s*=\s*["']?\s*([A-Za-z0-9_\-:.]+)""", re.IGNORECASE)
_HEADER_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9_\-:.]+)", re.IGNORECASE)
_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\";]+)", re.IGNORECASE)
_REFRESH_BARE_RE = re.compile(r"^\s*\d+(?:\.\d+)?\s*[;,]\s*['\"]?([^'\";\s]+)", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\t\r\n\x00-\x1f]")
_CHARSET_ALIASES = {"latin1": "windows-1252", "iso-8859-1": "windows-1252", "utf8": "utf-8"}
_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "#")
_FOLLOW_RELS = {"next", "prev", "alternate", "amphtml"}
_SKIP_TAGS = {"script", "style", "noscript", "template", "svg"}
_MAX_SHINGLES = 1500

_SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_SOURCEMAP_RE = re.compile(r"""//[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)""")
_QUOTED_PATH_RE = re.compile(r"""["'`]((?:https?://[^"'`\s<>]+)|(?:\.{0,2}/[A-Za-z0-9_\-./?=&%:@~+]+))["'`]""")
_FETCH_CALL_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|delete|patch)|new\s+WebSocket|new\s+URL|\.open)\s*\(\s*["'`]([^"'`\s]+)["'`]""")
_JS_STATIC_EXTS = {
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".ogg", ".wav",
    ".pdf", ".zip", ".gz", ".avif", ".bmp", ".tiff",
}
_ASSET_STYLE_URL_RE = re.compile(r"""url\(\s*['"]?([^'")]+)['"]?\s*\)""", re.IGNORECASE)


@dataclass
class ParsedPage:
    title: str = ""
    meta_description: str = ""
    meta_keywords: str = ""
    canonical: str | None = None
    lang: str = ""
    links: list[str] = field(default_factory=list)
    noindex: bool = False
    nofollow: bool = False
    text: str = ""
    text_excerpt: str = ""
    word_count: int = 0
    content_hash: str = ""
    simhash: int = 0
    og: dict[str, str] = field(default_factory=dict)
    jsonld_count: int = 0
    base_href: str | None = None
    outlink_count: int = 0
    jsonld: list[Any] = field(default_factory=list)
    extracted: dict[str, Any] = field(default_factory=dict)
    js_endpoints: list[str] = field(default_factory=list)
    script_urls: list[str] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)
    js_required: bool = False
    dom: dict[str, int] = field(default_factory=dict)
    content_text: str = ""
    content_markdown: str = ""
    feed_links: list[str] = field(default_factory=list)


def _valid_charset(label: str | None) -> str | None:
    if not label:
        return None
    label = label.strip().strip("\"'").lower()
    label = _CHARSET_ALIASES.get(label, label)
    try:
        codecs.lookup(label)
    except LookupError:
        return None
    return label


def detect_charset(content_type: str | None, body: bytes) -> str | None:
    if body[:3] == b"\xef\xbb\xbf":
        return "utf-8-sig"
    if body[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    if content_type:
        m = _HEADER_CHARSET_RE.search(content_type)
        if m:
            label = _valid_charset(m.group(1))
            if label:
                return label
    head = body[:8192]
    m = _META_CHARSET_RE.search(head)
    if m:
        try:
            label = _valid_charset(m.group(1).decode("ascii"))
        except UnicodeDecodeError:
            label = None
        if label:
            return label
    try:
        from charset_normalizer import from_bytes

        best = from_bytes(body[:65536]).best()
        if best is not None and best.encoding:
            return _valid_charset(best.encoding)
    except Exception:
        pass
    return None


def decode_body(body: bytes, content_type: str | None) -> str:
    charset = detect_charset(content_type, body)
    if charset:
        try:
            return body.decode(charset, errors="replace")
        except (LookupError, UnicodeError):
            pass
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return body.decode("utf-8", errors="replace")


def _collapse(text: str) -> str:
    return _WS_RE.sub(" ", text or "").strip()


def simhash64(tokens: list[str]) -> int:
    if not tokens:
        return 0
    vector = [0] * 64
    for token in tokens:
        digest = hashlib.blake2b(token.encode("utf-8", errors="ignore"), digest_size=8).digest()
        value = int.from_bytes(digest, "little")
        for bit in range(64):
            vector[bit] += 1 if value & (1 << bit) else -1
    out = 0
    for bit in range(64):
        if vector[bit] > 0:
            out |= 1 << bit
    return out


def hamming_distance(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def _robots_flags(content: str) -> tuple[bool, bool]:
    noindex = nofollow = False
    for directive in (content or "").lower().split(","):
        directive = directive.strip()
        if ":" in directive:
            directive = directive.split(":", 1)[1].strip()
        for token in re.split(r"\s+", directive):
            if token == "none":
                noindex = nofollow = True
            elif token == "noindex":
                noindex = True
            elif token == "nofollow":
                nofollow = True
    return noindex, nofollow


def _rel_tokens(el: Any) -> set[str]:
    return {t for t in re.split(r"[\s,]+", (el.get("rel") or "").lower()) if t}


def _clean_href(raw: str | None) -> str:
    if not raw:
        return ""
    return _CONTROL_RE.sub("", raw).strip()


def _refresh_target(content: str) -> str | None:
    m = _REFRESH_URL_RE.search(content or "") or _REFRESH_BARE_RE.search(content or "")
    return m.group(1).strip() if m else None


def _resolve_links(tree: Any, base: str, respect_nofollow: bool) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def add(raw: str | None) -> None:
        raw = _clean_href(raw)
        if not raw or raw.lower().startswith(_SKIP_SCHEMES):
            return
        try:
            absolute = urljoin(base, raw)
        except ValueError:
            return
        norm = normalize_url(absolute)
        if norm and norm not in seen:
            seen.add(norm)
            found.append(norm)

    for el in tree.xpath("//a[@href] | //area[@href]"):
        if respect_nofollow and "nofollow" in _rel_tokens(el):
            continue
        add(el.get("href"))
    for el in tree.xpath("//link[@href]"):
        if _rel_tokens(el) & _FOLLOW_RELS:
            add(el.get("href"))
    for el in tree.xpath("//iframe[@src] | //frame[@src]"):
        add(el.get("src"))
    for el in tree.xpath("//meta[@http-equiv]"):
        if (el.get("http-equiv") or "").lower() == "refresh":
            target = _refresh_target(el.get("content") or "")
            if target:
                add(target)
    return found


def _resolve_assets(tree: Any, base: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def add(raw: str | None) -> None:
        raw = _clean_href(raw)
        if not raw or raw.lower().startswith(_SKIP_SCHEMES):
            return
        try:
            norm = normalize_url(urljoin(base, raw))
        except ValueError:
            return
        if norm and norm not in seen:
            seen.add(norm)
            found.append(norm)

    def add_srcset(value: str | None) -> None:
        for part in (value or "").split(","):
            candidate = part.strip().split(" ")[0]
            if candidate:
                add(candidate)

    for el in tree.xpath("//img[@src] | //input[@src] | //embed[@src] | //audio[@src] | //video[@src] | //video[@poster] | //source[@src] | //object[@data]"):
        for attr in ("src", "data", "poster"):
            if el.get(attr):
                add(el.get(attr))
    for el in tree.xpath("//img[@srcset] | //source[@srcset]"):
        add_srcset(el.get("srcset"))
    for el in tree.xpath("//*[@background]"):
        add(el.get("background"))
    for el in tree.xpath("//*[@style]"):
        for match in _ASSET_STYLE_URL_RE.finditer(el.get("style") or ""):
            add(match.group(1))
    for el in tree.xpath("//link[@href]"):
        rels = _rel_tokens(el)
        if rels & {"stylesheet", "icon", "shortcut", "apple-touch-icon", "preload", "modulepreload", "manifest"}:
            add(el.get("href"))
    for el in tree.xpath("//script[@src]"):
        add(el.get("src"))
    return found


def extract_js_endpoints(text: str, base_url: str) -> tuple[list[str], list[str]]:
    """Extract candidate API endpoints and script URLs from inline JS/HTML."""
    endpoints: list[str] = []
    scripts: list[str] = []
    seen_e: set[str] = set()
    seen_s: set[str] = set()

    def add(raw: str, *, is_script: bool = False) -> None:
        raw = _clean_href(raw)
        if not raw or raw.lower().startswith(_SKIP_SCHEMES) or "${" in raw:
            return
        try:
            absolute = urljoin(base_url, raw)
            norm = normalize_url(absolute)
        except ValueError:
            return
        if not norm or norm == normalize_url(base_url):
            return
        path = norm.split("?", 1)[0].lower()
        dot = path.rfind(".")
        ext = path[dot:] if dot != -1 else ""
        if is_script:
            if norm not in seen_s:
                seen_s.add(norm)
                scripts.append(norm)
            return
        if ext in _JS_STATIC_EXTS:
            return
        if norm not in seen_e:
            seen_e.add(norm)
            endpoints.append(norm)

    for match in _SCRIPT_SRC_RE.finditer(text or ""):
        add(match.group(1), is_script=True)
    for match in _SOURCEMAP_RE.finditer(text or ""):
        add(match.group(1), is_script=True)
    for match in _FETCH_CALL_RE.finditer(text or ""):
        add(match.group(1))
    for match in _QUOTED_PATH_RE.finditer(text or ""):
        add(match.group(1))
    return endpoints, scripts


def _dom_metrics(tree: Any) -> dict[str, int]:
    try:
        nodes = len(tree.xpath("//*"))
        scripts = tree.xpath("//script")
        inline_bytes = sum(len(el.text or "") for el in scripts)
        return {
            "nodes": nodes,
            "scripts": len(scripts),
            "inline_script_bytes": inline_bytes,
            "iframes": len(tree.xpath("//iframe | //frame")),
            "forms": len(tree.xpath("//form")),
            "images": len(tree.xpath("//img")),
        }
    except Exception:
        return {}


def _visible_text(root: Any) -> str:
    parts: list[str] = []
    stack: list[tuple[Any, bool]] = [(root, False)]
    while stack:
        el, closing = stack.pop()
        tag = el.tag if isinstance(el.tag, str) else ""
        if closing:
            if el.tail:
                parts.append(el.tail)
            continue
        if tag in _SKIP_TAGS:
            if el.tail:
                parts.append(el.tail)
            continue
        if el.text:
            parts.append(el.text)
        stack.append((el, True))
        for child in reversed(list(el)):
            stack.append((child, False))
    return "".join(parts)


def _looks_js_required(tree: Any, page: "ParsedPage") -> bool:
    if page.word_count >= 50:
        return False
    try:
        exec_scripts = tree.xpath(
            "//script[not(@type) or @type='text/javascript' or @type='application/javascript' or @type='module']"
        )
    except Exception:
        exec_scripts = []
    if not exec_scripts:
        return False
    if page.outlink_count < 3:
        return True
    try:
        if tree.xpath("//noscript | //*[@id='app' or @id='root' or @id='__next' or @id='__nuxt' or @ng-app or @ng-version or @data-reactroot] | //script[@id='__NEXT_DATA__']"):
            return True
    except Exception:
        pass
    return False


def _parse_tree(text: str) -> tuple[Any, Any]:
    parser = html.HTMLParser(
        recover=True,
        no_network=True,
        huge_tree=False,
        remove_comments=True,
        collect_ids=False,
    )
    try:
        tree = html.fromstring(text, parser=parser)
    except (etree.ParserError, etree.XMLSyntaxError, ValueError):
        return None, parser
    if any(entry.type_name == "ERR_RESOURCE_LIMIT" for entry in parser.error_log):
        huge = html.HTMLParser(
            recover=True,
            no_network=True,
            huge_tree=True,
            remove_comments=True,
            collect_ids=False,
        )
        try:
            tree = html.fromstring(text, parser=huge)
        except (etree.ParserError, etree.XMLSyntaxError, ValueError):
            return None, huge
        if any(entry.type_name == "ERR_RESOURCE_LIMIT" for entry in huge.error_log):
            return None, huge
        return tree, huge
    return tree, parser


class _FallbackParser(_StdHTMLParser):
    """Stdlib fallback for documents libxml2 refuses (excessive nesting depth)."""

    def __init__(self, base: str, respect_nofollow: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base
        self.respect_nofollow = respect_nofollow
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []
        self.links: list[str] = []
        self._seen: set[str] = set()
        self._in_title = False
        self._skip = 0
        self.meta_description = ""
        self.meta_keywords = ""
        self.noindex = False
        self.nofollow = False
        self.canonical: str | None = None
        self.lang = ""
        self.og: dict[str, str] = {}
        self._base_set = False
        self.base_href: str | None = None
        self.h1_parts: list[str] = []
        self._in_h1 = False
        self.feed_links: list[str] = []
        self.assets: list[str] = []
        self._seen_assets: set[str] = set()
        self.script_count = 0
        self.jsonld_raw: list[str] = []
        self._in_jsonld = False
        self._jsonld_parts: list[str] = []

    def _add(self, raw: str | None) -> None:
        raw = _clean_href(raw)
        if not raw or raw.lower().startswith(_SKIP_SCHEMES):
            return
        try:
            norm = normalize_url(urljoin(self.base, raw))
        except ValueError:
            return
        if norm and norm not in self._seen:
            self._seen.add(norm)
            self.links.append(norm)

    def _add_asset(self, raw: str | None) -> None:
        raw = _clean_href(raw)
        if not raw or raw.lower().startswith(_SKIP_SCHEMES):
            return
        try:
            norm = normalize_url(urljoin(self.base, raw))
        except ValueError:
            return
        if norm and norm not in self._seen_assets:
            self._seen_assets.add(norm)
            self.assets.append(norm)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script":
            self.script_count += 1
            if attr.get("src"):
                self._add_asset(attr.get("src"))
            if attr.get("type", "").strip().lower() == "application/ld+json":
                self._in_jsonld = True
                self._jsonld_parts = []
        if tag in _SKIP_TAGS:
            self._skip += 1
            return
        if tag == "title":
            self._in_title = True
        elif tag == "h1":
            self._in_h1 = True
        elif tag == "html" and attr.get("lang"):
            self.lang = attr["lang"].strip()
        elif tag == "base" and not self._base_set and attr.get("href"):
            try:
                self.base = urljoin(self.base, _clean_href(attr["href"]))
                self.base_href = self.base
                self._base_set = True
            except ValueError:
                pass
        elif tag in ("a", "area"):
            rel = {t for t in re.split(r"[\s,]+", attr.get("rel", "").lower()) if t}
            if not (self.respect_nofollow and "nofollow" in rel):
                self._add(attr.get("href"))
        elif tag == "link":
            rel = {t for t in re.split(r"[\s,]+", attr.get("rel", "").lower()) if t}
            if rel & _FOLLOW_RELS:
                self._add(attr.get("href"))
            if "canonical" in rel and attr.get("href") and self.canonical is None:
                try:
                    self.canonical = normalize_url(urljoin(self.base, _clean_href(attr["href"])))
                except ValueError:
                    pass
            if "alternate" in rel and attr.get("href"):
                mime = attr.get("type", "").lower()
                href = attr.get("href", "").lower()
                if "rss" in mime or "atom" in mime or "feed+json" in mime or "json" in mime or any(
                    token in href for token in ("rss", "atom", "feed", ".xml")
                ):
                    try:
                        norm = normalize_url(urljoin(self.base, _clean_href(attr["href"])))
                    except ValueError:
                        norm = None
                    if norm and norm not in self.feed_links:
                        self.feed_links.append(norm)
            if rel & {"stylesheet", "icon", "shortcut", "apple-touch-icon", "preload", "modulepreload", "manifest"}:
                self._add_asset(attr.get("href"))
        elif tag in ("img", "input", "embed", "audio", "video", "source", "object"):
            for key in ("src", "data", "poster"):
                if attr.get(key):
                    self._add_asset(attr.get(key))
        elif tag == "script" and attr.get("src"):
            self._add_asset(attr.get("src"))
        elif tag in ("iframe", "frame"):
            self._add(attr.get("src"))
        elif tag == "meta":
            name = attr.get("name", "").lower()
            prop = attr.get("property", "").lower()
            content = attr.get("content", "")
            if name == "description":
                self.meta_description = _collapse(content)
            elif name == "keywords":
                self.meta_keywords = _collapse(content)
            elif name == "robots":
                ni, nf = _robots_flags(content)
                self.noindex = self.noindex or ni
                self.nofollow = self.nofollow or nf
            elif prop.startswith("og:"):
                self.og[prop] = content
            elif name.startswith("twitter:"):
                self.og[name] = content
            if attr.get("http-equiv", "").lower() == "refresh":
                target = _refresh_target(content)
                if target:
                    self._add(target)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() in _SKIP_TAGS:
            self._skip = max(0, self._skip - 1)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "script" and self._in_jsonld:
            self._in_jsonld = False
            raw = "".join(self._jsonld_parts).strip()
            if raw:
                self.jsonld_raw.append(raw)
            self._jsonld_parts = []
        if tag in _SKIP_TAGS:
            self._skip = max(0, self._skip - 1)
        elif tag == "title":
            self._in_title = False
        elif tag == "h1":
            self._in_h1 = False

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._jsonld_parts.append(data)
            return
        if self._in_title:
            self.title_parts.append(data)
        elif self._in_h1:
            self.h1_parts.append(data)
        elif self._skip == 0:
            self.text_parts.append(data)


def _parse_fallback(
    text: str,
    base_url: str,
    extract_text: bool,
    respect_nofollow: bool,
    x_robots_tag: str | None,
    *,
    need_text: bool = False,
) -> ParsedPage:
    page = ParsedPage()
    parser = _FallbackParser(base_url, respect_nofollow)
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        pass
    page.title = _collapse("".join(parser.title_parts))
    page.base_href = parser.base_href
    page.feed_links = parser.feed_links
    page.assets = parser.assets
    page.meta_description = parser.meta_description
    page.meta_keywords = parser.meta_keywords
    page.canonical = parser.canonical
    page.lang = parser.lang
    page.og = parser.og
    page.noindex = parser.noindex
    page.nofollow = parser.nofollow
    if x_robots_tag:
        noindex, nofollow = _robots_flags(x_robots_tag)
        page.noindex = page.noindex or noindex
        page.nofollow = page.nofollow or nofollow
    if not page.title:
        page.title = _collapse(page.og.get("og:title", "") or page.og.get("twitter:title", ""))
    if not page.title:
        page.title = _collapse("".join(parser.h1_parts))
    page.links = parser.links
    page.outlink_count = len(page.links)
    for raw in parser.jsonld_raw:
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(data, list):
            page.jsonld.extend(data)
        else:
            page.jsonld.append(data)
    page.jsonld_count = len(parser.jsonld_raw)
    page.js_required = bool(parser.script_count and page.word_count < 50 and page.outlink_count < 3)
    raw_text = _collapse(" ".join(parser.text_parts))
    if extract_text:
        page.text = raw_text
        page.word_count = len(page.text.split())
        page.text_excerpt = page.text[:600]
        normalized = page.text.lower()
        page.content_hash = hashlib.sha1(normalized.encode("utf-8", errors="ignore")).hexdigest()
        tokens = re.findall(r"[a-z0-9']+", normalized)
        if len(tokens) >= 3:
            shingles = [" ".join(tokens[i : i + 3]) for i in range(0, len(tokens) - 2)]
        else:
            shingles = tokens
        page.simhash = simhash64(shingles[:_MAX_SHINGLES])
    elif need_text:
        page.content_text = raw_text
        page.word_count = len(raw_text.split())
    return page


def parse_html(
    body: bytes,
    content_type: str | None,
    base_url: str,
    extract_text: bool = True,
    respect_nofollow: bool = True,
    x_robots_tag: str | None = None,
    *,
    extract_rules: list[dict[str, Any]] | None = None,
    jsonld: bool = False,
    js_crawl: bool = False,
    assets: bool = False,
    main_content: bool = False,
    markdown: bool = False,
    feeds: bool = False,
) -> ParsedPage:
    page = ParsedPage()
    if not body:
        return page
    text = decode_body(body, content_type)
    if not text.strip():
        return page

    tree, _parser = _parse_tree(text)
    if tree is None:
        fallback = _parse_fallback(
            text,
            base_url,
            extract_text,
            respect_nofollow,
            x_robots_tag,
            need_text=main_content or markdown,
        )
        if js_crawl:
            fallback.js_endpoints, fallback.script_urls = extract_js_endpoints(text, base_url)
        if assets:
            pass
        if main_content or markdown:
            if not fallback.content_text:
                fallback.content_text = fallback.text
            if markdown:
                fallback.content_markdown = fallback.content_text
        if extract_rules:
            fallback.extracted = extract_fields(
                None,
                extract_rules,
                text=fallback.text or fallback.content_text,
                html=text,
                jsonld_blocks=fallback.jsonld,
                base_url=fallback.base_href or base_url,
                url=base_url,
            )
        return fallback

    base = base_url
    base_el = tree.xpath("//base[@href]")
    if base_el:
        href = _clean_href(base_el[0].get("href"))
        if href:
            try:
                base = urljoin(base_url, href)
                page.base_href = base
            except ValueError:
                base = base_url

    title_el = tree.xpath("//title")
    if title_el:
        page.title = _collapse(title_el[0].text_content())

    for el in tree.xpath("//meta"):
        name = (el.get("name") or "").lower()
        prop = (el.get("property") or "").lower()
        content = el.get("content") or ""
        if name == "description":
            page.meta_description = _collapse(content)
        elif name == "keywords":
            page.meta_keywords = _collapse(content)
        elif name == "robots":
            noindex, nofollow = _robots_flags(content)
            page.noindex = page.noindex or noindex
            page.nofollow = page.nofollow or nofollow
        elif prop.startswith("og:"):
            page.og[prop] = content
        elif name.startswith("twitter:"):
            page.og[name] = content

    if x_robots_tag:
        noindex, nofollow = _robots_flags(x_robots_tag)
        page.noindex = page.noindex or noindex
        page.nofollow = page.nofollow or nofollow

    for el in tree.xpath("//link[@rel]"):
        if "canonical" in _rel_tokens(el) and el.get("href"):
            try:
                page.canonical = normalize_url(urljoin(base, _clean_href(el.get("href"))))
            except ValueError:
                pass
            break

    html_el = tree.xpath("//html")
    if html_el:
        page.lang = (html_el[0].get("lang") or html_el[0].get("xml:lang") or "").strip()

    page.jsonld_count = len(tree.xpath("//script[@type='application/ld+json']"))
    jsonld_blocks: list[Any] = parse_jsonld(tree) if jsonld else []
    if jsonld:
        page.jsonld = jsonld_blocks
    page.dom = _dom_metrics(tree)
    if js_crawl:
        page.js_endpoints, page.script_urls = extract_js_endpoints(text, base)
    if assets:
        page.assets = _resolve_assets(tree, base)

    if not page.title:
        page.title = _collapse(page.og.get("og:title", "") or page.og.get("twitter:title", ""))
    if not page.title:
        h1 = tree.xpath("//h1")
        if h1:
            page.title = _collapse(h1[0].text_content())

    page.links = _resolve_links(tree, base, respect_nofollow)
    page.outlink_count = len(page.links)
    if feeds:
        page.feed_links = discover_feed_links(tree, base)
    if main_content or markdown:
        main_text, main_md = extract_main_content(tree, base)
        page.content_text = main_text
        if markdown:
            page.content_markdown = main_md
        if not extract_text and main_text:
            page.word_count = len(main_text.split())

    if extract_text:
        body_el = tree.xpath("//body")
        root = body_el[0] if body_el else tree
        raw_text = _visible_text(root)
        page.text = _collapse(raw_text)
        page.word_count = len(page.text.split())
        page.text_excerpt = page.text[:600]
        normalized = page.text.lower()
        page.content_hash = hashlib.sha1(normalized.encode("utf-8", errors="ignore")).hexdigest()
        tokens = re.findall(r"[a-z0-9']+", normalized)
        if len(tokens) >= 3:
            shingles = [" ".join(tokens[i : i + 3]) for i in range(0, len(tokens) - 2)]
        else:
            shingles = tokens
        page.simhash = simhash64(shingles[:_MAX_SHINGLES])

    page.js_required = _looks_js_required(tree, page)
    if extract_rules:
        page.extracted = extract_fields(
            tree,
            extract_rules,
            text=page.text or page.content_text,
            html=text,
            jsonld_blocks=jsonld_blocks if jsonld else parse_jsonld(tree),
            base_url=base,
            url=base_url,
        )
    return page
