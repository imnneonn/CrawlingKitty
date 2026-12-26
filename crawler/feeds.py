"""RSS / Atom / JSON Feed discovery and parsing."""

from __future__ import annotations

import html as _html
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from lxml import etree

from .urls import normalize_url

FEED_MIMES = (
    "application/rss+xml",
    "application/atom+xml",
    "application/feed+json",
    "application/rdf+xml",
    "application/x-rss+xml",
)

_FEED_LINK_TYPES = {
    "application/rss+xml",
    "application/atom+xml",
    "application/feed+json",
    "application/rdf+xml",
    "application/x-rss+xml",
    "application/xml",
    "text/xml",
}
_FEED_PATH_RE = re.compile(r"(?:^|/)(?:feed|rss|atom|rss2|index)(?:\.(?:xml|rss|atom|json))?/?$", re.IGNORECASE)
_FEED_EXT_RE = re.compile(r"\.(?:rss|atom)$", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")
_XML_DECL_RE = re.compile(
    rb"^\s*(?:<\?xml[^>]*\?>\s*)?(?:<!--.*?-->\s*)*(?:<!DOCTYPE[^>\[]*(?:\[[^\]]*\])?\s*>\s*)?"
    rb"<(?:[A-Za-z_][\w.-]*:)?(?:rss|feed|RDF)\b",
    re.IGNORECASE | re.DOTALL,
)
_ATOM_NS = "http://www.w3.org/2005/Atom"
_RSS1_NS = "http://purl.org/rss/1.0/"
_CONTENT_NS = "http://purl.org/rss/1.0/modules/content/"
_DC_NS = "http://purl.org/dc/elements/1.1/"


@dataclass
class FeedEntry:
    title: str = ""
    link: str = ""
    published: str = ""
    summary: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"title": self.title, "link": self.link, "published": self.published, "summary": self.summary}


@dataclass
class FeedResult:
    kind: str = ""
    title: str = ""
    entries: list[FeedEntry] = field(default_factory=list)
    error: str | None = None


def _collapse(text: str) -> str:
    return _WS_RE.sub(" ", _html.unescape(text or "")).strip()


def _strip_bom(body: bytes) -> bytes:
    if body.startswith(b"\xef\xbb\xbf"):
        return body[3:]
    return body


def _element_text(el: Any) -> str:
    if hasattr(el, "text_content"):
        return el.text_content()
    return "".join(el.itertext())


def _local(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1].lower()


def _text(el: Any, *names: str) -> str:
    for name in names:
        for child in el:
            if _local(child.tag) == name:
                value = _collapse(_element_text(child))
                if value:
                    return value
    return ""


def _atom_link(el: Any) -> str:
    fallback = ""
    for child in el:
        if _local(child.tag) != "link":
            continue
        href = (child.get("href") or "").strip()
        if not href:
            continue
        rel = (child.get("rel") or "alternate").lower()
        if rel == "alternate":
            return href
        if not fallback:
            fallback = href
    return fallback


def is_feed(content_type: str | None, body: bytes) -> bool:
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    if mime in FEED_MIMES:
        return True
    raw = _strip_bom(body or b"")
    head = raw[:4096]
    if mime in ("application/json", "application/feed+json", "text/json"):
        if b'"items"' not in raw:
            return False
        try:
            data = json.loads(raw.decode("utf-8-sig", errors="ignore"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return False
        return isinstance(data, dict) and "items" in data and ("version" in data or "title" in data)
    if mime in ("application/xml", "text/xml", "application/rdf+xml", ""):
        return bool(_XML_DECL_RE.search(head))
    return False


def _parse_json_feed(data: dict[str, Any], base_url: str) -> FeedResult:
    result = FeedResult(kind="json", title=_collapse(str(data.get("title") or "")))
    for item in data.get("items") or []:
        if not isinstance(item, dict):
            continue
        link = str(item.get("url") or item.get("external_url") or "").strip()
        if link:
            try:
                link = normalize_url(urljoin(base_url, link)) or ""
            except ValueError:
                link = ""
        result.entries.append(
            FeedEntry(
                title=_collapse(str(item.get("title") or "")),
                link=link,
                published=_collapse(str(item.get("date_published") or item.get("date_modified") or "")),
                summary=_collapse(str(item.get("summary") or item.get("content_text") or ""))[:500],
            )
        )
    return result


def parse_feed(body: bytes, content_type: str | None, base_url: str) -> FeedResult:
    """Parse an RSS/Atom/JSON feed body into entries with resolved links."""
    if not body:
        return FeedResult(error="empty")
    body = _strip_bom(body)
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    if mime in ("application/json", "application/feed+json", "text/json"):
        try:
            data = json.loads(body.decode("utf-8-sig", errors="replace"))
        except (ValueError, RecursionError) as exc:
            return FeedResult(error=f"json_error: {exc}")
        if isinstance(data, dict):
            return _parse_json_feed(data, base_url)
        return FeedResult(error="json_not_object")
    parser = etree.XMLParser(recover=True, no_network=True, resolve_entities=False, huge_tree=False, remove_comments=True)
    try:
        root = etree.fromstring(body, parser=parser)
    except (etree.XMLSyntaxError, ValueError, RecursionError) as exc:
        return FeedResult(error=f"xml_error: {exc}")
    if root is None:
        return FeedResult(error="xml_empty")
    kind = _local(root.tag)
    result = FeedResult(kind=kind)
    if kind == "feed":
        result.title = _text(root, "title")
        for entry in root:
            if _local(entry.tag) != "entry":
                continue
            link = _atom_link(entry)
            if link:
                try:
                    link = normalize_url(urljoin(base_url, link)) or ""
                except ValueError:
                    link = ""
            result.entries.append(
                FeedEntry(
                    title=_text(entry, "title"),
                    link=link,
                    published=_text(entry, "published", "updated"),
                    summary=_text(entry, "summary", "content")[:500],
                )
            )
        return result
    if kind in ("rss", "rdf"):
        channel = None
        for child in root:
            if _local(child.tag) == "channel":
                channel = child
                break
        if channel is not None:
            result.title = _text(channel, "title")
        items = [el for el in root.iter() if _local(el.tag) == "item"]
        for item in items:
            link = _text(item, "link")
            if not link:
                for child in item:
                    if _local(child.tag) == "link":
                        link = (child.get("href") or child.text or "").strip()
                        if link:
                            break
            if link:
                try:
                    link = normalize_url(urljoin(base_url, link)) or ""
                except ValueError:
                    link = ""
            result.entries.append(
                FeedEntry(
                    title=_text(item, "title"),
                    link=link,
                    published=_text(item, "pubdate", "published", "updated", "date"),
                    summary=_text(item, "description", "summary", "encoded")[:500],
                )
            )
        return result
    return FeedResult(error=f"unknown_root: {kind}")


def discover_feed_links(tree: Any, base_url: str) -> list[str]:
    """Find feed URLs advertised by ``<link rel="alternate">`` or feed-like anchors."""
    found: list[str] = []

    def add(raw: str | None) -> None:
        if not raw:
            return
        raw = raw.strip()
        if not raw or raw.startswith(("javascript:", "mailto:", "data:", "#")):
            return
        try:
            url = normalize_url(urljoin(base_url, raw))
        except ValueError:
            return
        if url and url not in found:
            found.append(url)

    try:
        for el in tree.xpath("//link[@href]"):
            rels = {token.lower() for token in (el.get("rel") or "").split()}
            if "alternate" not in rels:
                continue
            ctype = (el.get("type") or "").split(";", 1)[0].strip().lower()
            if ctype in _FEED_LINK_TYPES:
                add(el.get("href"))
        for el in tree.xpath("//a[@href]"):
            href = (el.get("href") or "").strip()
            if not href:
                continue
            path = href.split("?", 1)[0].split("#", 1)[0]
            if _FEED_EXT_RE.search(path) or _FEED_PATH_RE.search(path):
                add(href)
    except Exception:
        pass
    return found


COMMON_FEED_PATHS = ("/feed", "/feed.xml", "/rss.xml", "/atom.xml", "/feed.json")
