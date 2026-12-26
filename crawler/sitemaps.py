"""Sitemap parsing and discovery (sitemaps.org protocol)."""

from __future__ import annotations

import gzip
import io
import re
import zlib
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin

from lxml import etree

from .robots import RobotsCache
from .urls import normalize_url, url_origin

MAX_SITEMAP_BYTES = 50 * 1024 * 1024
COMMON_SITEMAP_PATHS = (
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/sitemap-index.xml",
    "/sitemap.xml.gz",
    "/sitemap/index.xml",
)

_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)


def _localname(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def _parse_entries(data: bytes, max_urls: int = 50_000) -> tuple[list[dict[str, str]], list[str]]:
    """Return ``(entries, child_sitemaps)`` where entries carry loc/lastmod/priority/changefreq."""
    if not data:
        return [], []
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                data = gz.read(MAX_SITEMAP_BYTES + 1)
        except (OSError, EOFError, zlib.error):
            return [], []
    if len(data) > MAX_SITEMAP_BYTES:
        data = data[:MAX_SITEMAP_BYTES]

    entries: list[dict[str, str]] = []
    children: list[str] = []
    try:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, recover=True, huge_tree=False)
        root = etree.fromstring(data, parser=parser)
    except (etree.XMLSyntaxError, etree.ParserError, ValueError, RecursionError):
        root = None

    if root is not None:
        root_name = _localname(root.tag)
        if root_name == "sitemapindex":
            for child in root:
                if _localname(child.tag) != "sitemap":
                    continue
                for sub in child:
                    if _localname(sub.tag) == "loc" and sub.text:
                        loc = sub.text.strip()
                        if loc:
                            children.append(loc)
                        break
        elif root_name == "urlset":
            for child in root:
                if _localname(child.tag) != "url":
                    continue
                entry: dict[str, str] = {}
                for sub in child:
                    name = _localname(sub.tag)
                    if name in ("loc", "lastmod", "priority", "changefreq") and sub.text:
                        entry[name] = sub.text.strip()
                if entry.get("loc"):
                    entries.append(entry)
                if len(entries) >= max_urls:
                    break
        else:
            # Unknown root: fall back to a regex scan for <loc>.
            entries = [{"loc": m.group(1)} for m in _LOC_RE.finditer(data.decode("utf-8", errors="replace"))][:max_urls]
    else:
        text = data.decode("utf-8", errors="replace")
        if "<sitemapindex" in text.lower():
            children = [m.group(1) for m in _LOC_RE.finditer(text)]
        elif "<urlset" in text.lower():
            entries = [{"loc": m.group(1)} for m in _LOC_RE.finditer(text)][:max_urls]
        else:
            # Plain-text sitemap: one URL per line.
            for line in text.splitlines():
                line = line.strip()
                if line.startswith("http://") or line.startswith("https://"):
                    entries.append({"loc": line})
                    if len(entries) >= max_urls:
                        break
    return entries, children


def parse_sitemap(data: bytes, max_urls: int = 50_000) -> tuple[list[str], list[str]]:
    """Return ``(page_urls, child_sitemaps)`` from sitemap bytes."""
    entries, children = _parse_entries(data, max_urls=max_urls)
    return [e["loc"] for e in entries if e.get("loc")], children


def parse_sitemap_entries(data: bytes, max_urls: int = 50_000) -> tuple[list[dict[str, str]], list[str]]:
    """Return ``(entries, child_sitemaps)`` with loc/lastmod/priority/changefreq metadata."""
    return _parse_entries(data, max_urls=max_urls)


async def discover_sitemaps(
    fetch: Callable[[str, int], Awaitable[tuple[int | None, bytes]]],
    robots_cache: RobotsCache,
    origins: list[str],
    max_sitemaps: int = 50,
    max_urls: int = 50_000,
    *,
    since: str | None = None,
    with_meta: bool = False,
) -> list[Any]:
    """Discover page URLs from robots.txt sitemap directives and common paths.

    With ``with_meta=True`` returns dicts ``{loc, lastmod, priority, changefreq}``
    (``since`` filters entries whose ``lastmod`` is older than the given date).
    """
    candidates: list[str] = []
    seen_candidates: set[str] = set()

    def add_candidate(url: str) -> None:
        norm = normalize_url(url)
        if norm and norm not in seen_candidates:
            seen_candidates.add(norm)
            candidates.append(norm)

    for sm in robots_cache.sitemaps_for(origins):
        add_candidate(sm)
    for origin in origins:
        for path in COMMON_SITEMAP_PATHS:
            add_candidate(origin.rstrip("/") + path)

    urls: list[Any] = []
    seen_urls: set[str] = set()
    processed = 0
    queue = list(candidates)
    while queue and processed < max_sitemaps and len(urls) < max_urls:
        sm_url = queue.pop(0)
        processed += 1
        try:
            status, body = await fetch(sm_url, MAX_SITEMAP_BYTES)
        except Exception:
            continue
        if status is None or not (200 <= status < 300) or not body:
            continue
        entries, children = _parse_entries(body, max_urls=max_urls - len(urls))
        sm_origin = url_origin(sm_url)
        for child in children:
            child_url = normalize_url(urljoin(sm_url, child))
            if not child_url or url_origin(child_url) != sm_origin:
                continue
            if child_url in seen_candidates:
                continue
            seen_candidates.add(child_url)
            queue.append(child_url)
        for entry in entries:
            page = entry.get("loc", "")
            norm = normalize_url(page)
            if not norm or norm in seen_urls:
                continue
            lastmod = entry.get("lastmod", "")
            if since and lastmod and lastmod[: len(since)] < since:
                continue
            seen_urls.add(norm)
            if with_meta:
                try:
                    priority = float(entry.get("priority", "") or 0.0)
                except ValueError:
                    priority = 0.0
                urls.append(
                    {
                        "loc": norm,
                        "lastmod": lastmod,
                        "priority": priority,
                        "changefreq": entry.get("changefreq", ""),
                    }
                )
            else:
                urls.append(norm)
            if len(urls) >= max_urls:
                break
    return urls
