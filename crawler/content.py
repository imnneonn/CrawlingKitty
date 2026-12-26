"""Readability-style main-content extraction and HTML-to-Markdown conversion.

Used by ``--main-content`` / ``--markdown``: picks the most article-like node
in a parsed document (scoring text length, paragraph count, link density and
class/id hints) and converts it to clean text and Markdown without external
dependencies.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

from .urls import normalize_url

_WS_RE = re.compile(r"\s+")
_MULTI_NL_RE = re.compile(r"\n{3,}")

_POSITIVE_HINTS = (
    "article", "content", "post", "entry", "main", "body", "text", "story",
    "blog", "page", "prose", "markdown", "readme", "document", "detail",
)
_NEGATIVE_HINTS = (
    "nav", "menu", "sidebar", "footer", "header", "comment", "share", "related",
    "breadcrumb", "pagination", "pager", "advert", "promo", "banner", "cookie",
    "popup", "modal", "subscribe", "newsletter", "social", "widget", "toolbar",
    "masthead", "skip-link", "site-header", "site-footer",
)
_SKIP_TAGS = {"script", "style", "noscript", "template", "svg", "canvas", "iframe"}
_BLOCK_TAGS = {
    "address", "article", "aside", "blockquote", "dd", "details", "div", "dl",
    "dt", "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3",
    "h4", "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p", "pre",
    "section", "table", "ul",
}


def _collapse(text: str) -> str:
    return _WS_RE.sub(" ", text or "").strip()


def _tag(el: Any) -> str:
    tag = getattr(el, "tag", "")
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1].lower()


def _hint_text(el: Any) -> str:
    parts = [el.get("class") or "", el.get("id") or ""]
    return " ".join(parts).lower()


def _hint_weight(el: Any) -> float:
    hints = _hint_text(el)
    if not hints:
        return 0.0
    weight = 0.0
    for hint in _POSITIVE_HINTS:
        if hint in hints:
            weight += 0.35
    for hint in _NEGATIVE_HINTS:
        if hint in hints:
            weight -= 0.6
    return max(-1.0, min(1.0, weight))


def _in_noise(el: Any, stop: Any) -> bool:
    parent = el.getparent()
    while parent is not None and parent is not stop:
        if _tag(parent) in ("nav", "footer", "aside"):
            return True
        parent = parent.getparent()
    return False


def _noise_text_len(el: Any) -> int:
    noise = 0
    for tag in ("nav", "footer", "aside"):
        try:
            for sub in el.xpath(f".//{tag}"):
                noise += len(node_to_text(sub))
        except Exception:
            pass
    return noise


def _link_density(el: Any) -> float:
    try:
        total = len(node_to_text(el)) - _noise_text_len(el)
        if total <= 0:
            return 0.0
        linked = 0
        for a in el.xpath(".//a"):
            if _in_noise(a, el):
                continue
            linked += len(_collapse(a.text_content()))
    except Exception:
        return 0.0
    return min(1.0, linked / total)


def _paragraph_bonus(el: Any) -> float:
    try:
        paras = el.xpath(".//p")
    except Exception:
        return 0.0
    bonus = 0.0
    for p in paras:
        length = len(_collapse(p.text_content()))
        if length >= 40:
            bonus += 30.0
        elif length >= 15:
            bonus += 10.0
    return bonus


def _score_node(el: Any) -> float:
    try:
        text_len = len(node_to_text(el)) - _noise_text_len(el)
    except Exception:
        return 0.0
    if text_len < 60:
        return 0.0
    density = _link_density(el)
    if density >= 0.6:
        return 0.0
    tag = _tag(el)
    base = 0.0
    if tag in ("article", "main"):
        base += 250.0
    elif tag == "section":
        base += 40.0
    elif tag == "div":
        base += 10.0
    role = (el.get("role") or "").lower()
    if role == "main":
        base += 200.0
    elif role in ("navigation", "banner", "contentinfo", "complementary"):
        base -= 300.0
    score = base + text_len * (1.0 - density) * (1.0 + _hint_weight(el)) + _paragraph_bonus(el)
    return score


def pick_main_node(tree: Any) -> Any:
    """Return the best content node in *tree* (falls back to ``body``)."""
    candidates: list[Any] = []
    try:
        candidates = tree.xpath("//article | //main | //*[@role='main'] | //section | //div | //td")
    except Exception:
        candidates = []
    best: Any = None
    best_score = 0.0
    for el in candidates:
        score = _score_node(el)
        if score > best_score:
            best = el
            best_score = score
    if best is not None:
        return best
    try:
        body = tree.xpath("//body")
        if body:
            return body[0]
    except Exception:
        pass
    return tree


def _collect_text(node: Any, parts: list[str]) -> None:
    stack: list[tuple[Any, bool]] = [(node, False)]
    while stack:
        el, closing = stack.pop()
        tag = _tag(el)
        block = tag in _BLOCK_TAGS or tag in ("td", "th", "tr")
        if closing:
            if block:
                parts.append(" ")
            if el.tail:
                parts.append(el.tail)
            continue
        if tag in _SKIP_TAGS:
            if el.tail:
                parts.append(el.tail)
            continue
        if tag == "br":
            parts.append("\n")
            if el.tail:
                parts.append(el.tail)
            continue
        if block:
            parts.append(" ")
        if el.text:
            parts.append(el.text)
        stack.append((el, True))
        for child in reversed(list(el)):
            stack.append((child, False))


def node_to_text(node: Any) -> str:
    parts: list[str] = []
    try:
        _collect_text(node, parts)
    except Exception:
        return ""
    return _collapse("".join(parts))


def _inline_text(node: Any, base_url: str) -> str:
    """Render inline content (links, emphasis, code, images) as Markdown."""
    tag = _tag(node)
    if tag in _SKIP_TAGS:
        return ""
    if tag == "br":
        return "\n"
    if tag == "img":
        alt = _collapse(node.get("alt") or "")
        src = node.get("src") or node.get("data-src") or ""
        if not src:
            return ""
        try:
            src = urljoin(base_url, src) if base_url else src
        except ValueError:
            pass
        return f"![{alt}]({src})"
    if tag == "a":
        href = node.get("href") or ""
        inner = _inline_children(node, base_url).strip()
        if not inner:
            return ""
        if not href or href.startswith(("javascript:", "#")):
            return inner
        try:
            href = urljoin(base_url, href) if base_url else href
        except ValueError:
            pass
        return f"[{inner}]({href})"
    if tag in ("strong", "b"):
        inner = _inline_children(node, base_url).strip()
        return f"**{inner}**" if inner else ""
    if tag in ("em", "i"):
        inner = _inline_children(node, base_url).strip()
        return f"*{inner}*" if inner else ""
    if tag == "code":
        inner = _collapse(node.text_content())
        return f"`{inner}`" if inner else ""
    if tag in ("del", "s", "strike"):
        inner = _inline_children(node, base_url).strip()
        return f"~~{inner}~~" if inner else ""
    return _inline_children(node, base_url)


def _inline_children(node: Any, base_url: str) -> str:
    parts: list[str] = []
    if node.text:
        parts.append(node.text)
    for child in node:
        parts.append(_inline_text(child, base_url))
        if child.tail:
            parts.append(child.tail)
    return "".join(parts)


def _inline_without_lists(node: Any, base_url: str) -> str:
    parts: list[str] = []
    if node.text:
        parts.append(node.text)
    for child in node:
        tag = _tag(child)
        if tag in ("ul", "ol"):
            if child.tail:
                parts.append(child.tail)
            continue
        if tag in _BLOCK_TAGS:
            parts.append(_inline_without_lists(child, base_url))
        else:
            parts.append(_inline_text(child, base_url))
        if child.tail:
            parts.append(child.tail)
    return "".join(parts)


def _nested_lists(li: Any) -> list[Any]:
    nested: list[Any] = []
    for child in li:
        tag = _tag(child)
        if tag in ("ul", "ol"):
            nested.append(child)
            continue
        if tag in _SKIP_TAGS:
            continue
        for sub in child.xpath(".//ul | .//ol"):
            ancestor = sub.getparent()
            top = True
            while ancestor is not None and ancestor is not li:
                if _tag(ancestor) in ("ul", "ol"):
                    top = False
                    break
                ancestor = ancestor.getparent()
            if top:
                nested.append(sub)
    return nested


def _list_markdown(node: Any, base_url: str, ordered: bool, depth: int = 0) -> str:
    lines: list[str] = []
    index = 0
    for child in node:
        if _tag(child) != "li":
            continue
        inline = _collapse(_inline_without_lists(child, base_url))
        nested = _nested_lists(child)
        if not inline and not nested:
            continue
        index += 1
        marker = f"{index}. " if ordered else "- "
        indent = "  " * depth
        if inline:
            lines.append(f"{indent}{marker}{inline}")
        for sub in nested:
            sub_md = _list_markdown(sub, base_url, _tag(sub) == "ol", depth + 1)
            if sub_md:
                lines.append(sub_md)
    return "\n".join(lines)


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _table_markdown(node: Any, base_url: str) -> str:
    rows: list[list[str]] = []
    try:
        trs = node.xpath("./tr | ./thead/tr | ./tbody/tr | ./tfoot/tr")
    except Exception:
        trs = []
    for tr in trs:
        cells = [
            _md_cell(_collapse(_inline_children(cell, base_url)))
            for cell in tr
            if _tag(cell) in ("td", "th")
        ]
        if cells:
            rows.append(cells)
    if not rows:
        return ""
    width = max(len(r) for r in rows)
    rows = [r + [""] * (width - len(r)) for r in rows]
    out = ["| " + " | ".join(rows[0]) + " |", "| " + " | ".join("---" for _ in range(width)) + " |"]
    for row in rows[1:]:
        out.append("| " + " | ".join(row) + " |")
    return "\n".join(out)


def _block_markdown(node: Any, base_url: str) -> str:
    tag = _tag(node)
    if tag in _SKIP_TAGS:
        return ""
    if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
        level = int(tag[1])
        text = _collapse(_inline_children(node, base_url))
        return f"{'#' * level} {text}\n\n" if text else ""
    if tag == "p":
        text = _collapse(_inline_children(node, base_url))
        return f"{text}\n\n" if text else ""
    if tag == "hr":
        return "---\n\n"
    if tag == "pre":
        code = node.text_content() or ""
        code = code.strip("\n")
        return f"```\n{code}\n```\n\n" if code.strip() else ""
    if tag == "blockquote":
        inner = _children_markdown(node, base_url).strip()
        if not inner:
            return ""
        quoted = "\n".join(f"> {line}" if line else ">" for line in inner.splitlines())
        return quoted + "\n\n"
    if tag in ("ul", "ol"):
        md = _list_markdown(node, base_url, ordered=tag == "ol")
        return md + "\n\n" if md else ""
    if tag == "table":
        md = _table_markdown(node, base_url)
        return md + "\n\n" if md else ""
    if tag in ("div", "section", "article", "main", "header", "footer", "aside", "nav", "figure", "figcaption", "details", "summary"):
        return _children_markdown(node, base_url)
    if tag in _BLOCK_TAGS:
        return _children_markdown(node, base_url)
    inline = _collapse(_inline_children(node, base_url))
    return f"{inline}\n\n" if inline else ""


def _children_markdown(node: Any, base_url: str) -> str:
    parts: list[str] = []
    inline: list[str] = []

    def flush() -> None:
        if not inline:
            return
        raw = "".join(inline)
        inline.clear()
        raw = re.sub(r"[ \t\r\f\v]+", " ", raw)
        raw = re.sub(r" *\n *", "\n", raw).strip()
        if raw:
            parts.append(raw + "\n\n")

    if node.text:
        inline.append(node.text)
    for child in node:
        if _tag(child) in _BLOCK_TAGS:
            flush()
            parts.append(_block_markdown(child, base_url))
        else:
            inline.append(_inline_text(child, base_url))
        if child.tail:
            inline.append(child.tail)
    flush()
    return "".join(parts)


def node_to_markdown(node: Any, base_url: str = "") -> str:
    text = _children_markdown(node, base_url)
    text = _MULTI_NL_RE.sub("\n\n", text)
    lines = [line.rstrip() for line in text.splitlines()]
    return "\n".join(lines).strip()


def extract_main_content(tree: Any, base_url: str = "") -> tuple[str, str]:
    """Return ``(plain_text, markdown)`` for the main content of *tree*."""
    node = pick_main_node(tree)
    text = node_to_text(node)
    try:
        markdown = node_to_markdown(node, base_url)
    except RecursionError:
        markdown = text
    return text, markdown
