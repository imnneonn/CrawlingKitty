"""User-defined field extraction rules and JSON-LD parsing.

Rules are plain dicts (or CLI shorthands like ``name=selector``) evaluated
against the parsed lxml tree, the visible text, the raw HTML or parsed JSON.
XPath is native to lxml; CSS selectors use the optional ``cssselect`` package
when it is installed. Missing selectors yield ``None`` and never raise.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any
from urllib.parse import urljoin

_WS_RE = re.compile(r"\s+")
_KINDS = ("xpath", "css", "regex", "jsonld", "json")
_TYPE_NAMES = ("str", "int", "float", "url", "bool")
_PSEUDO_TEXT_RE = re.compile(r"::text\s*$")
_PSEUDO_ATTR_RE = re.compile(r"::attr\(\s*([^)]+?)\s*\)\s*$")


@lru_cache(maxsize=512)
def _css_selector(selector: str) -> Any:
    from lxml.cssselect import CSSSelector

    return CSSSelector(selector)


def _collapse(text: Any) -> str:
    return _WS_RE.sub(" ", str(text or "")).strip()


def _json_depth_ok(value: Any, max_depth: int = 100) -> bool:
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            return False
        if isinstance(node, dict):
            stack.extend((child, depth + 1) for child in node.values())
        elif isinstance(node, list):
            stack.extend((child, depth + 1) for child in node)
    return True


def parse_jsonld(tree: Any) -> list[Any]:
    """Return every parsed ``application/ld+json`` block (lists flattened)."""
    out: list[Any] = []
    if tree is None:
        return out
    try:
        blocks = tree.xpath("//script[@type='application/ld+json']")
    except Exception:
        return out
    for el in blocks:
        raw = (el.text or "").strip()
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError, RecursionError):
            continue
        if not _json_depth_ok(data):
            continue
        if isinstance(data, list):
            out.extend(data)
        else:
            out.append(data)
    return out


def _jsonld_values(blocks: list[Any], path: str) -> list[Any]:
    parts = [p for p in str(path or "").split(".") if p]
    values: list[Any] = []

    def walk(node: Any, idx: int) -> None:
        if idx >= len(parts):
            if isinstance(node, list):
                values.extend(node)
            else:
                values.append(node)
            return
        if isinstance(node, list):
            for item in node:
                walk(item, idx)
            return
        if not isinstance(node, dict):
            return
        key = parts[idx]
        if key in node:
            walk(node[key], idx + 1)
        elif "@graph" in node:
            walk(node["@graph"], idx)

    for block in blocks:
        walk(block, 0)
    return values


def _json_path(data: Any, path: str) -> list[Any]:
    """Tiny JSONPath-lite: ``a.b[0].c`` / ``items[*].name`` / ``$..name``."""
    if data is None:
        return []
    text = str(path or "").strip()
    if text.startswith("$"):
        text = text[1:]
    if text.startswith(".."):
        key = text[2:]
        found: list[Any] = []

        def deep(node: Any) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    if k == key:
                        found.append(v)
                    deep(v)
            elif isinstance(node, list):
                for item in node:
                    deep(item)

        try:
            deep(data)
        except RecursionError:
            pass
        return found
    if text.startswith("."):
        text = text[1:]
    tokens: list[Any] = []
    for part in re.findall(r"[^.\[\]]+|\[\d+\]|\[\*\]", text):
        if part.startswith("[") and part.endswith("]"):
            inner = part[1:-1]
            tokens.append("*" if inner == "*" else int(inner))
        else:
            tokens.append(part)
    current: list[Any] = [data]
    for token in tokens:
        nxt: list[Any] = []
        for node in current:
            if token == "*":
                if isinstance(node, list):
                    nxt.extend(node)
                elif isinstance(node, dict):
                    nxt.extend(node.values())
            elif isinstance(token, int):
                if isinstance(node, list) and -len(node) <= token < len(node):
                    nxt.append(node[token])
            elif isinstance(node, dict) and token in node:
                nxt.append(node[token])
        current = nxt
    return current


def _infer_kind(selector: str, explicit: str | None = None) -> tuple[str, str]:
    sel = (selector or "").strip()
    if explicit:
        kind = explicit.lower()
        if kind not in _KINDS:
            raise ValueError(f"unknown extraction kind: {explicit!r}")
        for prefix in ("xpath:", "css:", "regex:", "jsonld:", "json:"):
            if sel.lower().startswith(prefix):
                sel = sel[len(prefix):]
                break
        return kind, sel
    low = sel.lower()
    for prefix, kind in (("xpath:", "xpath"), ("css:", "css"), ("regex:", "regex"), ("jsonld:", "jsonld"), ("json:", "json")):
        if low.startswith(prefix):
            return kind, sel[len(prefix):].strip()
    if sel.startswith("/") or sel.startswith("(") or sel.startswith(".//"):
        return "xpath", sel
    if sel.startswith("$") or sel.startswith(".."):
        return "json", sel
    return "css", sel


def normalize_rule(raw: Any, name: str | None = None) -> dict[str, Any]:
    """Normalise one rule dict / selector string into a canonical rule."""
    if isinstance(raw, str):
        raw = {"selector": raw}
    if not isinstance(raw, dict):
        raise ValueError(f"extraction rule must be a dict or string, got {type(raw).__name__}")
    rule = dict(raw)
    field = str(rule.get("name") or name or "").strip()
    if not field:
        raise ValueError("extraction rule needs a name")
    selector = rule.get("selector")
    if selector is None:
        for key in ("xpath", "css", "regex", "jsonld", "json", "path"):
            if rule.get(key) is not None:
                selector = rule[key]
                if rule.get("kind") is None:
                    if key == "path":
                        rule["kind"] = "json"
                    elif key in ("xpath", "css", "regex", "jsonld", "json"):
                        rule["kind"] = key
                break
    selector = "" if selector is None else str(selector)
    kind, selector = _infer_kind(selector, rule.get("kind"))
    attr = rule.get("attr")
    if kind == "css":
        match = _PSEUDO_ATTR_RE.search(selector)
        if match:
            attr = match.group(1)
            selector = selector[: match.start()].strip()
        elif _PSEUDO_TEXT_RE.search(selector):
            attr = "text"
            selector = _PSEUDO_TEXT_RE.sub("", selector).strip()
    if attr is not None:
        attr = str(attr)
    all_flag = rule.get("all")
    if all_flag is None and kind == "json" and ("[*]" in selector or ".." in selector):
        all_flag = True
    out: dict[str, Any] = {
        "name": field,
        "kind": kind,
        "selector": selector,
        "attr": attr,
        "all": bool(all_flag),
        "regex": rule.get("regex"),
        "group": rule.get("group"),
        "join": rule.get("join"),
        "type": (str(rule["type"]).lower() if rule.get("type") else None),
        "source": (str(rule.get("source")).lower() if rule.get("source") else "text"),
        "route": rule.get("route"),
        "default": rule.get("default"),
    }
    if out["type"] is not None and out["type"] not in _TYPE_NAMES:
        raise ValueError(f"unknown extraction type: {out['type']!r}")
    if kind == "regex" and selector:
        try:
            re.compile(selector)
        except re.error as exc:
            raise ValueError(f"invalid extraction regex for {field!r}: {exc}") from exc
    if out["regex"]:
        try:
            re.compile(str(out["regex"]))
        except re.error as exc:
            raise ValueError(f"invalid extraction regex for {field!r}: {exc}") from exc
    if out["route"]:
        try:
            re.compile(str(out["route"]))
        except re.error as exc:
            raise ValueError(f"invalid route regex for {field!r}: {exc}") from exc
    return out


def parse_shorthand(spec: str) -> dict[str, Any]:
    """Parse ``name=selector[@attr]`` (or ``name=xpath:...``) into a rule."""
    text = (spec or "").strip()
    if "=" not in text:
        raise ValueError(f"extraction rule must look like name=selector: {spec!r}")
    name, selector = text.split("=", 1)
    name = name.strip()
    selector = selector.strip()
    if not name or not selector:
        raise ValueError(f"extraction rule must look like name=selector: {spec!r}")
    kind, body = _infer_kind(selector)
    attr = None
    if kind == "css" and "@" in body:
        head, tail = body.rsplit("@", 1)
        if head and re.fullmatch(r"[A-Za-z_:][-A-Za-z0-9_:.]*", tail):
            body = head
            attr = tail
    rule: dict[str, Any] = {"name": name, "kind": kind, "selector": body}
    if attr is not None:
        rule["attr"] = attr
    return normalize_rule(rule)


def parse_extract_specs(specs: list[str] | None = None, file_path: str | None = None) -> list[dict[str, Any]]:
    """Combine a JSON rule file and CLI ``--extract`` shorthands (CLI wins)."""
    rules: dict[str, dict[str, Any]] = {}
    if file_path:
        try:
            with open(file_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except OSError as exc:
            raise ValueError(f"cannot read extract file: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in extract file: {exc}") from exc
        if isinstance(data, dict):
            for name, value in data.items():
                rule = normalize_rule(value, name=name)
                rules[rule["name"]] = rule
        elif isinstance(data, list):
            for item in data:
                rule = normalize_rule(item)
                rules[rule["name"]] = rule
        else:
            raise ValueError("extract file must contain a JSON object or list of rules")
    for spec in specs or []:
        if not spec or not str(spec).strip():
            continue
        rule = parse_shorthand(str(spec))
        rules[rule["name"]] = rule
    return list(rules.values())


def _node_values(nodes: list[Any], rule: dict[str, Any]) -> list[Any]:
    attr = rule.get("attr")
    out: list[Any] = []
    for node in nodes:
        if isinstance(node, str):
            out.append(node)
            continue
        if hasattr(node, "get") and hasattr(node, "text_content"):
            if attr in (None, "text", "textContent", "innerText"):
                out.append(_collapse(node.text_content()))
            elif attr in ("html", "innerHTML", "outerHTML"):
                try:
                    from lxml import etree

                    if attr == "outerHTML":
                        out.append(etree.tostring(node, encoding="unicode", method="html", with_tail=False))
                    else:
                        parts: list[str] = []
                        if node.text:
                            parts.append(node.text)
                        for child in node:
                            parts.append(etree.tostring(child, encoding="unicode", method="html", with_tail=True))
                        out.append("".join(parts))
                except Exception:
                    out.append(_collapse(node.text_content()))
            else:
                out.append(node.get(attr))
        else:
            out.append(str(node))
    return out


def _convert(value: Any, rule: dict[str, Any], base_url: str | None) -> Any:
    if value is None:
        return None
    kind = rule.get("type")
    if kind is None:
        return value
    try:
        if kind == "str":
            return str(value)
        if kind == "int":
            return int(float(str(value).replace(",", "").strip()))
        if kind == "float":
            return float(str(value).replace(",", "").strip())
        if kind == "bool":
            return str(value).strip().lower() in ("1", "true", "yes", "on")
        if kind == "url":
            text = str(value).strip()
            if not text:
                return None
            return urljoin(base_url or "", text)
    except (TypeError, ValueError):
        return None
    return value


def _finalize(values: list[Any], rule: dict[str, Any], base_url: str | None) -> Any:
    pattern = rule.get("regex")
    if pattern:
        rx = re.compile(str(pattern))
        group = rule.get("group")
        processed: list[Any] = []
        for value in values:
            if value is None:
                continue
            match = rx.search(str(value))
            if not match:
                continue
            if group is not None:
                try:
                    processed.append(match.group(int(group)))
                except (IndexError, ValueError):
                    continue
            elif match.groups():
                processed.append(match.group(1))
            else:
                processed.append(match.group(0))
        values = processed
    values = [v for v in values if v is not None and v != ""]
    if rule.get("join"):
        joined = str(rule["join"]).join(str(v) for v in values)
        return _convert(joined, rule, base_url) if joined else rule.get("default")
    if rule.get("all"):
        return [_convert(v, rule, base_url) for v in values]
    if not values:
        return rule.get("default")
    return _convert(values[0], rule, base_url)


def _eval_rule(
    tree: Any,
    rule: dict[str, Any],
    *,
    text: str,
    html: str,
    json_data: Any,
    jsonld_blocks: list[Any],
    base_url: str | None,
) -> Any:
    kind = rule["kind"]
    selector = rule["selector"]
    if kind == "xpath":
        if tree is None:
            return rule.get("default")
        try:
            nodes = tree.xpath(selector)
        except Exception:
            return rule.get("default")
        if not isinstance(nodes, list):
            nodes = [nodes]
        return _finalize(_node_values(nodes, rule), rule, base_url)
    if kind == "css":
        if tree is None:
            return rule.get("default")
        try:
            nodes = _css_selector(selector)(tree)
        except Exception:
            return rule.get("default")
        return _finalize(_node_values(list(nodes), rule), rule, base_url)
    if kind == "regex":
        source = html if rule.get("source") == "html" else text
        if not source:
            return rule.get("default")
        rx = re.compile(str(selector))
        group = rule.get("group")
        found: list[Any] = []
        for match in rx.finditer(source):
            if group is not None:
                try:
                    found.append(match.group(int(group)))
                except (IndexError, ValueError):
                    continue
            elif match.groups():
                found.append(match.group(1))
            else:
                found.append(match.group(0))
        return _finalize(found, rule, base_url)
    if kind == "jsonld":
        return _finalize(_jsonld_values(jsonld_blocks, selector), rule, base_url)
    if kind == "json":
        return _finalize(_json_path(json_data, selector), rule, base_url)
    return rule.get("default")


def extract_fields(
    tree: Any,
    rules: list[dict[str, Any]] | None,
    *,
    text: str = "",
    html: str = "",
    json_data: Any = None,
    jsonld_blocks: list[Any] | None = None,
    base_url: str | None = None,
    url: str | None = None,
) -> dict[str, Any]:
    """Evaluate *rules* and return ``{field: value}`` (missing -> ``None``)."""
    if not rules:
        return {}
    blocks = jsonld_blocks if jsonld_blocks is not None else parse_jsonld(tree)
    out: dict[str, Any] = {}
    for rule in rules:
        route = rule.get("route")
        if route and url and not re.search(str(route), url):
            continue
        try:
            out[rule["name"]] = _eval_rule(
                tree,
                rule,
                text=text,
                html=html,
                json_data=json_data,
                jsonld_blocks=blocks,
                base_url=base_url,
            )
        except Exception:
            out[rule["name"]] = rule.get("default")
    return out
