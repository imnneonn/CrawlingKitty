"""Compare two crawl result files (JSONL or JSON arrays)."""

from __future__ import annotations

import json
from typing import Any


def load_records(path: str) -> list[dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read().strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        return [r for r in data if isinstance(r, dict)]
    records: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _digest(record: dict[str, Any]) -> str:
    return str(record.get("content_digest") or record.get("content_hash") or "")


def _index(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for record in records:
        url = str(record.get("url") or "")
        if url:
            out[url] = record
    return out


def diff_records(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> dict[str, Any]:
    """Return added / removed / changed / unchanged URLs between two result sets."""
    old_by_url = _index(old)
    new_by_url = _index(new)
    added = [url for url in new_by_url if url not in old_by_url]
    removed = [url for url in old_by_url if url not in new_by_url]
    changed: list[dict[str, Any]] = []
    unchanged = 0
    for url, new_rec in new_by_url.items():
        old_rec = old_by_url.get(url)
        if old_rec is None:
            continue
        old_digest = _digest(old_rec)
        new_digest = _digest(new_rec)
        if old_digest and new_digest:
            is_changed = old_digest != new_digest
        else:
            is_changed = (
                old_digest != new_digest
                or old_rec.get("status") != new_rec.get("status")
                or old_rec.get("error") != new_rec.get("error")
            )
        if is_changed:
            changed.append(
                {
                    "url": url,
                    "old_status": old_rec.get("status"),
                    "new_status": new_rec.get("status"),
                    "old_title": old_rec.get("title") or "",
                    "new_title": new_rec.get("title") or "",
                    "old_digest": old_digest,
                    "new_digest": new_digest,
                }
            )
        else:
            unchanged += 1
    return {
        "old_count": len(old_by_url),
        "new_count": len(new_by_url),
        "added": sorted(added),
        "removed": sorted(removed),
        "changed": sorted(changed, key=lambda item: item["url"]),
        "unchanged": unchanged,
    }


def format_diff(diff: dict[str, Any]) -> str:
    lines = [
        f"old: {diff['old_count']} URLs  new: {diff['new_count']} URLs",
        f"added: {len(diff['added'])}  removed: {len(diff['removed'])}  "
        f"changed: {len(diff['changed'])}  unchanged: {diff['unchanged']}",
    ]
    if diff["added"]:
        lines.append("")
        lines.append("Added:")
        lines.extend(f"  + {url}" for url in diff["added"])
    if diff["removed"]:
        lines.append("")
        lines.append("Removed:")
        lines.extend(f"  - {url}" for url in diff["removed"])
    if diff["changed"]:
        lines.append("")
        lines.append("Changed:")
        for item in diff["changed"]:
            lines.append(f"  ~ {item['url']}  ({item['old_status']} -> {item['new_status']})")
    return "\n".join(lines)
