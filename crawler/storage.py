"""Result persistence: JSONL, JSON and CSV."""

from __future__ import annotations

import csv
import json
import os
import time
from typing import Any

CSV_FIELDS = [
    "url",
    "id",
    "final_url",
    "status",
    "content_type",
    "mime_detected",
    "charset",
    "title",
    "meta_description",
    "lang",
    "depth",
    "parent",
    "fetched_at",
    "elapsed_ms",
    "size_bytes",
    "word_count",
    "content_hash",
    "content_digest",
    "duplicate_of",
    "noindex",
    "nofollow",
    "canonical",
    "links_count",
    "links",
    "text_excerpt",
    "error",
    "success",
    "match",
    "redirect_chain",
    "truncated",
    "cached",
    "not_modified",
    "soft_404",
    "bot_block",
    "rendered",
    "js_required",
    "changed",
    "previous_digest",
    "screenshot",
    "feed_entries",
    "feed_kind",
    "skip_reason",
    "json_keys",
    "jsonld",
    "extracted",
]

_JSON_FIELDS = ("jsonld", "extracted", "json_keys")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_value(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in CSV cells."""
    if isinstance(value, str) and value:
        stripped = value.lstrip(" \t\r\n")
        if stripped and stripped[0] in _CSV_FORMULA_PREFIXES:
            return "'" + value
    return value


def _unique_path(path: str) -> str:
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    index = 1
    while True:
        candidate = f"{base}-{index}{ext}"
        if not os.path.exists(candidate):
            return candidate
        index += 1


class ResultWriter:
    def __init__(
        self,
        path: str,
        fmt: str = "jsonl",
        resume: bool = False,
        *,
        mode: str | None = None,
        fields: list[str] | None = None,
    ) -> None:
        self.path = path
        self.fmt = fmt
        self.resume = resume
        self.mode = (mode or ("append" if resume else "overwrite")).lower()
        self.fields = [f.strip() for f in (fields or []) if f and f.strip()]
        self._fh: Any = None
        self._csv: csv.DictWriter | None = None
        self._csv_fields: list[str] | None = None
        self._first_json = True
        self._count = 0
        self._last_flush = time.monotonic()

    def open(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        if self.fmt == "jsonl":
            if self.mode == "create":
                self.path = _unique_path(self.path)
            append = self.mode == "append" and os.path.exists(self.path)
            self._fh = open(self.path, "a" if append else "w", encoding="utf-8")
        elif self.fmt == "json":
            if self.mode == "create":
                self.path = _unique_path(self.path)
            existing: list[Any] = []
            if self.mode == "append" and os.path.exists(self.path):
                try:
                    with open(self.path, "r", encoding="utf-8") as fh:
                        raw = fh.read().strip()
                    if raw:
                        data = json.loads(raw)
                        if isinstance(data, list):
                            existing = data
                except (OSError, ValueError):
                    existing = []
            self._fh = open(self.path, "w", encoding="utf-8")
            self._fh.write("[\n")
            for idx, item in enumerate(existing):
                if idx:
                    self._fh.write(",\n")
                self._fh.write(json.dumps(item, ensure_ascii=False, default=str))
            self._first_json = not existing
        elif self.fmt == "csv":
            if self.mode == "create":
                self.path = _unique_path(self.path)
            append = self.mode == "append" and os.path.exists(self.path) and os.path.getsize(self.path) > 0
            existing_header: list[str] | None = None
            if append:
                try:
                    with open(self.path, "r", encoding="utf-8", newline="") as fh:
                        existing_header = next(csv.reader(fh), None)
                except OSError:
                    existing_header = None
            self._fh = open(self.path, "a" if append else "w", encoding="utf-8", newline="")
            if existing_header:
                self._csv_fields = list(existing_header)
                self._csv = csv.DictWriter(self._fh, fieldnames=self._csv_fields, extrasaction="ignore")
            elif self.fields:
                self._csv_fields = list(self.fields)
                self._csv = csv.DictWriter(self._fh, fieldnames=self._csv_fields, extrasaction="ignore")
                if not append:
                    self._csv.writeheader()
            elif append:
                self._csv_fields = list(CSV_FIELDS)
                self._csv = csv.DictWriter(self._fh, fieldnames=self._csv_fields, extrasaction="ignore")
        else:
            raise ValueError(f"unknown output format: {self.fmt!r}")

    def _csv_row(self, record: dict[str, Any], fieldnames: list[str]) -> dict[str, Any]:
        row = dict(record)
        row["links"] = " ".join(record.get("links") or [])
        row["redirect_chain"] = " ".join(record.get("redirect_chain") or [])
        if isinstance(row.get("json_keys"), (list, tuple)):
            row["json_keys"] = " ".join(str(k) for k in row["json_keys"])
        for key in ("jsonld", "extracted"):
            if key in row and not isinstance(row[key], str):
                row[key] = json.dumps(row[key], ensure_ascii=False, default=str)
        extracted = record.get("extracted")
        if isinstance(extracted, dict):
            for name, value in extracted.items():
                column = f"extracted.{name}"
                if column in fieldnames:
                    row[column] = "" if value is None else (json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value)
        return {key: sanitize_csv_value(value) for key, value in row.items()}

    def _ensure_csv_header(self, record: dict[str, Any]) -> None:
        if self._csv is not None:
            return
        fieldnames = list(CSV_FIELDS)
        extracted = record.get("extracted")
        if isinstance(extracted, dict):
            for name in extracted:
                column = f"extracted.{name}"
                if column not in fieldnames:
                    fieldnames.append(column)
        self._csv_fields = fieldnames
        self._csv = csv.DictWriter(self._fh, fieldnames=fieldnames, extrasaction="ignore")
        self._csv.writeheader()

    def _extend_csv_fields(self, record: dict[str, Any]) -> None:
        if self._csv is None or self._csv_fields is None or self.fields:
            return
        extracted = record.get("extracted")
        if not isinstance(extracted, dict):
            return
        new_columns = [f"extracted.{name}" for name in extracted if f"extracted.{name}" not in self._csv_fields]
        if not new_columns:
            return
        new_fields = list(self._csv_fields) + new_columns
        try:
            self._fh.flush()
            self._fh.close()
            with open(self.path, "r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            with open(self.path, "w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=new_fields, extrasaction="ignore")
                writer.writeheader()
                for row in rows:
                    writer.writerow(row)
            self._fh = open(self.path, "a", encoding="utf-8", newline="")
            self._csv_fields = new_fields
            self._csv = csv.DictWriter(self._fh, fieldnames=new_fields, extrasaction="ignore")
        except OSError:
            pass

    def _select_fields(self, record: dict[str, Any]) -> dict[str, Any]:
        if not self.fields:
            return record
        out: dict[str, Any] = {}
        extracted = record.get("extracted") if isinstance(record.get("extracted"), dict) else {}
        for name in self.fields:
            if name.startswith("extracted.") and name not in record:
                key = name.split(".", 1)[1]
                if key in extracted:
                    out[name] = extracted[key]
            elif name in record:
                out[name] = record[name]
        return out

    def write(self, record: dict[str, Any]) -> None:
        if self._fh is None:
            return
        if self.fmt == "jsonl":
            self._fh.write(json.dumps(self._select_fields(record), ensure_ascii=False, default=str) + "\n")
        elif self.fmt == "json":
            if not self._first_json:
                self._fh.write(",\n")
            self._first_json = False
            self._fh.write(json.dumps(self._select_fields(record), ensure_ascii=False, default=str))
        elif self.fmt == "csv":
            self._ensure_csv_header(record)
            self._extend_csv_fields(record)
            assert self._csv is not None and self._csv_fields is not None
            self._csv.writerow(self._csv_row(record, self._csv_fields))
        self._count += 1
        now = time.monotonic()
        if now - self._last_flush > 1.0:
            self._fh.flush()
            self._last_flush = now

    def flush(self) -> None:
        if self._fh is not None:
            self._fh.flush()

    def close(self) -> None:
        if self._fh is None:
            return
        try:
            if self.fmt == "json":
                self._fh.write("\n]\n")
            elif self.fmt == "csv" and self._csv is None:
                fieldnames = list(self.fields) if self.fields else list(CSV_FIELDS)
                writer = csv.DictWriter(self._fh, fieldnames=fieldnames, extrasaction="ignore")
                writer.writeheader()
            self._fh.flush()
        finally:
            self._fh.close()
            self._fh = None
            self._csv = None

    @property
    def count(self) -> int:
        return self._count


def load_resume_urls(path: str) -> set[str]:
    urls: set[str] = set()
    if not os.path.exists(path):
        return urls
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                for key in ("url", "final_url"):
                    value = rec.get(key)
                    if value:
                        urls.add(value)
    except OSError:
        pass
    return urls


def load_resume_validators(path: str) -> dict[str, tuple[str | None, str | None]]:
    """Load ETag / Last-Modified validators from an existing JSONL output."""
    out: dict[str, tuple[str | None, str | None]] = {}
    if not path or not os.path.exists(path):
        return out
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                headers = rec.get("headers") or {}
                if not isinstance(headers, dict):
                    headers = {}
                etag = headers.get("etag") or headers.get("ETag")
                last_modified = headers.get("last-modified") or headers.get("Last-Modified")
                url = rec.get("url")
                if url and (etag or last_modified):
                    out[url] = (etag, last_modified)
    except OSError:
        pass
    return out
