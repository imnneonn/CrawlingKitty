"""ID-scraping mode: random ID generation, URL templates and match rules."""

from __future__ import annotations

import random
import re
import string
from dataclasses import dataclass
from typing import Any

ID_ALPHABETS = {
    "numeric": string.digits,
    "hex": "0123456789abcdef",
    "alpha": string.ascii_lowercase,
    "alphanumeric": string.ascii_lowercase + string.digits,
}
ID_TYPES = tuple(ID_ALPHABETS)
ID_CASES = ("lower", "upper", "mixed")
ID_PLACEHOLDER = "{id}"


def generate_ids(
    id_type: str = "numeric",
    length: int = 6,
    count: int = 100,
    case: str = "lower",
    seed: int | None = None,
) -> list[str]:
    """Generate up to *count* unique random IDs of the requested shape."""
    alphabet = ID_ALPHABETS.get(id_type)
    if alphabet is None:
        raise ValueError(f"unknown id type: {id_type!r}")
    if case not in ID_CASES:
        raise ValueError(f"unknown id case: {case!r}")
    length = max(1, int(length))
    count = max(1, int(count))
    effective = len(alphabet)
    if case == "mixed":
        effective = sum(2 if ch.upper() != ch.lower() else 1 for ch in alphabet)
    space = effective ** length
    if count > space:
        count = space
    rng = random.Random(seed)
    out: list[str] = []
    seen: set[str] = set()
    attempts = 0
    max_attempts = count * 20 + 1000
    while len(out) < count and attempts < max_attempts:
        attempts += 1
        raw = "".join(rng.choice(alphabet) for _ in range(length))
        if case == "upper":
            raw = raw.upper()
        elif case == "mixed":
            raw = "".join(ch.upper() if rng.random() < 0.5 else ch for ch in raw)
        if raw in seen:
            continue
        seen.add(raw)
        out.append(raw)
    return out


def build_url(template: str, id_value: str) -> str:
    return (template or "").replace(ID_PLACEHOLDER, id_value)


def sample_url(template: str, id_type: str = "numeric", length: int = 6) -> str:
    alphabet = ID_ALPHABETS.get(id_type, string.digits)
    return build_url(template, alphabet[0] * max(1, int(length)))


@dataclass
class MatchRules:
    success_string: str = ""
    success_regex: re.Pattern[str] | None = None
    fail_string: str = ""
    fail_regex: re.Pattern[str] | None = None

    @property
    def has_success(self) -> bool:
        return bool(self.success_string) or self.success_regex is not None

    @property
    def has_fail(self) -> bool:
        return bool(self.fail_string) or self.fail_regex is not None

    def evaluate(self, status: int | None, text: str) -> tuple[bool, str]:
        """Return ``(success, reason)`` for one response."""
        text = text or ""
        if self.fail_string and self.fail_string in text:
            return False, "fail_string"
        if self.fail_regex is not None and self.fail_regex.search(text):
            return False, "fail_regex"
        if status is None or not (200 <= status < 400):
            return False, "http_error"
        if self.has_success:
            if self.success_string and self.success_string in text:
                return True, "success_string"
            if self.success_regex is not None and self.success_regex.search(text):
                return True, "success_regex"
            return False, "no_match"
        return True, "http_ok"


def compile_rules(config: Any) -> MatchRules:
    def _compile(pattern: str, label: str) -> re.Pattern[str] | None:
        if not pattern:
            return None
        try:
            return re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"invalid {label}: {exc}") from exc

    return MatchRules(
        success_string=config.success_string or "",
        success_regex=_compile(config.success_regex, "success regex"),
        fail_string=config.fail_string or "",
        fail_regex=_compile(config.fail_regex, "fail regex"),
    )


def hits_output_path(output: str) -> str:
    """Derive the hits log path from the main output path."""
    if output.endswith(".jsonl"):
        return output[: -len(".jsonl")] + ".hits.jsonl"
    if output.endswith(".json"):
        return output[: -len(".json")] + ".hits.jsonl"
    if output.endswith(".csv"):
        return output[: -len(".csv")] + ".hits.jsonl"
    return output + ".hits.jsonl"
