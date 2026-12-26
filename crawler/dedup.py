"""Exact and near-duplicate content detection."""

from __future__ import annotations

from .parser import hamming_distance


class ContentDeduper:
    """Tracks content fingerprints.

    Exact duplicates are detected by the normalised-text SHA-1. Near duplicates
    use a 64-bit SimHash indexed by four 16-bit bands (a tiny LSH), comparing
    candidates with a Hamming distance threshold.
    """

    def __init__(self, near_dup: bool = False, max_entries: int = 200_000, max_distance: int = 3) -> None:
        self.near_dup = near_dup
        self.max_entries = max_entries
        self.max_distance = max_distance
        self._exact: dict[str, str] = {}
        self._bands: list[dict[int, list[tuple[int, str]]]] = [dict() for _ in range(4)]

    def __len__(self) -> int:
        return len(self._exact)

    def check(self, content_hash: str, simhash: int, url: str) -> str | None:
        """Return the URL of an existing duplicate, or ``None``."""
        if not content_hash:
            return None
        existing = self._exact.get(content_hash)
        if existing is not None and existing != url:
            return existing
        if self.near_dup and simhash:
            for band_index in range(4):
                key = (simhash >> (band_index * 16)) & 0xFFFF
                for other_hash, other_url in self._bands[band_index].get(key, ()):
                    if other_url != url and hamming_distance(simhash, other_hash) <= self.max_distance:
                        return other_url
        return None

    def add(self, content_hash: str, simhash: int, url: str) -> None:
        if not content_hash:
            return
        if len(self._exact) >= self.max_entries:
            return
        self._exact.setdefault(content_hash, url)
        if self.near_dup and simhash:
            for band_index in range(4):
                key = (simhash >> (band_index * 16)) & 0xFFFF
                bucket = self._bands[band_index].setdefault(key, [])
                if len(bucket) < 64:
                    bucket.append((simhash, url))
