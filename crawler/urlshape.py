"""URL-shape dedup: collapse templated URL families before fetching.

Inspired by Katana's path-trie filter. Each path position that has seen at
least ``threshold`` distinct values becomes a wildcard; once a wildcard shape
has been seen, further URLs with the same shape are skipped. Static paths with
few distinct values never collapse.
"""

from __future__ import annotations

from urllib.parse import urlsplit


class UrlShapeFilter:
    def __init__(self, threshold: int = 10, ignore_query_params: bool = False) -> None:
        self.threshold = max(1, int(threshold))
        self.ignore_query_params = bool(ignore_query_params)
        self._positions: dict[int, set[str]] = {}
        self._wildcards: set[int] = set()
        self._seen: set[tuple[tuple[str, ...], str, str]] = set()
        self.allowed = 0
        self.skipped = 0

    @staticmethod
    def _split(url: str, ignore_query_params: bool) -> tuple[list[str], str, str]:
        try:
            parts = urlsplit(url)
        except ValueError:
            return [], "", ""
        segments = [s for s in parts.path.split("/") if s]
        query = ""
        if parts.query and not ignore_query_params:
            query = "&".join(sorted(parts.query.split("&")))
        ext = ""
        if segments:
            last = segments[-1]
            dot = last.rfind(".")
            if dot > 0:
                ext = last[dot:].lower()
        return segments, query, ext

    def _shape(self, segments: list[str], query: str, ext: str) -> tuple[tuple[str, ...], str, str]:
        return (
            tuple("*" if i in self._wildcards else seg for i, seg in enumerate(segments)),
            query,
            ext,
        )

    def check(self, url: str) -> bool:
        """Return ``True`` when the URL is a new shape (allow), ``False`` to skip."""
        segments, query, ext = self._split(url, self.ignore_query_params)
        if not segments:
            self.allowed += 1
            return True
        for i, seg in enumerate(segments):
            if i in self._wildcards:
                continue
            values = self._positions.setdefault(i, set())
            if seg not in values:
                values.add(seg)
                if len(values) >= self.threshold:
                    self._wildcards.add(i)
        shape = self._shape(segments, query, ext)
        if shape in self._seen:
            self.skipped += 1
            return False
        self._seen.add(shape)
        self.allowed += 1
        return True

    def snapshot(self) -> dict[str, object]:
        return {
            "shapes": len(self._seen),
            "wildcards": sorted(self._wildcards),
            "allowed": self.allowed,
            "skipped": self.skipped,
        }
