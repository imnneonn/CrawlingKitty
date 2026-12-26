"""Self-contained HTML report for a crawl result set (no external assets)."""

from __future__ import annotations

import html
import json
import time
from collections import Counter
from typing import Any
from urllib.parse import urlsplit


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _is_skipped(record: dict[str, Any]) -> bool:
    return record.get("error") in ("robots_disallowed", "private_address") or bool(record.get("skipped"))


def _human_bytes(n: Any) -> str:
    try:
        n = float(n or 0)
    except (TypeError, ValueError):
        n = 0.0
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} GB"


def _safe_href(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() in ("http", "https"):
        return url
    return None


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def build_html_report(
    records: list[dict[str, Any]],
    stats: dict[str, Any] | None = None,
    *,
    title: str = "CrawlingKitty report",
    generated_at: str | None = None,
) -> str:
    stats = stats or {}
    total = len(records)
    ok = sum(
        1
        for r in records
        if not r.get("error") and not _is_skipped(r) and 200 <= _to_int(r.get("status"), 0) < 400
    )
    failed = sum(1 for r in records if r.get("error") and not _is_skipped(r))
    skipped = sum(1 for r in records if _is_skipped(r))
    bytes_total = sum(_to_int(r.get("size_bytes"), 0) for r in records)
    words_total = sum(_to_int(r.get("word_count"), 0) for r in records)
    statuses = Counter(str(r.get("status")) if r.get("status") is not None else (r.get("error") or "none") for r in records)
    hosts = Counter(_host(str(r.get("url") or "")) for r in records if _host(str(r.get("url") or "")))
    errors = Counter(str(r.get("error")) for r in records if r.get("error"))
    extracted_keys: Counter[str] = Counter()
    for r in records:
        ext = r.get("extracted")
        if isinstance(ext, dict):
            for key in ext:
                extracted_keys[str(key)] += 1
    generated = generated_at or time.strftime("%Y-%m-%d %H:%M:%S")

    cards = [
        ("Pages", total),
        ("OK", ok),
        ("Failed", failed),
        ("Skipped", skipped),
        ("Bytes", _human_bytes(bytes_total)),
        ("Words", words_total),
        ("Unique hosts", len(hosts)),
    ]
    cards_html = "".join(
        f'<div class="card"><span>{_esc(label)}</span><b>{_esc(value)}</b></div>' for label, value in cards
    )

    status_rows = "".join(
        f'<tr><td>{_esc(name)}</td><td class="num">{count}</td>'
        f'<td><div class="bar"><i style="width:{max(2, round(count * 100 / max(1, total)))}%"></i></div></td></tr>'
        for name, count in statuses.most_common()
    )
    host_rows = "".join(
        f'<tr><td>{_esc(host)}</td><td class="num">{count}</td></tr>' for host, count in hosts.most_common(20)
    )
    error_rows = "".join(
        f'<tr><td>{_esc(name)}</td><td class="num">{count}</td></tr>' for name, count in errors.most_common()
    )
    extracted_rows = "".join(
        f'<tr><td>{_esc(key)}</td><td class="num">{count}</td></tr>' for key, count in extracted_keys.most_common()
    )

    rows_html: list[str] = []
    for r in records:
        url = str(r.get("url") or "")
        status = r.get("status")
        err = r.get("error")
        status_int = _to_int(status, 0)
        if _is_skipped(r):
            badge_cls = "warn"
        elif err or (status is not None and status_int >= 400):
            badge_cls = "bad"
        elif status is not None and 200 <= status_int < 400:
            badge_cls = "ok"
        else:
            badge_cls = "warn"
        label = str(status) if status is not None else (str(err) if err else "-")
        flags = []
        if r.get("rendered"):
            flags.append("rendered")
        if r.get("soft_404"):
            flags.append("soft-404")
        if r.get("not_modified"):
            flags.append("304")
        if r.get("cached"):
            flags.append("cached")
        if r.get("changed") is True:
            flags.append("changed")
        ext = r.get("extracted") if isinstance(r.get("extracted"), dict) else {}
        ext_text = json.dumps(ext, ensure_ascii=False) if ext else ""
        href = _safe_href(url)
        url_cell = (
            f'<a href="{_esc(href)}" rel="noreferrer noopener">{_esc(url)}</a>'
            if href is not None
            else _esc(url)
        )
        rows_html.append(
            "<tr>"
            f'<td><span class="badge {badge_cls}">{_esc(label)}</span>{" " + _esc(" ".join(flags)) if flags else ""}</td>'
            f'<td class="url">{url_cell}</td>'
            f'<td>{_esc(r.get("title") or "")}</td>'
            f'<td class="num">{_esc(r.get("word_count") or 0)}</td>'
            f'<td class="num">{_esc(r.get("links_count") or 0)}</td>'
            f'<td class="num">{_esc(_human_bytes(r.get("size_bytes") or 0))}</td>'
            f'<td class="num">{_esc(r.get("elapsed_ms") or 0)}</td>'
            f'<td class="ext">{_esc(ext_text)}</td>'
            "</tr>"
        )
    table_html = "".join(rows_html) or '<tr><td colspan="8" class="muted">No results.</td></tr>'

    extra_stats = ""
    if stats:
        interesting = [
            ("Stop reason", stats.get("stop_reason")),
            ("Elapsed", stats.get("elapsed")),
            ("Pages/sec", stats.get("pages_per_sec")),
            ("Retries", stats.get("retries")),
            ("Blocked", stats.get("blocked")),
            ("Soft-404", stats.get("soft_404")),
            ("Rendered", stats.get("rendered")),
            ("Cached", stats.get("cached")),
            ("Not modified", stats.get("not_modified")),
            ("Feed entries", stats.get("feed_entries")),
            ("Screenshots", stats.get("screenshots")),
            ("Changed", stats.get("changed_pages")),
        ]
        extra_stats = "".join(
            f'<tr><td>{_esc(k)}</td><td class="num">{_esc(v)}</td></tr>' for k, v in interesting if v not in (None, 0, "")
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>
:root {{ color-scheme: dark; --bg:#0d0b1a; --panel:#17132b; --line:#2c2547; --text:#ece9ff; --muted:#9a93bd; --accent:#b48cff; --teal:#5eead4; --bad:#ff7a90; --ok:#6ee7a8; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; padding:32px; background:radial-gradient(1200px 600px at 15% -10%, #2a1d5c 0%, transparent 60%), radial-gradient(900px 500px at 100% 0%, #123b45 0%, transparent 55%), var(--bg); color:var(--text); font:14px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }}
h1 {{ margin:0 0 4px; font-size:24px; letter-spacing:-0.02em; }}
h2 {{ margin:28px 0 10px; font-size:15px; text-transform:uppercase; letter-spacing:0.08em; color:var(--muted); }}
.sub {{ color:var(--muted); margin-bottom:20px; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(130px, 1fr)); gap:10px; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:12px 14px; }}
.card span {{ display:block; color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.08em; }}
.card b {{ font-size:20px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(300px, 1fr)); gap:16px; }}
.panel {{ background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:14px; overflow:auto; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th, td {{ text-align:left; padding:7px 8px; border-bottom:1px solid var(--line); vertical-align:top; }}
th {{ color:var(--muted); font-weight:600; font-size:11px; text-transform:uppercase; letter-spacing:0.06em; }}
td.num {{ text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }}
td.url {{ max-width:420px; overflow-wrap:anywhere; }}
td.url a {{ color:var(--teal); text-decoration:none; }}
td.ext {{ max-width:280px; overflow-wrap:anywhere; color:var(--muted); font-family:ui-monospace, monospace; font-size:11px; }}
.badge {{ display:inline-block; padding:1px 7px; border-radius:999px; font-size:11px; font-weight:600; border:1px solid var(--line); }}
.badge.ok {{ color:var(--ok); border-color:#2f6b4f; }}
.badge.bad {{ color:var(--bad); border-color:#6b2f3d; }}
.badge.warn {{ color:#f5c26b; border-color:#6b5a2f; }}
.bar {{ height:6px; background:#241e3d; border-radius:999px; overflow:hidden; }}
.bar i {{ display:block; height:100%; background:linear-gradient(90deg, var(--accent), var(--teal)); }}
.muted {{ color:var(--muted); }}
input[type=search] {{ width:100%; margin-bottom:10px; padding:8px 10px; border-radius:8px; border:1px solid var(--line); background:#120f24; color:var(--text); }}
</style>
</head>
<body>
<h1>{_esc(title)}</h1>
<div class="sub">Generated {_esc(generated)} · {total} URLs</div>
<div class="cards">{cards_html}</div>
<div class="grid">
  <div><h2>Status distribution</h2><div class="panel"><table><tbody>{status_rows or '<tr><td class="muted">No data</td></tr>'}</tbody></table></div></div>
  <div><h2>Top hosts</h2><div class="panel"><table><tbody>{host_rows or '<tr><td class="muted">No data</td></tr>'}</tbody></table></div></div>
  <div><h2>Errors</h2><div class="panel"><table><tbody>{error_rows or '<tr><td class="muted">No errors</td></tr>'}</tbody></table></div></div>
  <div><h2>Extracted fields</h2><div class="panel"><table><tbody>{extracted_rows or '<tr><td class="muted">No extracted fields</td></tr>'}</tbody></table></div></div>
  <div><h2>Run stats</h2><div class="panel"><table><tbody>{extra_stats or '<tr><td class="muted">No stats</td></tr>'}</tbody></table></div></div>
</div>
<h2>Results</h2>
<div class="panel">
  <input type="search" id="filter" placeholder="Filter by URL, title or extracted text…">
  <table id="results">
    <thead><tr><th>Status</th><th>URL</th><th>Title</th><th>Words</th><th>Links</th><th>Size</th><th>ms</th><th>Extracted</th></tr></thead>
    <tbody>{table_html}</tbody>
  </table>
</div>
<script>
(function () {{
  var input = document.getElementById('filter');
  var rows = Array.prototype.slice.call(document.querySelectorAll('#results tbody tr'));
  input.addEventListener('input', function () {{
    var q = input.value.toLowerCase();
    rows.forEach(function (row) {{
      row.style.display = !q || row.textContent.toLowerCase().indexOf(q) !== -1 ? '' : 'none';
    }});
  }});
}})();
</script>
</body>
</html>
"""


def write_html_report(
    path: str,
    records: list[dict[str, Any]],
    stats: dict[str, Any] | None = None,
    *,
    title: str = "CrawlingKitty report",
) -> str:
    body = build_html_report(records, stats, title=title)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    return path
