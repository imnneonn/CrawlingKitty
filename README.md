# CrawlingKitty

A single-machine, high-efficiency web crawler with two interfaces — a terminal CLI and a local web GUI — each offering three modes: **automatic** (give it a seed URL and it figures out the rest), **manual** (you control every knob) and **ID Scrape** (fill a URL template with random IDs and log the hits), plus proxy-list support.

Built on Python 3.10+ with `curl_cffi` (async HTTP/2 + HTTP/3, brotli/zstd), `lxml` (fast HTML parsing), `rich` (live terminal dashboard) and the standard library (`http.server` + Server-Sent Events for the GUI — no web framework, no CDN, no external assets).

## Features

- **Three modes**
  - **Automatic** — seed URL(s) only: fetches `robots.txt`, discovers sitemaps (`Sitemap:` directives plus `/sitemap.xml`, `/sitemap_index.xml`), stays on the seed domain(s), and adapts politeness/concurrency to the server (AIMD: additive increase on success, multiplicative decrease on 429/503, honours `Retry-After` and `Crawl-delay`).
  - **Manual** — explicit control over depth, scope, include/exclude regexes, concurrency, per-host limits, delay, retries, body cap, robots toggle, user-agent, output format and resume.
  - **ID Scrape** — random-ID scraping: a URL template with `{id}` (e.g. `https://example.com/item/{id}`) is filled with generated IDs (`numeric`, `hex`, `alpha` or `alphanumeric`, configurable length/count/case). Each response is checked against optional success/fail strings or regexes; every hit is flagged (`success: true`, `match` reason), counted, logged, and written to a separate `<output>.hits.jsonl` file. Non-HTML responses (e.g. JSON APIs) are evaluated too, and links are never followed.
- **Proxy lists** — `--proxy` / `--proxy-file` (CLI) or a Proxies textarea (GUI): `http`, `https`, `socks4`, `socks5`/`socks5h`, optional `user:pass@`. Requests rotate round-robin across the list; a proxy that fails repeatedly is put on a 30 s cooldown.
- **Polite by default** — RFC 9309 robots.txt (longest-match, Allow wins ties, `*`/`$` wildcards, specific user-agent group beats `*`, 4xx = allow, 5xx/unreachable = deny, cache ≤ 1 h), `rel=nofollow` / meta robots / `X-Robots-Tag` respected, conservative per-host concurrency, jittered retry backoff, hard page/body/queue caps.
- **Fast** — asyncio dispatcher + worker pool, per-host queues with a priority heap, HTTP keep-alive via `curl_cffi.AsyncSession` (HTTP/2 by default, `gzip`/`br`/`zstd` negotiated), streaming body reads with a byte cap that aborts the transfer promptly on truncation, total-request timeouts, optional browser TLS fingerprint impersonation (`--impersonate chrome`).
- **Clean data** — URL normalisation (tracking-parameter stripping, fragment removal, default-port/scheme handling, control-character stripping), exact SHA-1 content dedup plus optional 64-bit SimHash LSH near-duplicate detection, title/description/lang/canonical/meta extraction, visible-text excerpt, navigation link extraction from `a`, `area`, `iframe`, `frame`, `link[rel=next|prev|alternate|amphtml]` and meta-refresh (canonical and asset links are not followed), `base href` support, BOM-aware charset detection, and a stdlib `HTMLParser` fallback for documents libxml2 refuses (excessive nesting depth).
- **Extraction rules** — `--extract NAME=SELECTOR[@attr]` (repeatable) or `--extract-file rules.json` pulls structured fields out of every page: XPath, CSS selectors (`css:.price@data-value`), regex (`regex:...`), JSON-LD (`jsonld:headline`), JSON (`json:...`), and shorthand (`h1`, `//a/@href`, `title`). `::text` / `::attr(name)` suffixes are supported; extracted fields become dynamic CSV columns (`extracted.<name>`) and appear in the detail drawer. JSON-LD blocks are parsed into `jsonld`, inline JS endpoints into `js_endpoints`, and asset URLs into `assets`.
- **Rendering** — `--render {never,auto,always}` drives a local headless Chrome/Chromium (`--chrome-path`, auto-detected from PATH, `$CHROME_PATH`, ungoogled-chromium names and flatpak/snap exports such as `io.github.ungoogled_software.ungoogled_chromium`) with `--dump-dom` to render JS-heavy pages; `auto` renders only when the HTML looks like a JS shell (`js_required` heuristic). `--render-budget-ms`, `--render-timeout`, `--no-render-images` bound the cost. `--js-crawl` additionally follows endpoints discovered in inline scripts.
- **Caching, state and archives** — on-disk response cache (`--cache-dir`, `--cache-ttl`), conditional requests (`If-None-Match`/`If-Modified-Since`, `--no-conditional`), SQLite WAL checkpointing (`--state FILE`, `--checkpoint-interval`) with `--resume` and `--recheck` (re-queue previously visited URLs), WARC 1.1 + CDXJ output (`--warc`, `--cdx`, `--warc-max-size`), rejected-URL log (`--rejected-log`) and a JSON run report (`--report`).
- **Frontier quality** — BFS/DFS/priority strategies (`--strategy`), crawler-trap filters (URL length, path segments, query params, repeated segments), templated URL-family collapsing (`--filter-similar`, `--filter-similar-threshold`), query-param-insensitive dedup (`--ignore-query-params`), sitemap `lastmod`/`priority` handling (`--sitemap-since`, `--no-sitemap-priority`, `--sitemap-only`), and budgets (`--max-duration`, `--max-pages-per-domain`, `--stale-pages`, `--max-bytes`, `--max-errors`).
- **Stealth & resilience** — consistent browser profiles (headers, `Accept-Language`, `Sec-Fetch-*`, `DNT`/`Sec-GPC`), proxy strategies (`sticky`, `round_robin`, `random`, `least_used`, `weighted`) with TTL/max-requests/failure thresholds, token-bucket pacing with uniform/lognormal jitter and concurrency ramp-up, global/per-host RPM caps and per-host `GLOB:DELAY:PARALLELISM` rules, per-host cookie jars and session rotation (`--session-max-uses`, `--no-rotate-on-block`), bot-block/challenge detection with host pauses (`--no-detect-blocks`), soft-404 detection (`--no-soft-404`) and optional warm-up (`--warmup`). Scope is deliberately limited to realism and backoff — no CAPTCHA solving, auth/paywall bypass or WAF exploitation.
- **Main content & Markdown** — `--main-content` runs a readability-style scorer over the parsed DOM (text length, paragraph count, link density, class/id hints) and stores the article body in `content_text`; `--markdown` also converts it to Markdown (`content_markdown`: headings, links, lists, bold/italic, code blocks, tables, blockquotes) without external dependencies.
- **Feeds** — `--feeds` discovers RSS/Atom/JSON feeds from `<link rel="alternate">` and feed-like anchors, probes common paths (`/feed`, `/feed.xml`, `/rss.xml`, `/atom.xml`, `/feed.json`) on seed pages, parses RSS 2.0/1.0, Atom and JSON Feed entries, records `feed_entries`/`feed_items` and enqueues item links.
- **Content filters** — `--lang en,de`, `--content-include REGEX`, `--content-exclude REGEX`, `--min-words N`, `--max-words N` skip pages after parsing with `skip_reason: "content_filter:<rule>"` and a `filtered_content` stat.
- **Private-network guard (SSRF)** — loopback, LAN, CGNAT, link-local, multicast and cloud-metadata addresses are blocked for seeds, links and redirects (literal IPs and DNS answers; DNS failures fail closed). The guard is relaxed automatically only when **all** seeds are private (local development/tests), and even then only for the seed hosts and loopback; metadata/link-local addresses stay blocked, mixed local+public seeds need `--allow-private`, and `--block-private` always wins over `--allow-private`.
- **Screenshots** — `--screenshots DIR` captures a headless-Chrome screenshot of every HTML page (`--screenshot-width`, `--screenshot-height`, `--screenshot-format png|jpeg`), stores the path in `screenshot` and counts `screenshots`. Falls back with a warning when no browser is installed.
- **Link graph & change tracking** — `--edges FILE` writes `{from, to}` JSONL for every discovered link; with a state file, re-crawls record `changed: true/false` and `previous_digest` by comparing content digests, and `changed_pages` is counted.
- **Reports & diffs** — `--report-html FILE` (or `crawl.py report results.jsonl -o report.html`) writes a self-contained HTML report with summary cards, status/host/error/extracted breakdowns and a filterable results table; `crawl.py diff old.jsonl new.jsonl` reports added/removed/changed URLs (`--json`, `--fail-on-diff`).
- **Retry/backoff tuning** — `--retry-status CODES`, `--backoff-base`, `--backoff-cap`, `--backoff-mode {full,equal,decorrelated,none}`, `--max-retry-after`, `--connect-timeout`, plus `--max-redirects`, `--no-redirects`, `--max-queue`, `--max-sitemaps`, `--max-sitemap-urls`, `--allow-content-type MIME`, `--ignore-nofollow`, `--pacing-ramp-start`.
- **Output** — JSONL (default), JSON or CSV, written incrementally; `--output-mode {overwrite,append,create}` and `--fields a,b,c` column selection (applies to JSONL/JSON too); optional raw HTML archive (`--store-html DIR`); `--resume` appends to existing output (JSONL/JSON/CSV) and skips URLs already present; CSV adds `extracted.*` columns as new fields appear and reuses an existing header when appending.
- **Config files** — `--config ck.json` (JSON or TOML) plus repeatable `--set KEY=VALUE`; precedence is defaults < file < CLI flags < `--set`.
- **Dev subcommands** — `crawl.py fetch URL`, `parse URL`, `extract URL`, `content URL`, `feeds URL`, `robots URL`, `normalize URL`, `check URL`, `diff OLD NEW`, `report FILE`, `proxies`, and `doctor` (environment/Chrome/dependency check) for one-off inspection without starting a crawl. `--dry-run` prints the resolved config as JSON and exits.
- **CLI** — live `rich` dashboard (state, pages, queue, in-flight, pages/s, bytes, status histogram, top hosts), graceful `SIGINT`/`SIGTERM` stop, `--json` machine-readable summary, seeds from arguments, `--seed-file`, or stdin.

## Requirements

- Python 3.10+ (developed on 3.14)
- `pip install -r requirements.txt` → `curl_cffi`, `lxml`, `rich`

## Quick start

```bash
cd CrawlingKitty
pip install -r requirements.txt

# Automatic mode: seed only, discovers sitemaps, stays on the domain
python3 crawl.py cli https://example.com

# Manual mode: full control, CSV output, depth 1, 50 pages, 0.2 s delay
python3 crawl.py cli https://example.com --mode manual --depth 1 --max-pages 50 \
    --delay 0.2 --format csv -o out.csv

# Seeds from a file or stdin
python3 crawl.py cli --seed-file seeds.txt --mode auto --max-pages 1000
printf 'https://example.com\nhttps://example.org\n' | python3 crawl.py cli --mode manual

# Machine-readable summary
python3 crawl.py cli https://example.com --json --quiet -o crawl.jsonl

# ID Scrape mode: random numeric IDs, log every response containing "account found"
python3 crawl.py cli --mode ids --url-template 'https://example.com/item/{id}' \
    --id-type numeric --id-length 6 --id-count 500 \
    --success-string 'account found' --fail-string 'not found' -o ids.jsonl

# Same, with hex IDs matched by regex and a proxy list
python3 crawl.py cli --mode ids --url-template 'https://example.com/u/{id}' \
    --id-type hex --id-length 8 --id-count 200 --success-regex '"email":"[^"]+"' \
    --proxy-file proxies.txt -o ids.jsonl

# Extract structured fields, render JS pages when needed, checkpoint + WARC
python3 crawl.py cli https://example.com --extract 'title=h1' \
    --extract 'price=css:.price@data-value' --render auto \
    --state crawl.state.db --warc crawl.warc.gz --cdx crawl.cdxj \
    --report report.json -o out.jsonl

# Config file with a one-off override (precedence: defaults < file < flags < --set)
python3 crawl.py cli https://example.com --config ck.json --set max_pages=7

# Main content + Markdown, feeds, screenshots, link graph, HTML report
python3 crawl.py cli https://example.com --main-content --markdown --feeds \
    --screenshots shots/ --edges edges.jsonl --report-html report.html \
    --lang en --min-words 50 -o out.jsonl

# Re-crawl with validators and see what changed
python3 crawl.py cli https://example.com --state crawl.state.db -o out.jsonl --resume --recheck
python3 crawl.py diff out-before.jsonl out.jsonl

# Inspect a single URL without crawling
python3 crawl.py fetch https://example.com --json
python3 crawl.py parse https://example.com --extract title=h1 --json
python3 crawl.py content https://example.com
python3 crawl.py feeds https://example.com --follow
python3 crawl.py robots https://example.com
python3 crawl.py check https://example.com
python3 crawl.py normalize 'https://example.com/a?utm_source=x#frag'
python3 crawl.py report out.jsonl -o report.html
python3 crawl.py proxies --proxy-file proxies.txt
python3 crawl.py doctor

# Local web GUI (open http://127.0.0.1:8765/)
python3 crawl.py gui --port 8765 --open
```

## CLI reference

```
python3 crawl.py cli [urls ...] [options]
```

| Option | Meaning |
|---|---|
| `--mode {auto,manual,ids}` | Crawl mode (default `auto`) |
| `--url-template URL` | ID Scrape: URL template containing `{id}` |
| `--id-type {numeric,hex,alpha,alphanumeric}` | ID Scrape: ID alphabet (default `numeric`) |
| `--id-length N`, `--id-count N`, `--id-case {lower,upper,mixed}` | ID Scrape: ID length (6), number of IDs to try (100), letter case (`lower`) |
| `--success-string S`, `--success-regex R` | ID Scrape: mark a response as a hit (no rules = any 2xx/3xx is a hit) |
| `--fail-string S`, `--fail-regex R` | ID Scrape: mark a response as a miss, even on 200 |
| `--proxy URL`, `--proxy-file FILE` | Proxy list (repeatable / one per line) |
| `--seed-file FILE` | Read seed URLs (one per line, `#` comments) |
| `--max-pages N` | Hard page cap (auto 500, manual 200) |
| `--depth N` | Max link depth, `-1` unlimited (auto `-1`, manual 2) |
| `--concurrency N` / `--per-host N` | Global / per-host concurrency (auto 32/4, manual 16/2) |
| `--delay S` | Minimum delay between requests to one host |
| `--adaptive` / `--no-adaptive` | Force adaptive politeness on/off |
| `--timeout S`, `--retries N`, `--max-body BYTES` | Request timeout, retries, response body cap |
| `--no-robots` | Ignore robots.txt (not recommended) |
| `--no-sitemaps` / `--sitemaps` | Disable sitemap discovery / force it on (manual or auto, overriding config) |
| `--any-domain`, `--allow-domain HOST` | Leave the seed domain / add extra allowed hosts (extends config list) |
| `--include REGEX`, `--exclude REGEX` | URL filters (repeatable) |
| `--user-agent UA` | Override the User-Agent |
| `--format {jsonl,json,csv}`, `-o FILE` | Output format and path |
| `--no-text`, `--no-dedup`, `--near-dup` | Text extraction, exact dedup, SimHash near-dup |
| `--store-html DIR` | Save raw HTML bodies |
| `--resume` | Append to existing output and skip URLs already present |
| `--impersonate NAME` | curl_cffi browser fingerprint (e.g. `chrome`) |
| `--quiet`, `--json`, `--no-color` | Display controls |

Additional options:

| Option | Meaning |
|---|---|
| `--config FILE`, `--set KEY=VALUE` | JSON/TOML config file and repeatable key overrides |
| `--extract NAME=SELECTOR[@attr]`, `--extract-file FILE` | Extraction rules (XPath/CSS/regex/jsonld/json/shorthand) |
| `--no-jsonld`, `--js-crawl`, `--js-max-bytes N`, `--assets` | JSON-LD parsing, JS endpoint discovery, asset capture |
| `--render {never,auto,always}`, `--chrome-path`, `--render-budget-ms`, `--render-timeout`, `--no-render-images` | Headless Chrome rendering |
| `--cache-dir DIR`, `--cache-ttl S`, `--no-conditional` | Response cache and conditional requests |
| `--state FILE`, `--checkpoint-interval N`, `--recheck` | SQLite checkpoint/resume and re-check |
| `--warc FILE`, `--cdx FILE`, `--warc-max-size BYTES` | WARC 1.1 + CDXJ output |
| `--rejected-log FILE`, `--report FILE` | Rejected-URL log and JSON run report |
| `--strategy {bfs,dfs,priority}` | Frontier visit order |
| `--max-url-length N`, `--max-path-segments N`, `--max-query-params N`, `--no-trap-filter` | Crawler-trap filters |
| `--filter-similar`, `--filter-similar-threshold N`, `--ignore-query-params` | URL-family collapsing and query-insensitive dedup |
| `--max-duration S`, `--max-pages-per-domain N`, `--stale-pages N`, `--max-bytes N`, `--max-errors N` | Crawl budgets |
| `--robots-403-allow`, `--max-crawl-delay S`, `--robots-agent NAME` | robots.txt policy controls |
| `--sitemap-only`, `--sitemap-since DATE`, `--no-sitemap-priority` | Sitemap seeding controls |
| `--header 'Name: Value'`, `--cookie`, `--cookie-file`, `--no-referer` | Request identity overrides |
| `--stealth-randomize {version,accept_language,all}`, `--stealth-accept-language`, `--stealth-dnt`, `--stealth-sec-gpc` | Browser profile consistency |
| `--proxy-strategy`, `--proxy-sticky-ttl`, `--proxy-sticky-max-requests`, `--proxy-failure-threshold`, `--proxy-cooldown`, `--proxy-max-cooldown` | Proxy pool behaviour |
| `--pacing-rate`, `--pacing-burst`, `--pacing-jitter`, `--pacing-jitter-mode`, `--pacing-ramp-seconds`, `--pacing-ramp-curve`, `--max-rpm`, `--max-rpm-host`, `--host-rule GLOB:DELAY:PARALLELISM` | Pacing and rate limits |
| `--no-detect-blocks`, `--no-soft-404`, `--no-session-realism`, `--session-max-uses N`, `--no-rotate-on-block`, `--warmup` | Detection response and session realism |
| `--output-mode {overwrite,append,create}`, `--fields a,b,c` | Output file handling (resume defaults to append) and column selection for JSONL/JSON/CSV |
| `--id-match-errors` | ID Scrape: evaluate rules on 4xx/5xx bodies too |
| `--main-content`, `--markdown` | Readability-style main content and Markdown output |
| `--feeds` | Discover/parse RSS/Atom/JSON feeds and enqueue entries |
| `--lang LANG`, `--content-include REGEX`, `--content-exclude REGEX`, `--min-words N`, `--max-words N` | Post-parse content filters |
| `--allow-private`, `--block-private` | Private-network (SSRF) guard controls |
| `--screenshots DIR`, `--screenshot-width`, `--screenshot-height`, `--screenshot-format {png,jpeg}` | Headless-Chrome page screenshots |
| `--edges FILE`, `--report-html FILE` | Link graph JSONL and self-contained HTML report |
| `--retry-status CODES`, `--backoff-base`, `--backoff-cap`, `--backoff-mode`, `--max-retry-after`, `--connect-timeout` | Retry/backoff tuning |
| `--max-redirects`, `--no-redirects`, `--max-queue`, `--max-sitemaps`, `--max-sitemap-urls`, `--allow-content-type MIME`, `--ignore-nofollow`, `--pacing-ramp-start` | Remaining config knobs |
| `--dry-run` | Print the resolved config as JSON and exit |

### Mode defaults

| Setting | Automatic | Manual | ID Scrape |
|---|---|---|---|
| `max_pages` | 500 | 200 | 100 (raised to `id_count`) |
| `max_depth` | unlimited (`-1`) | 2 | 0 |
| `concurrency` / `per_host` | 32 / 4 | 16 / 2 | 16 / 4 |
| `delay` | 0.0 s (+ adaptive) | 0.0 s | 0.0 s (+ adaptive) |
| `adaptive` | on | off | on |
| `discover_sitemaps` | on | off | off |
| `dedup_content` / `near_dup` | on / on | on / off | off / off |
| `respect_robots` | on | on | on |
| `same_domain` | on | on | on |
| `max_retries` / `timeout` | 2 / 15 s | 2 / 15 s | 2 / 15 s |
| `id_type` / `id_length` / `id_count` / `id_case` | — | — | numeric / 6 / 100 / lower |

Any explicit flag overrides the mode default.

## GUI

```bash
python3 crawl.py gui --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765/` in any local browser.

- **Sidebar** — seed URLs, Automatic/Manual/ID Scrape switch, per-mode configuration (advanced options under a disclosure), a **Stealth & extraction** section (extract rules, render, Chrome path, stealth randomization, proxy strategy, headers, cookies, pacing/budget/state/WARC options), a **Content & safety** section (main content, Markdown, feeds, private-address guard, language/word/content filters, screenshots, edges, HTML report, retry/backoff and redirect/queue/sitemap limits), Start button.
- **Header** — state pill, Pause/Resume, Stop.
- **Dashboard** — stat cards (pages, OK, failed, skipped, bytes, pages/s, queue, in-flight, duplicates, links, hits, retries, blocked, soft-404, 304, cached, rendered, feeds, shots, changed), progress bar, status-code histogram, tabs for **Results** (searchable table, "Hits only", "Add URL(s)" enqueue box, detail drawer with extracted fields/JSON-LD/JS endpoints/DOM metrics/block evidence/main content/Markdown/feed entries/screenshot/changed), **Logs**, **Hosts** (per-host concurrency, delay, rate, cooldown, requests, throttled, latency), and **Preview** (fetch one URL with the current extraction rules, showing main content, Markdown and feed links), plus export links (JSONL / CSV / JSON), "Export hits" in ID mode and a Report link.

### HTTP API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | `{"ok": true, "version": ...}` |
| GET | `/api/state` | Current state, stats, compact results, logs, config |
| POST | `/api/start` | Body `{"config": {...}}` — start a crawl |
| POST | `/api/stop`, `/api/pause`, `/api/resume` | Control the running crawl |
| POST | `/api/enqueue` | Body `{"urls": [...]}` — add URLs to the running crawl |
| POST | `/api/preview` | Body `{"url": ..., "extract": [...], "extract_file": ..., "timeout": ..., "impersonate": ..., "proxies": [...]}` — fetch and parse one URL (includes `content_text`, `content_markdown`, `feed_links`) |
| GET | `/api/report` | JSON run report (state, stop reason, stats, config summary) |
| GET | `/api/results?offset=&limit=&q=` | Paged/searchable results |
| GET | `/api/result?url=` | Full record for one URL |
| GET | `/api/export?format=jsonl\|csv\|json[&hits=1]` | Download results (CSV includes dynamic `extracted.*` columns) |
| GET | `/api/events` | SSE stream (snapshot, stats, page, log, state); supports `Last-Event-ID` replay |

`/api/state` and SSE snapshots redact secrets (`cookie`, `Authorization`/`Cookie` headers and proxy credentials are shown as `***`). POST bodies are always drained so HTTP/1.1 keep-alive connections stay in sync, and SSE replays events after `Last-Event-ID` (including `0`) with client-side deduplication. The server validates `Host`/`Origin` (loopback-only by default; wildcard binds accept only IP-literal/localhost hosts), requires `application/json` on POST, rejects oversized or chunked bodies, and sends CSP/frame/nosniff headers.

## Output record

One JSON object per URL (JSONL), flattened for CSV:

`url`, `id`, `final_url`, `status`, `content_type`, `mime_detected`, `charset`, `title`, `meta_description`, `lang`, `depth`, `parent`, `fetched_at`, `elapsed_ms`, `size_bytes`, `word_count`, `content_hash`, `content_digest`, `duplicate_of`, `noindex`, `nofollow`, `canonical`, `links_count`, `links`, `text_excerpt`, `error`, `success`, `match`, `redirect_chain`, `truncated`, `cached`, `not_modified`, `soft_404`, `bot_block`, `rendered`, `js_required`, `changed`, `previous_digest`, `screenshot`, `feed_entries`, `feed_kind`, `skip_reason`, `json_keys`, `jsonld`, `extracted`.

Records may also carry `extracted` (object of named fields), `jsonld`, `js_endpoints`, `assets`, `dom` metrics, `block` evidence, `retries`, `content_text`, `content_markdown`, `feed_links`, `feed_items` and `feed_title` in the JSON/JSONL output; CSV adds one column per extracted field (`extracted.<name>`). `--fields a,b,c` restricts the JSONL/JSON/CSV columns.

URLs blocked by robots.txt are recorded with `error: "robots_disallowed"` and `status: null` (counted as skipped, never fetched).

In ID Scrape mode each record also carries `id` (the generated ID), `success` (`true`/`false`) and `match` (`success_string`, `success_regex`, `fail_string`, `fail_regex`, `no_match`, `http_ok`, `http_error` or the error code). Hits are appended to `<output>.hits.jsonl` (e.g. `ids.jsonl` → `ids.hits.jsonl`) and counted in the `hits` stat.

## Politeness, legal and ethical notes

- **robots.txt** is honoured by default (RFC 9309). `--no-robots` exists for controlled testing only; disabling it shifts responsibility to you.
- **Identity** — the default User-Agent is an honest product token (`CrawlingKitty/1.0 (+local research crawler)`). If you crawl a third-party site at scale, set `--user-agent` to include a real contact URL or email so operators can reach you.
- **Load** — keep per-host concurrency low and use a delay for third-party sites; automatic mode backs off on 429/503 and honours `Retry-After`/`Crawl-delay`.
- **Scope** — never bypass logins, paywalls, CAPTCHAs or rate-limit blocks; stop on request. Respect `noindex`/`nofollow`/`X-Robots-Tag`. The private-network guard blocks loopback/LAN/metadata addresses by default for public seeds; `--allow-private` disables it for local testing.
- **Personal data / GDPR** — publicly posted personal data is still personal data. Define a lawful basis and purpose, minimise what you store, set a retention period, and avoid sensitive categories by default.
- **Copyright** — store metadata and short excerpts, not full creative works; do not republish.
- **Local use** — the GUI binds to `127.0.0.1` only and serves embedded assets; it is not intended to be exposed to a network.
- **Rendering caveat** — headless Chrome render/screenshot pre-checks the target URL, but Chrome can still follow redirects or load subresources from private addresses; use render mode only on trusted pages or with network isolation.

## Architecture

```
crawl.py                 entry point: cli, gui, fetch, parse, extract, robots, normalize, check, doctor
crawler/
  config.py              CrawlConfig dataclass, mode presets, validation
  idmode.py              ID generation, URL templates, success/fail match rules
  proxies.py             proxy list normalisation, rotation, cooldown
  urls.py                URL normalisation, tracking-param stripping, scope checks
  urlshape.py            URL-shape / templated-family filter
  robots.py              RFC 9309 parser/matcher + per-origin cache
  sitemaps.py            urlset / sitemapindex / gzip / plaintext parsing + discovery
  parser.py              lxml HTML parsing, link/meta/text extraction, JSON-LD,
                         JS endpoints, assets, DOM metrics, SimHash64
  extract.py             XPath/CSS/regex/jsonld/json extraction rules
  content.py             readability-style main content + HTML-to-Markdown
  feeds.py               RSS/Atom/JSON Feed discovery and parsing
  safety.py              private-network (SSRF) guard
  diff.py                result-set diff (added/removed/changed)
  report_html.py         self-contained HTML report
  dedup.py               exact hash + 4-band SimHash LSH near-duplicate index
  cache.py               on-disk response cache
  state.py               SQLite WAL checkpoint/resume store
  warc.py                WARC 1.1 + CDXJ writer
  render.py              headless Chrome --dump-dom renderer + screenshots
  fetcher.py             curl_cffi AsyncSession, redirect loop with per-hop robots,
                         retries/backoff, streaming body cap, HostLimiter (AIMD),
                         browser profiles, proxy sessions, pacing, conditional cache
  frontier.py            per-host queues + priority heap, scope/filter/dedup, strategies
  storage.py             incremental JSONL/JSON/CSV writer + resume loader + fields
  engine.py              CrawlEngine: dispatcher/workers, stats, events, pause/stop,
                         budgets, detection guard, render, state, WARC, report
  stealth_fingerprint_headers.py  browser header/profile consistency
  stealth_proxy_sessions.py       proxy/session pool strategies
  stealth_pacing.py               token-bucket pacing, jitter, ramp, RPM caps
  stealth_session_realism.py      cookie jars, session rotation, warm-up
  stealth_detection_response.py   block/challenge detection and host pauses
  cli.py                 argparse + rich live dashboard + summary
  devtools.py            fetch/parse/extract/content/feeds/robots/normalize/check/diff/report/proxies/doctor
  server.py              ThreadingHTTPServer, EventHub (SSE with replay), REST API
  web/                   index.html, style.css, app.js (no external assets)
tests/                   test_crawler.py, test_features.py, test_extras.py, test_bugfixes.py, test_security.py, test_stealth_*.py
```
