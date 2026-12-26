/* CrawlingKitty GUI — vanilla JS, no external dependencies. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const MAX_RESULTS = 1000;
  const MAX_LOGS = 400;
  const MAX_PPS = 60;

  const state = {
    mode: "auto",
    crawlState: "idle",
    stats: {},
    results: [],
    logs: [],
    search: "",
    drawerUrl: null,
    ppsHistory: [],
    hitsOnly: false,
  };

  const els = {
    seeds: $("seeds"),
    modeButtons: Array.from(document.querySelectorAll(".mode-switch button")),
    autoFields: $("autoFields"),
    manualFields: $("manualFields"),
    idsFields: $("idsFields"),
    modeHint: $("modeHint"),
    form: $("configForm"),
    formError: $("formError"),
    btnStart: $("btnStart"),
    btnPause: $("btnPause"),
    btnStop: $("btnStop"),
    btnHelp: $("btnHelp"),
    helpPanel: $("helpPanel"),
    helpClose: $("helpClose"),
    helpBody: $("helpBody"),
    tooltip: $("tooltip"),
    statePill: $("statePill"),
    topSub: $("topSub"),
    cards: {
      pages: $("c_pages"), ok: $("c_ok"), failed: $("c_failed"), skipped: $("c_skipped"),
      queue: $("c_queue"), inflight: $("c_inflight"), pps: $("c_pps"), bytes: $("c_bytes"),
      dups: $("c_dups"), links: $("c_links"), hits: $("c_hits"),
      retries: $("c_retries"), blocked: $("c_blocked"), soft404: $("c_soft404"),
      notmod: $("c_notmod"), cached: $("c_cached"), rendered: $("c_rendered"),
      feeds: $("c_feeds"), shots: $("c_shots"), changed: $("c_changed"),
    },
    previewUrl: $("previewUrl"),
    btnPreview: $("btnPreview"),
    previewOut: $("previewOut"),
    enqueueUrls: $("enqueueUrls"),
    btnEnqueue: $("btnEnqueue"),
    progressBar: $("progressBar"),
    progressText: $("progressText"),
    sparkline: $("sparkline"),
    histogram: $("histogram"),
    resultsBody: document.querySelector("#resultsTable tbody"),
    resultsEmpty: $("resultsEmpty"),
    emptyTitle: $("emptyTitle"),
    emptyText: $("emptyText"),
    resultCount: $("resultCount"),
    search: $("search"),
    hitsOnly: $("hitsOnly"),
    exportHits: $("exportHits"),
    logView: $("logView"),
    logEmpty: $("logEmpty"),
    hostsBody: document.querySelector("#hostsTable tbody"),
    hostsEmpty: $("hostsEmpty"),
    drawer: $("drawer"),
    drawerTitle: $("drawerTitle"),
    drawerBody: $("drawerBody"),
    drawerClose: $("drawerClose"),
    tabs: Array.from(document.querySelectorAll(".tab-buttons button")),
    tabPanels: {
      results: $("tab-results"), log: $("tab-log"), hosts: $("tab-hosts"), preview: $("tab-preview"),
    },
  };

  const MODE_HINTS = {
    auto: "Automatic: give it a seed and it discovers robots.txt + sitemaps, stays on the seed domain(s), and adapts politeness/concurrency to the server.",
    manual: "Manual: you control every knob — depth, scope, filters, concurrency, delay, retries, robots and output.",
    ids: "ID Scrape: fill a URL template with random IDs, check each response against success/fail strings or regexes, and log every hit.",
  };

  function fmtBytes(n) {
    n = Number(n) || 0;
    const units = ["B", "KiB", "MiB", "GiB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return i === 0 ? `${Math.round(n)} B` : `${n.toFixed(1)} ${units[i]}`;
  }

  function fmtMs(n) {
    n = Number(n) || 0;
    return n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${Math.round(n)}ms`;
  }

  function escapeHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function lines(text) {
    return String(text || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  }

  function setMode(mode) {
    state.mode = mode;
    els.modeButtons.forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
    els.autoFields.classList.toggle("hidden", mode !== "auto");
    els.manualFields.classList.toggle("hidden", mode !== "manual");
    els.idsFields.classList.toggle("hidden", mode !== "ids");
    els.modeHint.textContent = MODE_HINTS[mode];
    els.exportHits.classList.toggle("hidden", mode !== "ids");
    updateTopSub();
  }

  function num(id, fallback) {
    const v = parseFloat($(id).value);
    return Number.isFinite(v) ? v : fallback;
  }

  function sharedConfig() {
    const val = (id) => { const el = $(id); return el ? el.value : ""; };
    const chk = (id) => { const el = $(id); return el ? el.checked : false; };
    const numOr = (id, fallback) => { const v = parseFloat(val(id)); return Number.isFinite(v) ? v : fallback; };
    return {
      extract: lines(val("shared_extract")),
      extract_file: val("shared_extract_file").trim() || null,
      render: val("shared_render") || "never",
      chrome_path: val("shared_chrome_path").trim() || null,
      stealth_randomize: val("shared_stealth_randomize") || null,
      proxy_strategy: val("shared_proxy_strategy") || "sticky",
      headers: lines(val("shared_headers")),
      cookie: val("shared_cookie").trim(),
      cookie_file: val("shared_cookie_file").trim() || null,
      host_rules: lines(val("shared_host_rules")),
      max_rpm: numOr("shared_max_rpm", 0),
      pacing_rate: numOr("shared_pacing_rate", 0),
      max_duration: numOr("shared_max_duration", 0),
      max_pages_per_domain: numOr("shared_max_pages_per_domain", 0),
      stale_pages: numOr("shared_stale_pages", 0),
      max_bytes: numOr("shared_max_bytes", 0),
      max_errors: numOr("shared_max_errors", 0),
      strategy: val("shared_strategy") || "bfs",
      max_url_length: numOr("shared_max_url_length", 2048),
      max_path_segments: numOr("shared_max_path_segments", 20),
      max_query_params: numOr("shared_max_query_params", 50),
      output_mode: val("shared_output_mode") || "overwrite",
      fields: val("shared_fields").split(",").map((s) => s.trim()).filter(Boolean),
      cache_dir: val("shared_cache_dir").trim() || null,
      cache_ttl: numOr("shared_cache_ttl", 3600),
      state_file: val("shared_state_file").trim() || null,
      warc: val("shared_warc").trim() || null,
      cdx: val("shared_cdx").trim() || null,
      rejected_log: val("shared_rejected_log").trim() || null,
      report: val("shared_report").trim() || null,
      js_crawl: chk("shared_js_crawl"),
      assets: chk("shared_assets"),
      filter_similar: chk("shared_filter_similar"),
      warmup: chk("shared_warmup"),
      recheck: chk("shared_recheck"),
      sitemap_only: chk("shared_sitemap_only"),
      robots_403_allow: chk("shared_robots_403_allow"),
      detect_blocks: chk("shared_detect_blocks"),
      soft_404: chk("shared_soft_404"),
      session_realism: chk("shared_session_realism"),
      send_referer: chk("shared_send_referer"),
      main_content: chk("shared_main_content"),
      markdown: chk("shared_markdown"),
      feeds: chk("shared_feeds"),
      allow_private: chk("shared_allow_private"),
      block_private: chk("shared_block_private"),
      lang_filter: val("shared_lang_filter").split(",").map((s) => s.trim()).filter(Boolean),
      content_include: val("shared_content_include").trim(),
      content_exclude: val("shared_content_exclude").trim(),
      min_words: numOr("shared_min_words", 0),
      max_words: numOr("shared_max_words", 0),
      screenshots: val("shared_screenshots").trim() || null,
      screenshot_format: val("shared_screenshot_format") || "png",
      screenshot_width: numOr("shared_screenshot_width", 1280),
      screenshot_height: numOr("shared_screenshot_height", 900),
      edges: val("shared_edges").trim() || null,
      report_html: val("shared_report_html").trim() || null,
      retry_status: val("shared_retry_status").split(/[,\s]+/).map((s) => parseInt(s, 10)).filter((n) => Number.isFinite(n)),
      backoff_mode: val("shared_backoff_mode") || "full",
      backoff_base: numOr("shared_backoff_base", 0.5),
      backoff_cap: numOr("shared_backoff_cap", 30),
      max_retry_after: numOr("shared_max_retry_after", 60),
      connect_timeout: numOr("shared_connect_timeout", 5),
      max_redirects: numOr("shared_max_redirects", 5),
      max_queue: numOr("shared_max_queue", 200000),
      max_sitemaps: numOr("shared_max_sitemaps", 50),
      max_sitemap_urls: numOr("shared_max_sitemap_urls", 50000),
      allowed_content_types: val("shared_allowed_content_types").split(",").map((s) => s.trim()).filter(Boolean),
      respect_nofollow: !chk("shared_ignore_nofollow"),
      follow_redirects: !chk("shared_no_redirects"),
    };
  }

  function collectConfig() {
    const seeds = lines(els.seeds.value);
    const base = Object.assign({ seeds, mode: state.mode }, sharedConfig());
    if (state.mode === "auto") {
      return Object.assign(base, {
        max_pages: num("auto_max_pages", 500),
        concurrency: num("auto_concurrency", 32),
        per_host_concurrency: num("auto_per_host", 4),
        timeout: num("auto_timeout", 15),
        user_agent: $("auto_user_agent").value.trim() || "CrawlingKitty/1.0 (+local research crawler)",
        output_format: $("auto_output_format").value,
        include_patterns: lines($("auto_include").value),
        exclude_patterns: lines($("auto_exclude").value),
        allowed_domains: lines($("auto_allowed_domains").value),
        same_domain: !$("auto_any_domain").checked,
        respect_robots: !$("auto_no_robots").checked,
        discover_sitemaps: !$("auto_no_sitemaps").checked,
        adaptive: true,
        max_depth: -1,
        near_dup: true,
        store_html: $("auto_store_html").value.trim() || null,
        proxies: lines($("auto_proxies").value),
      });
    }
    if (state.mode === "ids") {
      return Object.assign(base, {
        url_template: $("ids_url_template").value.trim(),
        id_type: $("ids_id_type").value,
        id_case: $("ids_id_case").value,
        id_length: num("ids_id_length", 6),
        id_count: num("ids_id_count", 100),
        max_pages: num("ids_id_count", 100),
        success_string: $("ids_success_string").value,
        success_regex: $("ids_success_regex").value,
        fail_string: $("ids_fail_string").value,
        fail_regex: $("ids_fail_regex").value,
        concurrency: num("ids_concurrency", 16),
        per_host_concurrency: num("ids_per_host", 4),
        delay: num("ids_delay", 0),
        timeout: num("ids_timeout", 15),
        max_retries: num("ids_retries", 2),
        respect_robots: $("ids_robots").checked,
        adaptive: true,
        discover_sitemaps: false,
        same_domain: true,
        dedup_content: false,
        near_dup: false,
        user_agent: $("ids_user_agent").value.trim() || "CrawlingKitty/1.0 (+local research crawler)",
        output_format: $("ids_output_format").value,
        proxies: lines($("ids_proxies").value),
        store_html: $("ids_store_html").value.trim() || null,
        id_match_errors: $("ids_id_match_errors").checked,
      });
    }
    return Object.assign(base, {
      max_pages: num("man_max_pages", 200),
      max_depth: num("man_depth", 2),
      concurrency: num("man_concurrency", 16),
      per_host_concurrency: num("man_per_host", 2),
      delay: num("man_delay", 0),
      timeout: num("man_timeout", 15),
      max_retries: num("man_retries", 2),
      max_body_bytes: Math.max(1, num("man_max_body_kb", 2048)) * 1024,
      respect_robots: $("man_robots").checked,
      discover_sitemaps: $("man_sitemaps").checked,
      adaptive: $("man_adaptive").checked,
      same_domain: $("man_same_domain").checked,
      extract_text: $("man_extract_text").checked,
      dedup_content: $("man_dedup").checked,
      near_dup: $("man_near_dup").checked,
      resume: $("man_resume").checked,
      allowed_domains: lines($("man_allowed_domains").value),
      include_patterns: lines($("man_include").value),
      exclude_patterns: lines($("man_exclude").value),
      user_agent: $("man_user_agent").value.trim() || "CrawlingKitty/1.0 (+local research crawler)",
      output_format: $("man_output_format").value,
      impersonate: $("man_impersonate").value || null,
      store_html: $("man_store_html").value.trim() || null,
      proxies: lines($("man_proxies").value),
    });
  }

  function showFormError(msg) {
    if (!msg) { els.formError.classList.add("hidden"); els.formError.textContent = ""; return; }
    els.formError.textContent = msg;
    els.formError.classList.remove("hidden");
  }

  async function post(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    let data = {};
    try { data = await res.json(); } catch (e) { /* ignore */ }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function startCrawl(ev) {
    if (ev) ev.preventDefault();
    showFormError("");
    const config = collectConfig();
    if (state.mode === "ids") {
      if (!config.url_template) { showFormError("Add a URL template with {id}, e.g. https://example.com/item/{id}."); return; }
      if (!config.url_template.includes("{id}")) { showFormError("The URL template must contain the {id} placeholder."); return; }
    } else if (!config.seeds.length) { showFormError("Add at least one seed URL."); return; }
    els.btnStart.disabled = true;
    state.results = [];
    state.logs = [];
    state.ppsHistory = [];
    drawSparkline();
    renderResults();
    renderLogs();
    try {
      await post("/api/start", { config });
    } catch (err) {
      showFormError(err.message || String(err));
      els.btnStart.disabled = false;
    }
  }

  async function pauseCrawl() {
    try {
      if (state.crawlState === "paused") await post("/api/resume");
      else await post("/api/pause");
    } catch (err) { showFormError(err.message || String(err)); }
  }

  async function stopCrawl() {
    try { await post("/api/stop"); } catch (err) { showFormError(err.message || String(err)); }
  }

  function updateTopSub() {
    const s = state.crawlState;
    const st = state.stats || {};
    const pages = st.pages_fetched ?? 0;
    const hits = st.hits ?? 0;
    const queue = (st.frontier && st.frontier.queued) ?? 0;
    const ids = state.mode === "ids";
    const unit = ids ? `ID${pages === 1 ? "" : "s"} tried` : `page${pages === 1 ? "" : "s"}`;
    const hitText = ids ? `, ${hits} hit${hits === 1 ? "" : "s"}` : "";
    let text;
    if (s === "running") text = `Crawling — ${pages} ${unit}${hitText}, ${queue} queued.`;
    else if (s === "paused") text = `Paused at ${pages} ${unit}${hitText} — resume or stop.`;
    else if (s === "finished") text = `Finished — ${pages} ${unit}${hitText} in ${(st.elapsed ?? 0).toFixed(1)}s.`;
    else if (s === "stopped") text = `Stopped — ${pages} ${unit}${hitText}.`;
    else if (s === "error") text = "Crawl error — check the Log tab.";
    else text = ids ? "Idle — set a URL template and start scraping IDs." : "Idle — pick a seed and start a crawl.";
    els.topSub.textContent = text;
  }

  function updateState(s) {
    state.crawlState = s;
    const pill = els.statePill;
    pill.textContent = s;
    pill.className = "pill " + s;
    document.body.classList.toggle("is-running", s === "running");
    const running = s === "running" || s === "paused";
    els.btnStart.disabled = running;
    els.btnStop.disabled = !running;
    els.btnPause.disabled = !running;
    els.btnPause.textContent = s === "paused" ? "Resume" : "Pause";
    updateTopSub();
    updateEmptyCopy();
  }

  function updateStats(stats) {
    if (!stats) return;
    state.stats = stats;
    const c = els.cards;
    c.pages.textContent = stats.pages_fetched ?? 0;
    c.ok.textContent = stats.pages_ok ?? 0;
    c.failed.textContent = stats.pages_failed ?? 0;
    c.skipped.textContent = stats.pages_skipped ?? 0;
    c.queue.textContent = (stats.frontier && stats.frontier.queued) ?? 0;
    c.inflight.textContent = stats.in_flight ?? 0;
    c.pps.textContent = (stats.pages_per_sec ?? 0).toFixed(1);
    c.bytes.textContent = fmtBytes(stats.bytes_downloaded ?? 0);
    c.dups.textContent = stats.duplicates ?? 0;
    c.links.textContent = stats.links_enqueued ?? 0;
    c.hits.textContent = stats.hits ?? 0;
    if (c.retries) c.retries.textContent = stats.retries ?? 0;
    if (c.blocked) c.blocked.textContent = stats.blocked ?? 0;
    if (c.soft404) c.soft404.textContent = stats.soft_404 ?? 0;
    if (c.notmod) c.notmod.textContent = stats.not_modified ?? 0;
    if (c.cached) c.cached.textContent = stats.cached ?? 0;
    if (c.rendered) c.rendered.textContent = stats.rendered ?? 0;
    if (c.feeds) c.feeds.textContent = stats.feed_entries ?? 0;
    if (c.shots) c.shots.textContent = stats.screenshots ?? 0;
    if (c.changed) c.changed.textContent = stats.changed_pages ?? 0;

    const maxPages = (state.config && state.config.max_pages) || 0;
    const pages = stats.pages_fetched ?? 0;
    const pct = maxPages > 0 ? Math.min(100, (pages / maxPages) * 100) : 0;
    els.progressBar.style.width = pct + "%";
    els.progressText.textContent = maxPages > 0 ? `${pages} / ${maxPages}` : `${pages}`;

    if (state.crawlState === "running") {
      state.ppsHistory.push(Number(stats.pages_per_sec) || 0);
      if (state.ppsHistory.length > MAX_PPS) state.ppsHistory.shift();
      drawSparkline();
    }

    renderHistogram(stats.status_counts || {});
    renderHosts(stats.hosts || {});
    updateTopSub();
  }

  function drawSparkline() {
    const canvas = els.sparkline;
    if (!canvas || !canvas.getContext) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = "rgba(255,255,255,.07)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, h - 4.5);
    ctx.lineTo(w, h - 4.5);
    ctx.stroke();
    const data = state.ppsHistory;
    if (data.length < 2) {
      ctx.setLineDash([3, 4]);
      ctx.strokeStyle = "rgba(167,139,250,.28)";
      ctx.beginPath();
      ctx.moveTo(0, h / 2);
      ctx.lineTo(w, h / 2);
      ctx.stroke();
      ctx.setLineDash([]);
      return;
    }
    const max = Math.max(1, ...data);
    const step = w / (data.length - 1);
    const pts = data.map((v, i) => [i * step, h - 4 - (v / max) * (h - 10)]);
    const fill = ctx.createLinearGradient(0, 0, 0, h);
    fill.addColorStop(0, "rgba(45,212,191,.35)");
    fill.addColorStop(1, "rgba(45,212,191,0)");
    ctx.beginPath();
    ctx.moveTo(pts[0][0], h - 4);
    pts.forEach(([x, y]) => ctx.lineTo(x, y));
    ctx.lineTo(pts[pts.length - 1][0], h - 4);
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
    const line = ctx.createLinearGradient(0, 0, w, 0);
    line.addColorStop(0, "#a78bfa");
    line.addColorStop(1, "#2dd4bf");
    ctx.beginPath();
    pts.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
    ctx.strokeStyle = line;
    ctx.lineWidth = 1.8;
    ctx.lineJoin = "round";
    ctx.stroke();
  }

  function renderHistogram(counts) {
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    els.histogram.innerHTML = entries.map(([k, v]) => {
      let cls = "ok";
      if (/^http_5|error|timeout|refused|reset|loop|too_many|internal/i.test(k)) cls = "bad";
      else if (/^http_4|robots|skipped/i.test(k)) cls = "warn";
      return `<span class="hist-chip ${cls}"><span class="dot"></span>${escapeHtml(k)} · ${escapeHtml(v)}</span>`;
    }).join("");
  }

  function renderHosts(hosts) {
    const entries = Object.entries(hosts).sort((a, b) => b[1].requests - a[1].requests);
    els.hostsBody.innerHTML = entries.map(([host, st]) => `
      <tr>
        <td class="url">${escapeHtml(host)}</td>
        <td class="num">${escapeHtml(st.in_flight)}</td>
        <td class="num">${escapeHtml(st.limit)}</td>
        <td class="num">${escapeHtml(st.delay)}</td>
        <td class="num">${escapeHtml(st.current_rate ?? st.rate ?? 0)}</td>
        <td class="num">${escapeHtml(st.cooldown ?? 0)}</td>
        <td class="num">${escapeHtml(st.requests)}</td>
        <td class="num">${escapeHtml(st.throttled)}</td>
        <td class="num">${escapeHtml(st.latency_ms)}</td>
      </tr>`).join("");
    els.hostsEmpty.classList.toggle("hidden", entries.length > 0);
  }

  function statusBadge(r) {
    const hit = r.success === true ? `<span class="badge hit">HIT</span> ` : "";
    const extra = [];
    if (r.soft_404) extra.push('<span class="badge warn">soft-404</span>');
    if (r.bot_block) extra.push(`<span class="badge bad">${escapeHtml(r.bot_block)}</span>`);
    if (r.rendered) extra.push('<span class="badge ok">rendered</span>');
    if (r.not_modified) extra.push('<span class="badge muted">304</span>');
    if (r.cached) extra.push('<span class="badge muted">cached</span>');
    if (r.changed === true) extra.push('<span class="badge warn">changed</span>');
    const tail = extra.length ? " " + extra.join(" ") : "";
    if (r.error) return `${hit}<span class="badge bad">${escapeHtml(r.error)}</span>${tail}`;
    if (r.skipped) return `${hit}<span class="badge warn">skipped</span>${tail}`;
    const s = r.status;
    if (s == null) return `${hit}<span class="badge muted">-</span>${tail}`;
    const cls = s >= 200 && s < 300 ? "ok" : s >= 400 ? "bad" : "warn";
    return `${hit}<span class="badge ${cls}">${escapeHtml(s)}</span>${tail}`;
  }

  function filteredResults() {
    const q = state.search.trim().toLowerCase();
    let items = state.results;
    if (state.hitsOnly) items = items.filter((r) => r.success === true);
    if (!q) return items;
    return items.filter((r) =>
      (r.url || "").toLowerCase().includes(q) ||
      (r.title || "").toLowerCase().includes(q) ||
      (r.text_excerpt || "").toLowerCase().includes(q));
  }

  function updateEmptyCopy() {
    const running = state.crawlState === "running" || state.crawlState === "paused";
    if (running) {
      els.emptyTitle.textContent = "Scanning…";
      els.emptyText.innerHTML = "Pages will appear here as they finish.";
    } else if (state.crawlState === "finished" || state.crawlState === "stopped") {
      els.emptyTitle.textContent = "No pages collected";
      els.emptyText.innerHTML = "The last crawl returned nothing — check the <b>Log</b> tab or try another seed.";
    } else {
      els.emptyTitle.textContent = "Nothing crawled yet";
      els.emptyText.innerHTML = "Drop in a seed URL and hit <b>Start crawl</b> — or try one of these:";
    }
  }

  function renderResults() {
    const items = filteredResults();
    els.resultCount.textContent = `${items.length} result${items.length === 1 ? "" : "s"}`;
    const rows = items.slice(0, 500).map((r) => `
      <tr data-url="${escapeHtml(r.url)}">
        <td>${statusBadge(r)}</td>
        <td class="url" title="${escapeHtml(r.url)}">${escapeHtml(r.url)}</td>
        <td class="title" title="${escapeHtml(r.title || "")}">${escapeHtml(r.title || "")}</td>
        <td class="num">${escapeHtml(r.depth ?? 0)}</td>
        <td class="num">${escapeHtml(fmtBytes(r.size_bytes))}</td>
        <td class="num">${escapeHtml(fmtMs(r.elapsed_ms))}</td>
        <td class="num">${escapeHtml(r.links_count ?? 0)}</td>
      </tr>`).join("");
    els.resultsBody.innerHTML = rows;
    const empty = items.length === 0;
    els.resultsEmpty.classList.toggle("hidden", !empty);
    if (empty) updateEmptyCopy();
  }

  function renderLogs() {
    els.logView.innerHTML = state.logs.map((l) =>
      `<div class="log-line ${escapeHtml(l.level)}"><span class="ts">${escapeHtml((l.ts || "").slice(11, 19))}</span> ${escapeHtml(l.msg)}</div>`
    ).join("");
    els.logView.scrollTop = els.logView.scrollHeight;
    els.logEmpty.classList.toggle("hidden", state.logs.length > 0);
  }

  function addLog(entry) {
    const key = `${entry.ts}|${entry.level}|${entry.msg}`;
    if (state.logs.some((l) => `${l.ts}|${l.level}|${l.msg}` === key)) return;
    state.logs.push(entry);
    if (state.logs.length > MAX_LOGS) state.logs.splice(0, state.logs.length - MAX_LOGS);
    renderLogs();
  }

  function addResult(rec) {
    const idx = state.results.findIndex((r) => r.url === rec.url);
    if (idx >= 0) state.results.splice(idx, 1);
    state.results.unshift(rec);
    if (state.results.length > MAX_RESULTS) state.results.length = MAX_RESULTS;
    renderResults();
  }

  async function openDetail(url) {
    state.drawerUrl = url;
    els.drawer.classList.remove("hidden");
    els.drawerTitle.textContent = "Loading…";
    els.drawerBody.innerHTML = "";
    try {
      const res = await fetch("/api/result?url=" + encodeURIComponent(url));
      if (!res.ok) throw new Error("not found");
      const r = await res.json();
      renderDetail(r);
    } catch (err) {
      els.drawerTitle.textContent = "Page detail";
      els.drawerBody.innerHTML = `<p class="error">${escapeHtml(err.message || String(err))}</p>`;
    }
  }

  function renderDetail(r) {
    els.drawerTitle.textContent = r.title || r.url;
    const kv = [
      ["URL", r.url],
      ["Final URL", r.final_url],
      ["Status", r.status],
      ["Content-Type", r.content_type],
      ["Depth", r.depth],
      ["Parent", r.parent || "—"],
      ["Fetched at", r.fetched_at],
      ["Elapsed", fmtMs(r.elapsed_ms)],
      ["Size", fmtBytes(r.size_bytes)],
      ["Words", r.word_count],
      ["Language", r.lang || "—"],
      ["Canonical", r.canonical || "—"],
      ["Duplicate of", r.duplicate_of || "—"],
      ["Noindex / Nofollow", `${r.noindex ? "yes" : "no"} / ${r.nofollow ? "yes" : "no"}`],
      ["Content hash", r.content_hash || "—"],
      ["Content digest", r.content_digest || "—"],
      ["MIME detected", r.mime_detected || "—"],
      ["Charset", r.charset || "—"],
      ["Error", r.error || "—"],
    ];
    if (r.id !== undefined && r.id !== null) kv.splice(1, 0, ["ID", r.id]);
    if (r.success !== undefined && r.success !== null) kv.push(["Success", r.success ? "yes" : "no"]);
    if (r.match) kv.push(["Match", r.match]);
    if (r.retries) kv.push(["Retries", r.retries]);
    if (r.bot_block) kv.push(["Bot block", `${r.bot_block}${r.bot_block_provider ? " (" + r.bot_block_provider + ")" : ""}`]);
    if (r.soft_404) kv.push(["Soft-404", "yes"]);
    if (r.rendered) kv.push(["Rendered", "yes"]);
    if (r.js_required) kv.push(["JS required", "yes"]);
    if (r.not_modified) kv.push(["Not modified", "yes"]);
    if (r.cached) kv.push(["Cached", "yes"]);
    if (r.truncated) kv.push(["Truncated", "yes"]);
    if (r.changed === true) kv.push(["Changed", "yes"]);
    if (r.changed === false) kv.push(["Changed", "no"]);
    if (r.previous_digest) kv.push(["Previous digest", r.previous_digest]);
    if (r.screenshot) kv.push(["Screenshot", r.screenshot]);
    if (r.feed_entries) kv.push(["Feed entries", r.feed_entries]);
    if (r.skip_reason) kv.push(["Skip reason", r.skip_reason]);
    let html = "<dl class='kv'>" + kv.map(([k, v]) =>
      `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v == null ? "—" : v)}</dd>`).join("") + "</dl>";

    if (r.extracted && Object.keys(r.extracted).length) {
      html += "<h3>Extracted fields</h3><dl class='kv'>" + Object.entries(r.extracted).map(([k, v]) =>
        `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v == null ? "—" : (typeof v === "object" ? JSON.stringify(v) : v))}</dd>`).join("") + "</dl>";
    }
    if (r.jsonld && r.jsonld.length) {
      html += `<h3>JSON-LD (${r.jsonld.length})</h3><div class="text-box">${escapeHtml(JSON.stringify(r.jsonld, null, 2))}</div>`;
    }
    if (r.js_endpoints && r.js_endpoints.length) {
      html += `<h3>JS endpoints (${r.js_endpoints.length})</h3><ul class="link-list">` + r.js_endpoints.map((u) =>
        `<li>${escapeHtml(u)}</li>`).join("") + "</ul>";
    }
    if (r.dom && Object.keys(r.dom).length) {
      html += "<h3>DOM metrics</h3><dl class='kv'>" + Object.entries(r.dom).map(([k, v]) =>
        `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`).join("") + "</dl>";
    }
    if (r.block && r.block.evidence && r.block.evidence.length) {
      html += `<h3>Block evidence</h3><div class="text-box">${escapeHtml(r.block.evidence.join(", "))}</div>`;
    }
    if (r.feed_items && r.feed_items.length) {
      html += `<h3>Feed entries (${r.feed_items.length})</h3><ul class="link-list">` + r.feed_items.map((it) =>
        `<li>${escapeHtml(it.title || "—")} — ${escapeHtml(it.link || "")}</li>`).join("") + "</ul>";
    }
    if (r.feed_links && r.feed_links.length) {
      html += `<h3>Feed links (${r.feed_links.length})</h3><ul class="link-list">` + r.feed_links.map((u) =>
        `<li>${escapeHtml(u)}</li>`).join("") + "</ul>";
    }
    if (r.content_markdown) {
      html += `<h3>Main content (Markdown)</h3><div class="text-box">${escapeHtml(r.content_markdown)}</div>`;
    } else if (r.content_text) {
      html += `<h3>Main content</h3><div class="text-box">${escapeHtml(r.content_text)}</div>`;
    }
    if (r.meta_description) {
      html += `<h3>Meta description</h3><div class="text-box">${escapeHtml(r.meta_description)}</div>`;
    }
    if (r.text) {
      html += `<h3>Text</h3><div class="text-box">${escapeHtml(r.text)}</div>`;
    } else if (r.text_excerpt) {
      html += `<h3>Excerpt</h3><div class="text-box">${escapeHtml(r.text_excerpt)}</div>`;
    }
    if (r.headers && Object.keys(r.headers).length) {
      html += `<h3>Headers</h3><dl class="kv">` + Object.entries(r.headers).map(([k, v]) =>
        `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`).join("") + "</dl>";
    }
    if (r.redirect_chain && r.redirect_chain.length) {
      html += `<h3>Redirects</h3><ul class="link-list">` + r.redirect_chain.map((u) =>
        `<li>${escapeHtml(u)}</li>`).join("") + "</ul>";
    }
    if (r.links && r.links.length) {
      html += `<h3>Links (${r.links.length})</h3><ul class="link-list">` + r.links.map((u) =>
        `<li>${escapeHtml(u)}</li>`).join("") + "</ul>";
    }
    els.drawerBody.innerHTML = html;
  }

  function applySnapshot(snap) {
    if (!snap) return;
    if (snap.config) {
      state.config = snap.config;
      if (snap.config.mode === "ids" && state.mode !== "ids") setMode("ids");
      els.exportHits.classList.toggle("hidden", snap.config.mode !== "ids");
    }
    updateState(snap.state || "idle");
    updateStats(snap.stats || {});
    if (Array.isArray(snap.results)) {
      state.results = snap.results.slice(0, MAX_RESULTS);
      renderResults();
    }
    if (Array.isArray(snap.logs)) {
      state.logs = snap.logs.slice(-MAX_LOGS);
      renderLogs();
    }
  }

  function connectEvents() {
    const es = new EventSource("/api/events");
    es.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch (e) { return; }
      const { type, data } = msg;
      if (type === "snapshot") {
        applySnapshot(data);
      } else if (type === "state") {
        updateState(data.state);
        if (data.error) showFormError(data.error);
      } else if (type === "stats") {
        updateStats(data);
      } else if (type === "page") {
        addResult(data);
      } else if (type === "log") {
        addLog(data);
      }
    };
    es.onerror = () => { /* EventSource reconnects automatically */ };
  }

  /* ------------------------------------------------------------ help + tooltips */
  function isTyping(el) {
    if (!el) return false;
    const tag = (el.tagName || "").toLowerCase();
    return tag === "input" || tag === "textarea" || tag === "select" || el.isContentEditable;
  }

  function buildHelp() {
    const groups = new Map();
    const all = Array.from(document.querySelectorAll("[data-help]"));
    all.forEach((el, i) => {
      el.dataset.helpIndex = String(i);
      if (el.classList.contains("chip")) return;
      const group = el.dataset.group || "Other";
      const label = el.dataset.label || (el.textContent || "").trim().slice(0, 48) || el.id || "Control";
      if (!groups.has(group)) groups.set(group, []);
      groups.get(group).push({ el, label, help: el.dataset.help });
    });
    const order = ["Crawl", "Settings", "Stealth", "Content", "ID Scrape", "Stats", "View"];
    const names = Array.from(groups.keys()).sort((a, b) => {
      const ia = order.indexOf(a);
      const ib = order.indexOf(b);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
    });
    els.helpBody.innerHTML = names.map((name) => `
      <div class="help-group">
        <h4>${escapeHtml(name)}</h4>
        <div class="help-items">
          ${groups.get(name).map((it) => `
            <button type="button" class="help-item" data-help-index="${it.el.dataset.helpIndex}">
              <b>${escapeHtml(it.label)}</b><span>${escapeHtml(it.help)}</span>
            </button>`).join("")}
        </div>
      </div>`).join("");
  }

  function toggleHelp(force) {
    const open = typeof force === "boolean" ? force : els.helpPanel.classList.contains("hidden");
    if (open) buildHelp();
    els.helpPanel.classList.toggle("hidden", !open);
    els.btnHelp.setAttribute("aria-expanded", String(open));
    if (open) hideTooltip();
  }

  let tipTimer = null;
  let tipTarget = null;

  function showTooltip(el) {
    const text = el.dataset.help;
    if (!text) return;
    const tip = els.tooltip;
    tip.textContent = text;
    tip.classList.remove("hidden");
    const rect = el.getBoundingClientRect();
    const tipRect = tip.getBoundingClientRect();
    let left = rect.left + rect.width / 2 - tipRect.width / 2;
    left = Math.max(8, Math.min(window.innerWidth - tipRect.width - 8, left));
    let top = rect.bottom + 8;
    if (top + tipRect.height > window.innerHeight - 8) top = rect.top - tipRect.height - 8;
    tip.style.left = `${Math.round(left)}px`;
    tip.style.top = `${Math.round(Math.max(8, top))}px`;
  }

  function hideTooltip() {
    clearTimeout(tipTimer);
    tipTimer = null;
    tipTarget = null;
    els.tooltip.classList.add("hidden");
  }

  function scheduleTooltip(el) {
    if (el === tipTarget) return;
    if (!els.helpPanel.classList.contains("hidden")) return;
    clearTimeout(tipTimer);
    tipTarget = el;
    tipTimer = setTimeout(() => { if (tipTarget === el && document.contains(el)) showTooltip(el); }, 420);
  }

  function flash(el) {
    if (!el) return;
    el.classList.remove("flash");
    void el.offsetWidth;
    el.classList.add("flash");
    setTimeout(() => el.classList.remove("flash"), 1600);
  }

  function useSeed(url) {
    const current = lines(els.seeds.value);
    if (!current.includes(url)) {
      els.seeds.value = current.length ? current.concat(url).join("\n") : url;
    }
    els.seeds.focus();
    flash(els.seeds);
  }

  async function preview() {
    const url = els.previewUrl.value.trim();
    if (!url) { els.previewUrl.focus(); return; }
    const out = els.previewOut;
    out.innerHTML = '<p class="muted">Fetching…</p>';
    els.btnPreview.disabled = true;
    const prefix = state.mode === "manual" ? "man" : state.mode === "ids" ? "ids" : "auto";
    const impEl = prefix === "manual" ? $("man_impersonate") : null;
    try {
      const res = await fetch("/api/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url,
          extract: lines($("shared_extract").value),
          extract_file: $("shared_extract_file").value.trim() || null,
          timeout: num(`${prefix}_timeout`, 15),
          impersonate: impEl ? impEl.value.trim() || null : null,
          proxies: lines($(`${prefix}_proxies`).value),
        }),
      });
      const data = await res.json();
      if (!data.ok) {
        out.innerHTML = `<p class="badge bad">${escapeHtml(data.error || "failed")}</p>`;
        return;
      }
      const kv = [
        ["Status", data.status],
        ["Final URL", data.final_url],
        ["Content-Type", data.content_type],
        ["Elapsed", `${data.elapsed_ms} ms`],
        ["Size", `${data.size_bytes} bytes`],
        ["Title", data.title || "—"],
        ["Description", data.meta_description || "—"],
        ["Lang", data.lang || "—"],
        ["Canonical", data.canonical || "—"],
        ["Words", data.word_count],
        ["Links", data.links_count],
        ["JS required", data.js_required ? "yes" : "no"],
      ];
      let html = "<dl class='kv'>" + kv.map(([k, v]) =>
        `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v == null ? "—" : v)}</dd>`).join("") + "</dl>";
      if (data.extracted && Object.keys(data.extracted).length) {
        html += "<h3>Extracted fields</h3><dl class='kv'>" + Object.entries(data.extracted).map(([k, v]) =>
          `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v == null ? "—" : (typeof v === "object" ? JSON.stringify(v) : v))}</dd>`).join("") + "</dl>";
      }
      if (data.jsonld && data.jsonld.length) {
        html += `<h3>JSON-LD (${data.jsonld.length})</h3><div class="text-box">${escapeHtml(JSON.stringify(data.jsonld, null, 2))}</div>`;
      }
      if (data.js_endpoints && data.js_endpoints.length) {
        html += `<h3>JS endpoints (${data.js_endpoints.length})</h3><ul class="link-list">` + data.js_endpoints.map((u) =>
          `<li>${escapeHtml(u)}</li>`).join("") + "</ul>";
      }
      if (data.feed_links && data.feed_links.length) {
        html += `<h3>Feed links (${data.feed_links.length})</h3><ul class="link-list">` + data.feed_links.map((u) =>
          `<li>${escapeHtml(u)}</li>`).join("") + "</ul>";
      }
      if (data.content_markdown) {
        html += `<h3>Main content (Markdown)</h3><div class="text-box">${escapeHtml(data.content_markdown)}</div>`;
      } else if (data.content_text) {
        html += `<h3>Main content</h3><div class="text-box">${escapeHtml(data.content_text)}</div>`;
      }
      if (data.links && data.links.length) {
        html += `<h3>Links (${data.links_count})</h3><ul class="link-list">` + data.links.map((u) =>
          `<li>${escapeHtml(typeof u === "string" ? u : (u.url || JSON.stringify(u)))}</li>`).join("") + "</ul>";
      }
      if (data.text_excerpt) {
        html += `<h3>Text excerpt</h3><div class="text-box">${escapeHtml(data.text_excerpt)}</div>`;
      }
      out.innerHTML = html;
    } catch (e) {
      out.innerHTML = `<p class="badge bad">${escapeHtml(String(e))}</p>`;
    } finally {
      els.btnPreview.disabled = false;
    }
  }

  async function enqueue() {
    const urls = els.enqueueUrls.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    if (!urls.length) { els.enqueueUrls.focus(); return; }
    els.btnEnqueue.disabled = true;
    try {
      const res = await fetch("/api/enqueue", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        addLog({ ts: new Date().toISOString(), level: "warn", msg: `Enqueue failed: ${data.error || res.status}` });
        return;
      }
      if (!data.added) {
        addLog({ ts: new Date().toISOString(), level: "warn", msg: "No URLs added (crawl not running or URLs already queued)" });
        return;
      }
      addLog({ ts: new Date().toISOString(), level: "info", msg: `Enqueued ${data.added} URL(s)` });
      els.enqueueUrls.value = "";
      flash(els.enqueueUrls);
    } catch (e) {
      addLog({ ts: new Date().toISOString(), level: "warn", msg: `Enqueue failed: ${e}` });
    } finally {
      els.btnEnqueue.disabled = false;
    }
  }

  function bind() {
    els.modeButtons.forEach((b) => b.addEventListener("click", () => setMode(b.dataset.mode)));
    els.form.addEventListener("submit", startCrawl);
    els.btnPause.addEventListener("click", pauseCrawl);
    els.btnStop.addEventListener("click", stopCrawl);
    els.btnPreview.addEventListener("click", preview);
    els.previewUrl.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); preview(); }
    });
    els.btnEnqueue.addEventListener("click", enqueue);
    els.enqueueUrls.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); enqueue(); }
    });
    els.search.addEventListener("input", () => { state.search = els.search.value; renderResults(); });
    els.hitsOnly.addEventListener("click", () => {
      state.hitsOnly = !state.hitsOnly;
      els.hitsOnly.classList.toggle("on", state.hitsOnly);
      els.hitsOnly.setAttribute("aria-pressed", String(state.hitsOnly));
      renderResults();
    });
    els.resultsBody.addEventListener("click", (ev) => {
      const tr = ev.target.closest("tr[data-url]");
      if (tr) openDetail(tr.dataset.url);
    });
    els.drawerClose.addEventListener("click", () => {
      els.drawer.classList.add("hidden");
      state.drawerUrl = null;
    });
    els.tabs.forEach((b) => b.addEventListener("click", () => {
      els.tabs.forEach((x) => x.classList.toggle("active", x === b));
      Object.entries(els.tabPanels).forEach(([name, panel]) => {
        panel.classList.toggle("active", name === b.dataset.tab);
      });
    }));

    els.btnHelp.addEventListener("click", (ev) => { ev.stopPropagation(); toggleHelp(); });
    els.helpClose.addEventListener("click", () => toggleHelp(false));
    els.helpBody.addEventListener("click", (ev) => {
      const item = ev.target.closest(".help-item");
      if (!item) return;
      const target = document.querySelector(`[data-help-index="${item.dataset.helpIndex}"]`);
      toggleHelp(false);
      if (target) {
        target.scrollIntoView({ behavior: "smooth", block: "center" });
        flash(target);
      }
    });
    document.addEventListener("click", (ev) => {
      if (els.helpPanel.classList.contains("hidden")) return;
      if (els.helpPanel.contains(ev.target) || els.btnHelp.contains(ev.target)) return;
      toggleHelp(false);
    });
    document.addEventListener("click", (ev) => {
      const chip = ev.target.closest && ev.target.closest(".chip[data-seed]");
      if (chip) useSeed(chip.dataset.seed);
    });

    document.addEventListener("mouseover", (ev) => {
      const el = ev.target.closest && ev.target.closest("[data-help]");
      if (el) scheduleTooltip(el);
    });
    document.addEventListener("mouseout", (ev) => {
      const el = ev.target.closest && ev.target.closest("[data-help]");
      if (el && !el.contains(ev.relatedTarget)) hideTooltip();
    });
    document.addEventListener("focusin", (ev) => {
      const el = ev.target.closest && ev.target.closest("[data-help]");
      if (!el) return;
      const tag = (el.tagName || "").toLowerCase();
      const type = (el.getAttribute("type") || "").toLowerCase();
      if (tag === "textarea" || (tag === "input" && !["checkbox", "radio", "button", "submit"].includes(type))) return;
      scheduleTooltip(el);
    });
    document.addEventListener("focusout", hideTooltip);
    window.addEventListener("scroll", hideTooltip, true);

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        els.drawer.classList.add("hidden");
        state.drawerUrl = null;
        toggleHelp(false);
        hideTooltip();
      } else if (ev.key === "?" && !isTyping(ev.target)) {
        ev.preventDefault();
        toggleHelp();
      }
    });
  }

  async function init() {
    bind();
    setMode("auto");
    renderResults();
    renderLogs();
    renderHosts({});
    drawSparkline();
    if (location.hash === "#manual") setMode("manual");
    if (location.hash === "#ids") setMode("ids");
    if (location.hash === "#help") toggleHelp(true);
    try {
      const res = await fetch("/api/state");
      if (res.ok) applySnapshot(await res.json());
    } catch (e) { /* ignore */ }
    connectEvents();
  }

  init();
})();
