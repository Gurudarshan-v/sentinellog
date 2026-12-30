(() => {
  "use strict";

  const state = {
    lastReport: null,
    rules: [],
  };

  const el = {
    sampleButtons: document.getElementById("sampleButtons"),
    dropZone: document.getElementById("dropZone"),
    fileInput: document.getElementById("fileInput"),
    logFormat: document.getElementById("logFormat"),
    logInput: document.getElementById("logInput"),
    analyzeBtn: document.getElementById("analyzeBtn"),
    clearBtn: document.getElementById("clearBtn"),
    errorBanner: document.getElementById("errorBanner"),
    exportJsonBtn: document.getElementById("exportJsonBtn"),
    exportCsvBtn: document.getElementById("exportCsvBtn"),
    severityFilter: document.getElementById("severityFilter"),
    categoryFilter: document.getElementById("categoryFilter"),
    alertSearch: document.getElementById("alertSearch"),
    eventSearch: document.getElementById("eventSearch"),
    alertsList: document.getElementById("alertsList"),
    timelineContainer: document.getElementById("timelineContainer"),
    sourcesTableBody: document.getElementById("sourcesTableBody"),
    eventsTableBody: document.getElementById("eventsTableBody"),
    rulesGrid: document.getElementById("rulesGrid"),
    kpiTotalEvents: document.getElementById("kpiTotalEvents"),
    kpiParsedSub: document.getElementById("kpiParsedSub"),
    kpiTotalAlerts: document.getElementById("kpiTotalAlerts"),
    kpiSeveritySub: document.getElementById("kpiSeveritySub"),
    kpiCriticalHigh: document.getElementById("kpiCriticalHigh"),
    kpiUniqueSources: document.getElementById("kpiUniqueSources"),
    kpiErrorRate: document.getElementById("kpiErrorRate"),
    kpiErrorEventsSub: document.getElementById("kpiErrorEventsSub"),
  };

  function make(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showError(msg) {
    el.errorBanner.textContent = msg;
    el.errorBanner.classList.remove("hidden");
  }

  function clearError() {
    el.errorBanner.textContent = "";
    el.errorBanner.classList.add("hidden");
  }

  function getConfig() {
    const errorRatioPct = Number(document.getElementById("cfgErrorRatio").value) || 50;
    return {
      failed_login_threshold: Number(document.getElementById("cfgFailedLogin").value) || 5,
      request_burst_threshold: Number(document.getElementById("cfgBurst").value) || 25,
      window_minutes: Number(document.getElementById("cfgWindow").value) || 5,
      error_ratio_threshold: Math.max(0.1, Math.min(1, errorRatioPct / 100)),
      error_min_requests: Number(document.getElementById("cfgErrorMin").value) || 8,
      app_error_burst_threshold: Number(document.getElementById("cfgAppErrors").value) || 4,
    };
  }

  function sevBadge(sev) {
    const clean = (sev || "info").toLowerCase();
    return make("span", `badge badge-${clean}`, clean.toUpperCase());
  }

  function formatTs(ts) {
    if (!ts) return "—";
    return ts.replace("T", " ").replace("+00:00", " UTC");
  }

  async function loadSamples() {
    try {
      const res = await fetch("/api/samples");
      const data = await res.json();
      el.sampleButtons.textContent = "";
      (data.samples || []).forEach((s) => {
        const btn = make("button", "sample-btn", s.label);
        btn.title = s.description || "";
        btn.addEventListener("click", () => fetchAndRunSample(s.id));
        el.sampleButtons.appendChild(btn);
      });
    } catch {
      el.sampleButtons.appendChild(make("span", "drop-sub", "Unable to load samples."));
    }
  }

  async function loadRules() {
    try {
      const res = await fetch("/api/rules");
      const data = await res.json();
      state.rules = data.rules || [];
      renderRules(state.rules);
    } catch {
      // Leave empty if unreachable
    }
  }

  async function fetchAndRunSample(id) {
    clearError();
    try {
      const res = await fetch(`/api/samples/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Failed to load sample.");
      el.logInput.value = data.logs || "";
      el.logFormat.value = data.format || "auto";
      await runAnalysis();
    } catch (err) {
      showError(err.message || "Failed to load sample log.");
    }
  }

  async function runAnalysis() {
    clearError();
    const logs = el.logInput.value;
    if (!logs.trim()) {
      showError("Paste log text, drop a file, or click a sample scenario first.");
      return;
    }

    el.analyzeBtn.disabled = true;
    el.analyzeBtn.textContent = "Analyzing...";
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          logs,
          format: el.logFormat.value,
          config: getConfig(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Analysis failed.");

      state.lastReport = data;
      el.exportJsonBtn.disabled = false;
      el.exportCsvBtn.disabled = false;

      renderKpis(data.summary);
      populateCategoryFilter(data.alerts || []);
      renderTimeline(data.timeline || []);
      renderAlerts();
      renderSources(data.top_sources || []);
      renderEvents();
      if (data.rules) renderRules(data.rules);
    } catch (err) {
      showError(err.message || "Could not analyze logs.");
    } finally {
      el.analyzeBtn.disabled = false;
      el.analyzeBtn.textContent = "Analyze Logs";
    }
  }

  function renderKpis(summary) {
    el.kpiTotalEvents.textContent = String(summary.total_events || 0);
    el.kpiParsedSub.textContent = `${summary.parsed_events || 0} structured events`;
    el.kpiTotalAlerts.textContent = String(summary.total_alerts || 0);
    el.kpiSeveritySub.textContent = `${summary.critical_alerts || 0} critical · ${summary.high_alerts || 0} high`;
    el.kpiCriticalHigh.textContent = String((summary.critical_alerts || 0) + (summary.high_alerts || 0));
    el.kpiUniqueSources.textContent = String(summary.unique_sources || 0);
    el.kpiErrorRate.textContent = `${summary.error_rate ?? 0}%`;
    el.kpiErrorEventsSub.textContent = `${summary.error_events || 0} error/failed events`;
  }

  function populateCategoryFilter(alerts) {
    const prev = el.categoryFilter.value;
    const cats = Array.from(new Set(alerts.map((a) => a.category))).sort();
    el.categoryFilter.textContent = "";
    const allOpt = make("option", null, "All Categories");
    allOpt.value = "all";
    el.categoryFilter.appendChild(allOpt);
    cats.forEach((c) => {
      const opt = make("option", null, c);
      opt.value = c;
      el.categoryFilter.appendChild(opt);
    });
    if (cats.includes(prev)) el.categoryFilter.value = prev;
  }

  function renderTimeline(buckets) {
    el.timelineContainer.textContent = "";
    if (!buckets.length) {
      el.timelineContainer.appendChild(
        make("p", "empty-state", "No parseable timestamps found to plot a timeline.")
      );
      return;
    }

    const ns = "http://www.w3.org/2000/svg";
    const barGap = 10;
    const barWidth = Math.max(18, Math.min(44, Math.floor(760 / buckets.length) - barGap));
    const chartW = Math.max(680, buckets.length * (barWidth + barGap) + 70);
    const chartH = 190;
    const padL = 40;
    const padB = 34;
    const padT = 16;
    const plotH = chartH - padB - padT;
    const maxTotal = Math.max(...buckets.map((b) => b.total), 1);

    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${chartW} ${chartH}`);
    svg.setAttribute("width", "100%");
    svg.setAttribute("height", String(chartH));

    // Horizontal grid lines
    for (let i = 0; i <= 3; i++) {
      const y = padT + (plotH * i) / 3;
      const line = document.createElementNS(ns, "line");
      line.setAttribute("x1", String(padL));
      line.setAttribute("x2", String(chartW - 14));
      line.setAttribute("y1", String(y));
      line.setAttribute("y2", String(y));
      line.setAttribute("stroke", "#20304a");
      line.setAttribute("stroke-dasharray", i === 3 ? "none" : "3,4");
      svg.appendChild(line);

      const labelVal = Math.round(maxTotal * (1 - i / 3));
      const txt = document.createElementNS(ns, "text");
      txt.setAttribute("x", String(padL - 8));
      txt.setAttribute("y", String(y + 4));
      txt.setAttribute("text-anchor", "end");
      txt.setAttribute("fill", "#8ea3bf");
      txt.setAttribute("font-size", "10");
      txt.textContent = String(labelVal);
      svg.appendChild(txt);
    }

    const labelStep = Math.max(1, Math.ceil(buckets.length / 12));
    buckets.forEach((b, idx) => {
      const x = padL + 10 + idx * (barWidth + barGap);
      const totalH = (b.total / maxTotal) * plotH;
      const suspH = (b.suspicious / maxTotal) * plotH;

      const totalRect = document.createElementNS(ns, "rect");
      totalRect.setAttribute("x", String(x));
      totalRect.setAttribute("y", String(padT + plotH - totalH));
      totalRect.setAttribute("width", String(barWidth));
      totalRect.setAttribute("height", String(Math.max(2, totalH)));
      totalRect.setAttribute("rx", "3");
      totalRect.setAttribute("fill", "#38bdf8");
      totalRect.setAttribute("opacity", "0.75");
      const titleNode = document.createElementNS(ns, "title");
      titleNode.textContent = `${b.bucket}: ${b.total} total, ${b.suspicious} suspicious/error`;
      totalRect.appendChild(titleNode);
      svg.appendChild(totalRect);

      if (b.suspicious > 0) {
        const suspRect = document.createElementNS(ns, "rect");
        suspRect.setAttribute("x", String(x));
        suspRect.setAttribute("y", String(padT + plotH - suspH));
        suspRect.setAttribute("width", String(barWidth));
        suspRect.setAttribute("height", String(Math.max(2, suspH)));
        suspRect.setAttribute("rx", "3");
        suspRect.setAttribute("fill", "#ef4444");
        svg.appendChild(suspRect);
      }

      if (idx % labelStep === 0 || idx === buckets.length - 1) {
        const label = document.createElementNS(ns, "text");
        label.setAttribute("x", String(x + barWidth / 2));
        label.setAttribute("y", String(chartH - 12));
        label.setAttribute("text-anchor", "middle");
        label.setAttribute("fill", "#8ea3bf");
        label.setAttribute("font-size", "10");
        label.textContent = b.bucket;
        svg.appendChild(label);
      }
    });

    el.timelineContainer.appendChild(svg);
  }

  function renderAlerts() {
    el.alertsList.textContent = "";
    if (!state.lastReport) {
      el.alertsList.appendChild(make("p", "empty-state", "No alerts yet."));
      return;
    }

    const sev = el.severityFilter.value;
    const cat = el.categoryFilter.value;
    const q = el.alertSearch.value.trim().toLowerCase();

    const filtered = (state.lastReport.alerts || []).filter((a) => {
      if (sev !== "all" && a.severity !== sev) return false;
      if (cat !== "all" && a.category !== cat) return false;
      if (q) {
        const hay = `${a.id} ${a.rule_id} ${a.title} ${a.source} ${a.category} ${a.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      el.alertsList.appendChild(
        make("p", "empty-state", "No alerts match the current filters.")
      );
      return;
    }

    filtered.forEach((a, index) => {
      const card = make("div", `alert-card sev-${a.severity}`);
      if (index === 0) card.classList.add("expanded");

      const head = make("button", "alert-head");
      const left = make("div");
      const titleRow = make("div", "alert-title-row");
      titleRow.appendChild(sevBadge(a.severity));
      titleRow.appendChild(make("span", "rule-pill", a.rule_id));
      titleRow.appendChild(make("strong", null, a.title));
      left.appendChild(titleRow);

      const meta = make(
        "div",
        "alert-meta",
        `Source: ${a.source} · Category: ${a.category} · Events: ${a.count} · Window: ${formatTs(a.first_seen)} → ${formatTs(a.last_seen)}`
      );
      left.appendChild(meta);

      const toggle = make("span", "mono", index === 0 ? "−" : "+");
      head.appendChild(left);
      head.appendChild(toggle);
      head.addEventListener("click", () => {
        const expanded = card.classList.toggle("expanded");
        toggle.textContent = expanded ? "−" : "+";
      });

      const body = make("div", "alert-body");
      body.appendChild(make("p", "alert-desc", a.description));

      const rem = make("div", "remediation-box");
      rem.appendChild(make("strong", null, "Recommended Defense: "));
      rem.appendChild(document.createTextNode(a.remediation));
      body.appendChild(rem);

      if (a.evidence && a.evidence.length) {
        const evTitle = make("div", "field-label", `Matching Log Evidence (showing ${a.evidence.length} of ${a.count}):`);
        body.appendChild(evTitle);
        const evBox = make("div", "evidence-box");
        a.evidence.forEach((ev) => {
          evBox.appendChild(make("div", "evidence-line", `[L${ev.line_no}] ${ev.raw}`));
        });
        body.appendChild(evBox);
      }

      card.appendChild(head);
      card.appendChild(body);
      el.alertsList.appendChild(card);
    });
  }

  function renderSources(sources) {
    el.sourcesTableBody.textContent = "";
    if (!sources.length) {
      const tr = make("tr");
      const td = make("td", "empty-cell", "No source IP records found.");
      td.colSpan = 6;
      tr.appendChild(td);
      el.sourcesTableBody.appendChild(tr);
      return;
    }

    sources.forEach((s) => {
      const tr = make("tr");
      tr.appendChild(make("td", "mono", s.source));
      tr.appendChild(make("td", null, s.events));
      tr.appendChild(make("td", null, s.errors));
      tr.appendChild(make("td", null, s.alerts));

      const sevTd = make("td");
      sevTd.appendChild(sevBadge(s.max_severity));
      tr.appendChild(sevTd);

      const riskTd = make("td");
      const wrap = make("div", "risk-bar");
      const track = make("div", "risk-track");
      const fill = make("div", "risk-fill");
      fill.style.width = `${s.risk_score}%`;
      fill.style.background =
        s.risk_score >= 70 ? "#ef4444" : s.risk_score >= 40 ? "#f97316" : s.risk_score >= 15 ? "#eab308" : "#10b981";
      track.appendChild(fill);
      wrap.appendChild(track);
      wrap.appendChild(make("span", "mono", s.risk_score));
      riskTd.appendChild(wrap);
      tr.appendChild(riskTd);

      el.sourcesTableBody.appendChild(tr);
    });
  }

  function renderEvents() {
    el.eventsTableBody.textContent = "";
    if (!state.lastReport) return;

    const q = el.eventSearch.value.trim().toLowerCase();
    const list = (state.lastReport.events_preview || []).filter((e) => {
      if (!q) return true;
      return `${e.log_type} ${e.source_ip || ""} ${e.level || ""} ${e.message || ""} ${e.raw || ""}`.toLowerCase().includes(q);
    });

    if (!list.length) {
      const tr = make("tr");
      const td = make("td", "empty-cell", "No matching events.");
      td.colSpan = 6;
      tr.appendChild(td);
      el.eventsTableBody.appendChild(tr);
      return;
    }

    list.forEach((e) => {
      const tr = make("tr");
      tr.appendChild(make("td", "mono", e.line_no));
      tr.appendChild(make("td", "mono", e.log_type));
      tr.appendChild(make("td", "mono", formatTs(e.timestamp)));
      tr.appendChild(make("td", "mono", e.source_ip || "—"));
      tr.appendChild(make("td", "mono", e.level || "INFO"));
      tr.appendChild(make("td", null, e.message));
      el.eventsTableBody.appendChild(tr);
    });
  }

  function renderRules(rules) {
    el.rulesGrid.textContent = "";
    rules.forEach((r) => {
      const card = make("div", "rule-card");
      const top = make("div", "alert-title-row");
      top.appendChild(make("span", "rule-pill", r.rule_id));
      top.appendChild(sevBadge(r.default_severity));
      card.appendChild(top);
      card.appendChild(make("h4", null, r.title));
      card.appendChild(make("p", null, r.description));
      card.appendChild(make("p", "rem", `Defense: ${r.remediation}`));
      el.rulesGrid.appendChild(card);
    });
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function exportJson() {
    if (!state.lastReport) return;
    const blob = new Blob([JSON.stringify(state.lastReport, null, 2)], { type: "application/json" });
    downloadBlob(blob, "defensive-security-report.json");
  }

  async function exportCsv() {
    if (!state.lastReport) return;
    try {
      const res = await fetch("/api/export/csv", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alerts: state.lastReport.alerts || [] }),
      });
      if (!res.ok) throw new Error("CSV export failed.");
      const blob = await res.blob();
      downloadBlob(blob, "defensive-security-alerts.csv");
    } catch (err) {
      showError(err.message || "Failed to export CSV.");
    }
  }

  function handleFile(file) {
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) {
      showError("File is larger than 10 MB.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      el.logInput.value = String(reader.result || "");
      clearError();
    };
    reader.onerror = () => showError("Could not read the selected file.");
    reader.readAsText(file);
  }

  // Event bindings
  el.analyzeBtn.addEventListener("click", runAnalysis);
  el.clearBtn.addEventListener("click", () => {
    el.logInput.value = "";
    state.lastReport = null;
    el.exportJsonBtn.disabled = true;
    el.exportCsvBtn.disabled = true;
    clearError();
    renderKpis({ total_events: 0, parsed_events: 0, total_alerts: 0, critical_alerts: 0, high_alerts: 0, unique_sources: 0, error_rate: 0, error_events: 0 });
    el.timelineContainer.textContent = "";
    el.timelineContainer.appendChild(make("p", "empty-state", "Cleared. Load a sample or paste logs to analyze."));
    el.alertsList.textContent = "";
    el.alertsList.appendChild(make("p", "empty-state", "No alerts yet."));
    el.sourcesTableBody.textContent = "";
    el.eventsTableBody.textContent = "";
  });

  el.exportJsonBtn.addEventListener("click", exportJson);
  el.exportCsvBtn.addEventListener("click", exportCsv);
  el.severityFilter.addEventListener("change", renderAlerts);
  el.categoryFilter.addEventListener("change", renderAlerts);
  el.alertSearch.addEventListener("input", renderAlerts);
  el.eventSearch.addEventListener("input", renderEvents);

  el.dropZone.addEventListener("click", () => el.fileInput.click());
  el.dropZone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      el.fileInput.click();
    }
  });
  el.fileInput.addEventListener("change", (e) => handleFile(e.target.files[0]));
  el.dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    el.dropZone.classList.add("dragover");
  });
  el.dropZone.addEventListener("dragleave", () => el.dropZone.classList.remove("dragover"));
  el.dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    el.dropZone.classList.remove("dragover");
    handleFile(e.dataTransfer.files[0]);
  });

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => {
        t.classList.remove("active");
        t.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      tab.setAttribute("aria-selected", "true");
      document.getElementById(tab.dataset.tab).classList.add("active");
    });
  });

  loadSamples();
  loadRules();
})();
