/* ============================================================
   PhishGuard — Frontend Dashboard Controller
   Strict XSS-safe rendering for untrusted URL strings.
   ============================================================ */

(() => {
  "use strict";

  const PAGE_SIZE = 10;
  const GAUGE_ARC_LENGTH = 251.33; // π * r (r = 80)

  const state = {
    activeTab: "scanner",
    activeScan: null,
    historyPage: 0,
    historyTotal: 0,
    historySearch: "",
    historyLevel: "all",
    confirmCallback: null,
  };

  // ---------- Utility Helpers ----------
  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function levelMeta(level) {
    switch (level) {
      case "Critical Threat":
        return { cls: "critical", color: "#ef4444", badgeCls: "badge-critical", headline: "Critical Phishing Threat Detected" };
      case "High Risk":
        return { cls: "high", color: "#f97316", badgeCls: "badge-high", headline: "High Risk — Strong Suspicious Indicators" };
      case "Suspicious":
        return { cls: "suspicious", color: "#f59e0b", badgeCls: "badge-suspicious", headline: "Suspicious — Proceed With Caution" };
      default:
        return { cls: "safe", color: "#10b981", badgeCls: "badge-safe", headline: "No Major Threats Detected" };
    }
  }

  function severityBadgeClass(sev) {
    switch (sev) {
      case "critical": return "badge-critical";
      case "high": return "badge-high";
      case "medium": return "badge-medium";
      case "low": return "badge-low";
      default: return "badge-info";
    }
  }

  function verdictIconSvg(level) {
    if (level === "Safe") {
      return '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>';
    }
    if (level === "Suspicious") {
      return '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>';
    }
    return '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m14.5 9.5-5 5"/><path d="m9.5 9.5 5 5"/></svg>';
  }

  function formatRelativeTime(iso) {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return "—";
    const diffSec = Math.round((Date.now() - dt.getTime()) / 1000);
    if (diffSec < 10) return "Just now";
    if (diffSec < 60) return `${diffSec}s ago`;
    const diffMin = Math.round(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHr = Math.round(diffMin / 60);
    if (diffHr < 24) return `${diffHr}h ago`;
    const diffDay = Math.round(diffHr / 24);
    if (diffDay < 30) return `${diffDay}d ago`;
    return dt.toLocaleDateString();
  }

  function formatExactTime(iso) {
    const dt = new Date(iso);
    return Number.isNaN(dt.getTime()) ? "" : dt.toLocaleString();
  }

  function showToast(message, type = "info") {
    const stack = $("toastStack");
    const el = document.createElement("div");
    el.className = `toast toast-${type}`;
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s";
      setTimeout(() => el.remove(), 260);
    }, 3200);
  }

  function openConfirm(title, message, onConfirm) {
    $("confirmTitle").textContent = title;
    $("confirmMessage").textContent = message;
    state.confirmCallback = onConfirm;
    $("confirmModal").classList.remove("hidden");
  }

  function closeConfirm() {
    $("confirmModal").classList.add("hidden");
    state.confirmCallback = null;
  }

  async function apiFetch(url, options = {}) {
    const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
    const resp = await fetch(url, { ...options, headers });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  // ---------- Navigation ----------
  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tabName}`);
    });
    if (tabName === "history") loadHistory();
    if (tabName === "analytics") loadStats();
  }

  function setScanMode(mode) {
    const isSingle = mode === "single";
    $("modeSingle").classList.toggle("active", isSingle);
    $("modeBulk").classList.toggle("active", !isSingle);
    $("singleScanForm").classList.toggle("hidden", !isSingle);
    $("bulkScanForm").classList.toggle("hidden", isSingle);
    hideFormError();
  }

  function showFormError(msg) {
    const el = $("formError");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function hideFormError() {
    $("formError").classList.add("hidden");
  }

  // ---------- Rendering Scan Report ----------
  function renderScanReport(scan, scrollToReport = false) {
    state.activeScan = scan;
    const meta = levelMeta(scan.risk_level);

    $("resultWorkspace").classList.remove("hidden");

    const banner = $("verdictBanner");
    banner.className = `verdict-banner level-${meta.cls}`;
    $("verdictIcon").innerHTML = verdictIconSvg(scan.risk_level);
    $("verdictHeadline").textContent = meta.headline;

    const badge = $("verdictBadge");
    badge.className = `risk-badge ${meta.badgeCls}`;
    badge.textContent = scan.risk_level;

    $("verdictUrl").textContent = scan.url;
    $("verdictMeta").textContent = `Scan #${scan.id} • ${scan.threat_type} • ${formatExactTime(scan.scanned_at)}`;

    // Radial gauge
    const score = Math.max(0, Math.min(100, Number(scan.risk_score) || 0));
    const offset = GAUGE_ARC_LENGTH * (1 - score / 100);
    const gaugeFill = $("gaugeFill");
    gaugeFill.style.stroke = meta.color;
    requestAnimationFrame(() => {
      gaugeFill.style.strokeDashoffset = String(offset);
    });
    const scoreEl = $("gaugeScore");
    scoreEl.textContent = String(score);
    scoreEl.style.color = meta.color;

    // Mini meta
    $("metaThreatType").textContent = scan.threat_type;
    $("metaRegisteredDomain").textContent = scan.registered_domain || scan.domain || "—";
    $("metaProtocol").textContent = scan.is_https ? "HTTPS (Encrypted)" : `${(scan.scheme || "http").toUpperCase()} (Insecure)`;
    $("metaFindingsCount").textContent = String(scan.findings_count);

    // Positive signals
    const signals = scan.positive_signals || [];
    const posBox = $("positiveBox");
    if (signals.length) {
      posBox.classList.remove("hidden");
      $("positiveList").innerHTML = signals.map((s) => `<li>${escapeHtml(s)}</li>`).join("");
    } else {
      posBox.classList.add("hidden");
    }

    // URL Anatomy tokens
    const anatomy = scan.anatomy || [];
    $("anatomyTokens").innerHTML = anatomy.map((part) => `
      <span class="anatomy-chip tone-${escapeHtml(part.tone || "neutral")}">
        <small>${escapeHtml(part.label)}</small>
        <code>${escapeHtml(part.value)}</code>
      </span>
    `).join("");

    // Security Recommendations
    const recs = scan.recommendations || [];
    $("recommendationsList").innerHTML = recs.map((r) => `
      <li class="rec-item rec-${escapeHtml(r.priority || "low")}">
        <span class="rec-marker" aria-hidden="true"></span>
        <div>
          <strong>${escapeHtml(r.title)}</strong>
          <p>${escapeHtml(r.detail)}</p>
        </div>
      </li>
    `).join("");

    // Findings & Explanations
    const findings = scan.findings || [];
    const warningsCount = findings.filter((f) => f.severity !== "info").length;
    $("findingsSubtitle").textContent = warningsCount
      ? `${warningsCount} risk indicator${warningsCount === 1 ? "" : "s"} identified during static URL analysis.`
      : "No structural risk warnings triggered for this URL.";

    if (findings.length === 0) {
      $("findingsList").innerHTML = `
        <div class="empty-state">
          <strong>Clean URL Structure</strong>
          All phishing, homograph, brand impersonation, redirect, and obfuscation checks passed without warnings.
        </div>`;
    } else {
      $("findingsList").innerHTML = findings.map((f) => `
        <article class="finding-card sev-${escapeHtml(f.severity)}">
          <div class="finding-top">
            <div class="finding-title-group">
              <span class="risk-badge ${severityBadgeClass(f.severity)}">${escapeHtml(f.severity)}</span>
              <span class="finding-title">${escapeHtml(f.title)}</span>
              <span class="finding-cat">${escapeHtml(f.category)}</span>
            </div>
            <span class="finding-impact ${f.score_impact > 0 ? "" : "neutral"}">
              ${f.score_impact > 0 ? `+${Number(f.score_impact)} pts` : "Info"}
            </span>
          </div>
          ${f.evidence ? `<div class="finding-evidence">${escapeHtml(f.evidence)}</div>` : ""}
          <p class="finding-desc">${escapeHtml(f.explanation)}</p>
        </article>
      `).join("");
    }

    // Extracted Features Matrix
    const ft = scan.features || {};
    const featureEntries = [
      { label: "URL Length", value: `${ft.url_length ?? 0} chars`, cls: ft.url_length >= 85 ? "flag-on" : "" },
      { label: "Hostname Length", value: `${ft.hostname_length ?? 0} chars`, cls: "" },
      { label: "Path Length", value: `${ft.path_length ?? 0} chars`, cls: "" },
      { label: "Query Length", value: `${ft.query_length ?? 0} chars`, cls: "" },
      { label: "Subdomain Depth", value: String(ft.subdomain_depth ?? 0), cls: ft.subdomain_depth >= 3 ? "flag-on" : "" },
      { label: "Dot Count", value: String(ft.dot_count ?? 0), cls: "" },
      { label: "Hyphen Count", value: String(ft.hyphen_count ?? 0), cls: ft.hyphen_count >= 3 ? "flag-on" : "" },
      { label: "Digit Ratio", value: `${Math.round((ft.digit_ratio ?? 0) * 100)}%`, cls: (ft.digit_ratio ?? 0) >= 0.25 ? "flag-on" : "" },
      { label: "Special Chars", value: String(ft.special_char_count ?? 0), cls: "" },
      { label: "URL Entropy", value: String(ft.url_entropy ?? 0), cls: "" },
      { label: "Host Entropy", value: String(ft.host_entropy ?? 0), cls: (ft.host_entropy ?? 0) >= 3.5 ? "flag-on" : "" },
      { label: "Percent-Encoded", value: String(ft.percent_encoded_count ?? 0), cls: ft.percent_encoded_count >= 5 ? "flag-on" : "" },
      { label: "HTTPS", value: ft.is_https ? "Yes" : "No", cls: ft.is_https ? "flag-good" : "flag-on" },
      { label: "Raw IP Host", value: ft.is_ip_host ? "Yes" : "No", cls: ft.is_ip_host ? "flag-on" : "flag-good" },
      { label: "URL Shortener", value: ft.is_shortener ? "Yes" : "No", cls: ft.is_shortener ? "flag-on" : "" },
      { label: "Port", value: ft.port ? String(ft.port) : "Default", cls: ft.port && ft.port !== 80 && ft.port !== 443 ? "flag-on" : "" },
    ];
    $("featuresGrid").innerHTML = featureEntries.map((item) => `
      <div class="feat-item ${item.cls}">
        <span>${escapeHtml(item.label)}</span>
        <strong>${escapeHtml(item.value)}</strong>
      </div>
    `).join("");

    if (scrollToReport) {
      $("resultWorkspace").scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  // ---------- Scan Actions ----------
  async function performSingleScan(rawUrl) {
    hideFormError();
    const url = rawUrl.trim();
    if (!url) {
      showFormError("Please enter a URL or domain name to analyze.");
      return;
    }
    const btn = $("scanSubmitBtn");
    const labelSpan = btn.querySelector("span");
    btn.disabled = true;
    labelSpan.textContent = "Analyzing...";

    try {
      const scan = await apiFetch("/api/scan", {
        method: "POST",
        body: JSON.stringify({ url }),
      });
      $("bulkResultCard").classList.add("hidden");
      renderScanReport(scan, true);
      showToast(`Scan complete — ${scan.risk_level} (${scan.risk_score}/100)`, scan.risk_score >= 45 ? "error" : "success");
      await Promise.all([loadStats(), loadRecentScans()]);
    } catch (err) {
      showFormError(err.message);
    } finally {
      btn.disabled = false;
      labelSpan.textContent = "Analyze URL";
    }
  }

  async function performBulkScan(text) {
    hideFormError();
    const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (!lines.length) {
      showFormError("Please paste at least one URL (one per line).");
      return;
    }
    const btn = $("bulkSubmitBtn");
    const labelSpan = btn.querySelector("span");
    btn.disabled = true;
    labelSpan.textContent = "Scanning...";

    try {
      const data = await apiFetch("/api/scan/bulk", {
        method: "POST",
        body: JSON.stringify({ urls: lines }),
      });
      $("bulkResultMeta").textContent = `${data.scanned} scanned and saved${data.failed ? `, ${data.failed} failed validation` : ""}.`;
      const body = $("bulkResultBody");
      body.innerHTML = (data.results || []).map((r) => {
        const meta = levelMeta(r.risk_level);
        return `
          <tr class="clickable" data-inspect-id="${Number(r.id)}">
            <td class="url-cell">
              <div class="url-cell-main" title="${escapeHtml(r.url)}">${escapeHtml(r.url)}</div>
              <div class="url-cell-sub">${escapeHtml(r.domain)}</div>
            </td>
            <td>
              <div class="score-cell" style="color:${meta.color}">
                <span>${Number(r.risk_score)}</span>
                <div class="score-bar"><i style="width:${Number(r.risk_score)}%;background:${meta.color}"></i></div>
              </div>
            </td>
            <td><span class="risk-badge ${meta.badgeCls}">${escapeHtml(r.risk_level)}</span></td>
            <td>${escapeHtml(r.threat_type)}</td>
            <td><button type="button" class="btn btn-ghost btn-sm" data-inspect-id="${Number(r.id)}">Inspect</button></td>
          </tr>
        `;
      }).join("");

      if (data.results && data.results.length) {
        renderScanReport(data.results[0], false);
      }
      $("bulkResultCard").classList.remove("hidden");
      showToast(`Batch complete: ${data.scanned} URLs analyzed`, "success");
      await Promise.all([loadStats(), loadRecentScans()]);
    } catch (err) {
      showFormError(err.message);
    } finally {
      btn.disabled = false;
      labelSpan.textContent = "Scan Batch";
    }
  }

  async function inspectScanById(id) {
    try {
      const scan = await apiFetch(`/api/history/${Number(id)}`);
      switchTab("scanner");
      renderScanReport(scan, true);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function deleteScanById(id) {
    try {
      await apiFetch(`/api/history/${Number(id)}`, { method: "DELETE" });
      showToast("Scan record deleted", "info");
      if (state.activeScan && state.activeScan.id === Number(id)) {
        state.activeScan = null;
        $("resultWorkspace").classList.add("hidden");
      }
      await Promise.all([loadStats(), loadRecentScans(), state.activeTab === "history" ? loadHistory() : Promise.resolve()]);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // ---------- Load Data ----------
  async function loadStats() {
    try {
      const stats = await apiFetch("/api/stats");
      const total = stats.total_scans || 0;
      const threats = (stats.high_count || 0) + (stats.critical_count || 0);
      const safePct = total ? Math.round(((stats.safe_count || 0) / total) * 100) : 0;

      $("kpiTotal").textContent = String(total);
      $("navHistoryCount").textContent = String(total);
      $("kpiSafe").textContent = String(stats.safe_count || 0);
      $("kpiSafePct").textContent = `${safePct}% of scans`;
      $("kpiSuspicious").textContent = String(stats.suspicious_count || 0);
      $("kpiThreats").textContent = String(threats);
      $("kpiCriticalSub").textContent = `${stats.critical_count || 0} critical alert${stats.critical_count === 1 ? "" : "s"}`;
      $("kpiAvgScore").textContent = Number(stats.avg_risk_score || 0).toFixed(1);
      $("kpiHttpsRate").textContent = `${Number(stats.https_rate || 0).toFixed(0)}% HTTPS`;

      renderAnalytics(stats);
    } catch (err) {
      console.error("Failed to load stats:", err);
    }
  }

  async function loadRecentScans() {
    try {
      const data = await apiFetch("/api/history?limit=6&offset=0");
      const body = $("recentScansBody");
      const items = data.items || [];
      if (!items.length) {
        body.innerHTML = '<tr><td colspan="5" class="empty-state">No scans recorded yet. Submit a URL above to begin.</td></tr>';
        return;
      }
      body.innerHTML = items.map((r) => {
        const meta = levelMeta(r.risk_level);
        return `
          <tr class="clickable" data-inspect-id="${Number(r.id)}">
            <td class="url-cell">
              <div class="url-cell-main" title="${escapeHtml(r.url)}">${escapeHtml(r.url)}</div>
              <div class="url-cell-sub">${escapeHtml(r.domain)}</div>
            </td>
            <td>
              <div class="score-cell" style="color:${meta.color}">
                <span>${Number(r.risk_score)}</span>
                <div class="score-bar"><i style="width:${Number(r.risk_score)}%;background:${meta.color}"></i></div>
              </div>
            </td>
            <td><span class="risk-badge ${meta.badgeCls}">${escapeHtml(r.risk_level)}</span></td>
            <td>${escapeHtml(r.threat_type)}</td>
            <td title="${escapeHtml(formatExactTime(r.scanned_at))}">${escapeHtml(formatRelativeTime(r.scanned_at))}</td>
          </tr>
        `;
      }).join("");
    } catch (err) {
      console.error("Failed to load recent scans:", err);
    }
  }

  async function loadHistory() {
    const params = new URLSearchParams({
      limit: String(PAGE_SIZE),
      offset: String(state.historyPage * PAGE_SIZE),
    });
    if (state.historySearch.trim()) params.set("q", state.historySearch.trim());
    if (state.historyLevel && state.historyLevel !== "all") params.set("level", state.historyLevel);

    // Keep export link aligned with active filters.
    const exportParams = new URLSearchParams();
    if (state.historySearch.trim()) exportParams.set("q", state.historySearch.trim());
    if (state.historyLevel && state.historyLevel !== "all") exportParams.set("level", state.historyLevel);
    $("exportCsvBtn").href = `/api/export/csv${exportParams.toString() ? `?${exportParams}` : ""}`;

    try {
      const data = await apiFetch(`/api/history?${params}`);
      state.historyTotal = data.total || 0;
      const items = data.items || [];
      const body = $("historyTableBody");

      if (!items.length) {
        body.innerHTML = '<tr><td colspan="8" class="empty-state"><strong>No matching scan records</strong>Try clearing your search or scanning a new URL.</td></tr>';
      } else {
        body.innerHTML = items.map((r) => {
          const meta = levelMeta(r.risk_level);
          return `
            <tr class="clickable" data-inspect-id="${Number(r.id)}">
              <td class="url-cell">
                <div class="url-cell-main" title="${escapeHtml(r.url)}">${escapeHtml(r.url)}</div>
                <div class="url-cell-sub">${escapeHtml(r.registered_domain || r.domain)}</div>
              </td>
              <td>
                <div class="score-cell" style="color:${meta.color}">
                  <span>${Number(r.risk_score)}</span>
                  <div class="score-bar"><i style="width:${Number(r.risk_score)}%;background:${meta.color}"></i></div>
                </div>
              </td>
              <td><span class="risk-badge ${meta.badgeCls}">${escapeHtml(r.risk_level)}</span></td>
              <td>${escapeHtml(r.threat_type)}</td>
              <td><span class="proto-pill ${r.is_https ? "proto-https" : "proto-http"}">${r.is_https ? "HTTPS" : escapeHtml((r.scheme || "http").toUpperCase())}</span></td>
              <td class="mono">${Number(r.findings_count)}</td>
              <td title="${escapeHtml(formatExactTime(r.scanned_at))}">${escapeHtml(formatRelativeTime(r.scanned_at))}</td>
              <td>
                <div class="row-actions">
                  <button type="button" class="icon-btn" title="View report" aria-label="View report" data-inspect-id="${Number(r.id)}">
                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
                  </button>
                  <button type="button" class="icon-btn" title="Re-scan URL" aria-label="Re-scan URL" data-rescan-url="${escapeHtml(r.url)}">
                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>
                  </button>
                  <button type="button" class="icon-btn danger" title="Delete scan" aria-label="Delete scan" data-delete-id="${Number(r.id)}">
                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/></svg>
                  </button>
                </div>
              </td>
            </tr>
          `;
        }).join("");
      }

      const start = state.historyTotal === 0 ? 0 : state.historyPage * PAGE_SIZE + 1;
      const end = Math.min(state.historyTotal, (state.historyPage + 1) * PAGE_SIZE);
      $("paginationInfo").textContent = `Showing ${start}–${end} of ${state.historyTotal} scan${state.historyTotal === 1 ? "" : "s"}`;
      $("prevPageBtn").disabled = state.historyPage === 0;
      $("nextPageBtn").disabled = end >= state.historyTotal;
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // ---------- Analytics Rendering (Pure SVG / CSS) ----------
  function renderAnalytics(stats) {
    const total = stats.total_scans || 0;
    const colorMap = {
      "Safe": "#10b981",
      "Suspicious": "#f59e0b",
      "High Risk": "#f97316",
      "Critical Threat": "#ef4444",
    };

    // 1. Donut Chart
    const donutContainer = $("donutChartContainer");
    if (!total) {
      donutContainer.innerHTML = '<div class="empty-state">Scan URLs to populate risk distribution.</div>';
    } else {
      const r = 64;
      const circ = 2 * Math.PI * r;
      let offset = 0;
      const arcs = (stats.distribution || []).map((d) => {
        if (!d.count) return "";
        const seg = (d.count / total) * circ;
        const arc = `<circle cx="85" cy="85" r="${r}" fill="none" stroke="${colorMap[d.level]}" stroke-width="22" stroke-dasharray="${seg.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 85 85)"/>`;
        offset += seg;
        return arc;
      }).join("");

      const legend = (stats.distribution || []).map((d) => {
        const pct = Math.round((d.count / total) * 100);
        return `
          <div class="legend-row">
            <div class="legend-left">
              <span class="legend-dot" style="background:${colorMap[d.level]}"></span>
              <span>${escapeHtml(d.level)}</span>
            </div>
            <strong>${Number(d.count)} (${pct}%)</strong>
          </div>`;
      }).join("");

      donutContainer.innerHTML = `
        <svg class="donut-svg" viewBox="0 0 170 170" aria-label="Risk distribution chart">
          <circle cx="85" cy="85" r="${r}" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="22"/>
          ${arcs}
          <text x="85" y="82" text-anchor="middle" fill="#eef2f9" font-size="24" font-weight="700" font-family="ui-monospace, monospace">${total}</text>
          <text x="85" y="100" text-anchor="middle" fill="#6f809c" font-size="11">TOTAL SCANS</text>
        </svg>
        <div class="donut-legend">${legend}</div>`;
    }

    // 2. Threat Types Bar Chart
    const barContainer = $("threatBarContainer");
    const threatTypes = stats.threat_types || [];
    if (!threatTypes.length) {
      barContainer.innerHTML = '<div class="empty-state">No classifications recorded yet.</div>';
    } else {
      const maxCnt = Math.max(...threatTypes.map((t) => t.count), 1);
      barContainer.innerHTML = threatTypes.map((t) => `
        <div class="bar-row">
          <div class="bar-label-row">
            <span>${escapeHtml(t.threat_type)}</span>
            <strong>${Number(t.count)}</strong>
          </div>
          <div class="bar-track">
            <div class="bar-fill" style="width:${Math.round((t.count / maxCnt) * 100)}%"></div>
          </div>
        </div>
      `).join("");
    }

    // 3. Recent Risk Score Trend
    const trendContainer = $("trendChartContainer");
    const trend = stats.recent_trend || [];
    if (!trend.length) {
      trendContainer.innerHTML = '<div class="empty-state" style="width:100%">Scan URLs to track risk scores over time.</div>';
    } else {
      trendContainer.innerHTML = trend.map((item) => {
        const meta = levelMeta(item.risk_level);
        const pct = Math.max(6, Math.min(100, Number(item.risk_score) || 0));
        return `
          <div class="trend-bar-col" data-inspect-id="${Number(item.id)}" title="${escapeHtml(item.domain)} — ${Number(item.risk_score)}/100 (${escapeHtml(item.risk_level)})">
            <span class="trend-score" style="color:${meta.color}">${Number(item.risk_score)}</span>
            <div class="trend-bar-area">
              <div class="trend-bar-stick" style="height:${pct}%;background:${meta.color}"></div>
            </div>
            <span class="trend-domain">${escapeHtml(item.domain)}</span>
          </div>`;
      }).join("");
    }

    // 4. Most Flagged Domains
    const flaggedContainer = $("flaggedDomainsContainer");
    const domains = stats.top_flagged_domains || [];
    if (!domains.length) {
      flaggedContainer.innerHTML = '<div class="empty-state">No suspicious or malicious domains flagged yet.</div>';
    } else {
      flaggedContainer.innerHTML = `<div class="flagged-list">${domains.map((d) => {
        const meta = levelMeta(d.risk_level);
        return `
          <div class="flagged-item">
            <div style="min-width:0">
              <div class="flagged-domain">${escapeHtml(d.domain)}</div>
              <div class="flagged-sub">Scanned ${Number(d.count)} time${d.count === 1 ? "" : "s"} • Peak ${Number(d.max_score)}/100</div>
            </div>
            <span class="risk-badge ${meta.badgeCls}">${Number(d.max_score)}</span>
          </div>`;
      }).join("")}</div>`;
    }
  }

  // ---------- Event Binding ----------
  function bindEvents() {
    $("brandHome").addEventListener("click", () => switchTab("scanner"));
    $("brandHome").addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        switchTab("scanner");
      }
    });

    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("modeSingle").addEventListener("click", () => setScanMode("single"));
    $("modeBulk").addEventListener("click", () => setScanMode("bulk"));

    const urlInput = $("urlInput");
    const clearBtn = $("clearInputBtn");
    urlInput.addEventListener("input", () => {
      clearBtn.classList.toggle("hidden", !urlInput.value);
      hideFormError();
    });
    clearBtn.addEventListener("click", () => {
      urlInput.value = "";
      clearBtn.classList.add("hidden");
      urlInput.focus();
    });

    $("singleScanForm").addEventListener("submit", (e) => {
      e.preventDefault();
      performSingleScan(urlInput.value);
    });

    $("bulkUrlInput").addEventListener("input", (e) => {
      const count = e.target.value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).length;
      $("bulkLineCount").textContent = `${count} URL${count === 1 ? "" : "s"} entered (max 25)`;
      hideFormError();
    });

    $("bulkScanForm").addEventListener("submit", (e) => {
      e.preventDefault();
      performBulkScan($("bulkUrlInput").value);
    });

    $("closeBulkBtn").addEventListener("click", () => $("bulkResultCard").classList.add("hidden"));

    document.querySelectorAll(".sample-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        setScanMode("single");
        urlInput.value = chip.dataset.sample;
        clearBtn.classList.remove("hidden");
        performSingleScan(chip.dataset.sample);
      });
    });

    $("viewAllHistoryBtn").addEventListener("click", () => switchTab("history"));

    $("copyReportBtn").addEventListener("click", async () => {
      if (!state.activeScan) return;
      const s = state.activeScan;
      const lines = [
        "PhishGuard Threat Report",
        `URL: ${s.url}`,
        `Risk Score: ${s.risk_score}/100 (${s.risk_level})`,
        `Threat Type: ${s.threat_type}`,
        `Registered Domain: ${s.registered_domain || s.domain}`,
        `HTTPS: ${s.is_https ? "Yes" : "No"}`,
        `Findings (${s.findings.length}):`,
        ...s.findings.map((f) => `- [${f.severity.toUpperCase()}] ${f.title}: ${f.explanation}`),
      ];
      try {
        await navigator.clipboard.writeText(lines.join("\n"));
        showToast("Threat report copied to clipboard", "success");
      } catch {
        showToast("Clipboard unavailable in this browser context", "error");
      }
    });

    $("deleteActiveScanBtn").addEventListener("click", () => {
      if (!state.activeScan) return;
      const id = state.activeScan.id;
      openConfirm("Delete Scan Record", "Remove this scan report from your SQLite history?", () => deleteScanById(id));
    });

    // History search & filter
    let searchTimer = null;
    $("historySearch").addEventListener("input", (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.historySearch = e.target.value;
        state.historyPage = 0;
        loadHistory();
      }, 220);
    });

    document.querySelectorAll(".filter-pills .pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        document.querySelectorAll(".filter-pills .pill").forEach((p) => p.classList.remove("active"));
        pill.classList.add("active");
        state.historyLevel = pill.dataset.level;
        state.historyPage = 0;
        loadHistory();
      });
    });

    $("prevPageBtn").addEventListener("click", () => {
      if (state.historyPage > 0) {
        state.historyPage -= 1;
        loadHistory();
      }
    });
    $("nextPageBtn").addEventListener("click", () => {
      if ((state.historyPage + 1) * PAGE_SIZE < state.historyTotal) {
        state.historyPage += 1;
        loadHistory();
      }
    });

    $("clearHistoryBtn").addEventListener("click", () => {
      openConfirm(
        "Clear All Scan History",
        "This permanently deletes every saved scan record from the SQLite database. This cannot be undone.",
        async () => {
          try {
            await apiFetch("/api/history", { method: "DELETE" });
            state.activeScan = null;
            state.historyPage = 0;
            $("resultWorkspace").classList.add("hidden");
            showToast("All scan history cleared", "info");
            await Promise.all([loadStats(), loadRecentScans(), loadHistory()]);
          } catch (err) {
            showToast(err.message, "error");
          }
        }
      );
    });

    // Confirm modal actions
    $("confirmCancelBtn").addEventListener("click", closeConfirm);
    $("confirmModal").addEventListener("click", (e) => {
      if (e.target === $("confirmModal")) closeConfirm();
    });
    $("confirmOkBtn").addEventListener("click", async () => {
      const cb = state.confirmCallback;
      closeConfirm();
      if (cb) await cb();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !$("confirmModal").classList.contains("hidden")) closeConfirm();
    });

    // Delegated clicks for inspect / rescan / delete across tables & trend chart
    document.body.addEventListener("click", (e) => {
      const delBtn = e.target.closest("[data-delete-id]");
      if (delBtn) {
        e.stopPropagation();
        const id = Number(delBtn.dataset.deleteId);
        openConfirm("Delete Scan Record", "Remove this URL scan from SQLite history?", () => deleteScanById(id));
        return;
      }

      const rescanBtn = e.target.closest("[data-rescan-url]");
      if (rescanBtn) {
        e.stopPropagation();
        const targetUrl = rescanBtn.dataset.rescanUrl;
        switchTab("scanner");
        setScanMode("single");
        urlInput.value = targetUrl;
        clearBtn.classList.remove("hidden");
        performSingleScan(targetUrl);
        return;
      }

      const inspectEl = e.target.closest("[data-inspect-id]");
      if (inspectEl) {
        inspectScanById(Number(inspectEl.dataset.inspectId));
      }
    });
  }

  // ---------- Bootstrap ----------
  async function init() {
    bindEvents();
    await Promise.all([loadStats(), loadRecentScans()]);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
