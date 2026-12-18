/* Website Security Scanner dashboard.
 * Talks to the real FastAPI backend. Every value from the API is inserted with textContent
 * (never innerHTML), because header values and paths come from the scanned website and
 * must be treated as untrusted. No sample data exists in this file. */
(function () {
  "use strict";

  const SCAN_ID_RE = /^[0-9a-f]{32}$/;
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
  const SEV_COLOR = { critical: "#ff3d6e", high: "#ef5a5a", medium: "#e8a23a", low: "#4d8dff", info: "#5f6b85" };
  const DIAL_CIRC = 2 * Math.PI * 52;
  const $ = (id) => document.getElementById(id);

  const state = { current: null, activeTab: "findings", charts: [], polling: null, selected: new Set() };

  /* ---------------------------------------------------------------- DOM helpers */
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = v;
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, v === true ? "" : String(v));
      }
    }
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }
  const clear = (n) => { while (n.firstChild) n.removeChild(n.firstChild); };
  const show = (n, on) => { n.hidden = !on; };
  const sevBadge = (s) => el("span", { class: "badge-sev sev-" + s, text: SEV_LABEL[s] || s });
  const stBadge = (status, label) => el("span", { class: "badge-st st-" + status, text: label || status.replace(/_/g, " ") });
  const val = (v) => (v === null || v === undefined || v === "" ? "–" : String(v));

  function fmtDate(iso) {
    if (!iso) return "–";
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString();
  }
  function ratingColor(score) {
    if (score >= 90) return "#3fb68b";
    if (score >= 75) return "#4d8dff";
    if (score >= 50) return "#e8a23a";
    return "#ef5a5a";
  }

  /* ---------------------------------------------------------------- API layer */
  class ApiError extends Error {
    constructor(message, status) { super(message); this.status = status; }
  }

  function detailToText(detail) {
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return detail.map((d) => (d && d.msg) ? d.msg : JSON.stringify(d)).join("\n");
    return "Unexpected error response.";
  }

  async function api(path, options) {
    let resp;
    try {
      resp = await fetch(path, options);
    } catch (err) {
      throw new ApiError("Could not reach the scanner backend. Is the server running?", 0);
    }
    let data = null;
    const ctype = resp.headers.get("content-type") || "";
    if (ctype.includes("application/json")) {
      try { data = await resp.json(); } catch (e) { data = null; }
    }
    if (!resp.ok) {
      let msg = data ? detailToText(data.detail) : "HTTP " + resp.status;
      if (resp.status === 429) {
        const wait = resp.headers.get("retry-after");
        msg += wait ? " (retry in about " + wait + " s)" : "";
      }
      throw new ApiError(msg, resp.status);
    }
    if (data === null) throw new ApiError("The backend returned a response that is not valid JSON.", resp.status);
    return data;
  }

  function validateStartResponse(d) {
    if (!d || typeof d.scan_id !== "string" || !SCAN_ID_RE.test(d.scan_id)) throw new ApiError("The backend returned an invalid scan id.", 0);
    return d.scan_id;
  }
  function validateStatus(d) {
    if (!d || !["running", "completed", "failed"].includes(d.status)) throw new ApiError("The backend returned an unknown scan status.", 0);
    if (d.status === "completed") validateResult(d.result);
    return d;
  }
  function validateResult(r) {
    const ok = r && r.score && typeof r.score.score === "number" && Array.isArray(r.findings) && r.modules && r.target && r.score.severity_counts;
    if (!ok) throw new ApiError("The backend reported the scan as completed but the result is incomplete, so it is not shown.", 0);
    return r;
  }

  /* ---------------------------------------------------------------- views / tabs */
  function switchView(name) {
    document.querySelectorAll(".navbtn").forEach((b) => b.classList.toggle("is-active", b.dataset.view === name));
    show($("view-scan"), name === "scan");
    show($("view-history"), name === "history");
    if (name === "history") loadHistory();
  }
  function switchTab(name) {
    state.activeTab = name;
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("is-active", t.dataset.tab === name));
    renderTab();
  }

  /* ---------------------------------------------------------------- scan flow */
  function setFormError(msg) {
    const box = $("form-error");
    box.textContent = msg || "";
    show(box, !!msg);
  }
  function setProgress(pct, msg, cls) {
    const fill = $("progress-fill");
    fill.style.width = pct + "%";
    fill.className = "progress-fill" + (cls ? " " + cls : "");
    $("progress-track").setAttribute("aria-valuenow", String(pct));
    $("progress-pct").textContent = pct + "%";
    if (msg) $("progress-msg").textContent = msg;
  }

  async function submitScan(ev) {
    ev.preventDefault();
    setFormError("");
    const url = $("url").value.trim();
    if (!url) return setFormError("Enter the website URL to scan.");
    if (!$("authorized").checked) return setFormError("Confirm that you own the website or have explicit permission to test it.");

    stopPolling();
    $("scan-btn").disabled = true;
    show($("score-panel"), false);
    show($("results"), false);
    show($("empty-state"), true);
    show($("progress-panel"), true);
    setProgress(0, "Submitting scan…");
    try {
      const started = await api("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url, authorized: true }),
      });
      const scanId = validateStartResponse(started);
      pollScan(scanId, 0);
    } catch (err) {
      show($("progress-panel"), false);
      $("scan-btn").disabled = false;
      setFormError(err.message);
    }
  }

  function stopPolling() {
    if (state.polling) { clearTimeout(state.polling); state.polling = null; }
  }

  function pollScan(scanId, errorStreak) {
    state.polling = setTimeout(async () => {
      try {
        const d = validateStatus(await api("/api/scan/" + scanId));
        if (d.status === "running") {
          setProgress(d.progress || 0, d.progress_message || "Scanning…");
          return pollScan(scanId, 0);
        }
        $("scan-btn").disabled = false;
        if (d.status === "failed") {
          setProgress(100, "Scan failed", "failed");
          setFormError("Scan failed: " + (d.error || "unknown error"));
          return;
        }
        setProgress(100, "Completed", "done");
        showResult(d.result, scanId);
        setTimeout(() => show($("progress-panel"), false), 800);
      } catch (err) {
        if (errorStreak < 3 && (err.status === 0 || err.status >= 500)) return pollScan(scanId, errorStreak + 1);
        $("scan-btn").disabled = false;
        setProgress(100, "Error", "failed");
        setFormError("Could not read scan status: " + err.message);
      }
    }, 1200);
  }

  /* ---------------------------------------------------------------- results */
  function showResult(result, scanId) {
    state.current = { result: result, scanId: scanId };
    state.activeTab = "findings";
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("is-active", t.dataset.tab === "findings"));
    renderSummary();
    show($("empty-state"), false);
    show($("results"), true);
    renderTab();
  }

  function renderSummary() {
    const { result, scanId } = state.current;
    const sc = result.score;
    show($("score-panel"), true);
    const color = ratingColor(sc.score);
    const fg = $("dial-fg");
    fg.style.stroke = color;
    fg.style.strokeDasharray = String(DIAL_CIRC);
    fg.style.strokeDashoffset = String(DIAL_CIRC);
    requestAnimationFrame(() => { fg.style.strokeDashoffset = String(DIAL_CIRC * (1 - sc.score / 100)); });
    $("dial-num").textContent = String(sc.score);
    const rating = $("rating");
    rating.textContent = sc.rating;
    rating.style.color = color;
    $("risk").textContent = "Risk level: " + sc.risk_level;
    $("scan-target").textContent = result.target.host + " · " + fmtDate(result.started_at);

    const counts = $("counts");
    clear(counts);
    const rows = [
      ["Total findings", sc.total_findings], ["Critical", sc.severity_counts.critical], ["High", sc.severity_counts.high],
      ["Medium", sc.severity_counts.medium], ["Low", sc.severity_counts.low], ["Informational", sc.severity_counts.info],
      ["Passed checks", sc.passed_checks], ["Failed checks", sc.failed_checks], ["Not tested", sc.not_tested_checks], ["Info checks", sc.informational_checks],
    ];
    rows.forEach(([k, v]) => counts.append(el("div", null, el("dt", { text: k }), el("dd", { text: String(v) }))));

    drawCharts(sc);

    const ex = $("exports");
    clear(ex);
    ex.append(el("a", { href: "/api/report/" + scanId + "?format=pdf", text: "Download PDF" }),
              el("a", { href: "/api/report/" + scanId + "?format=json", text: "Download JSON" }));
    $("score-note").textContent = sc.disclaimer;

    const warn = $("coverage-warning");
    if (sc.not_tested_checks > 0) {
      warn.textContent = sc.not_tested_checks + " of " + sc.total_checks + " checks could not be tested and are not included in the score. See the tabs for the reason.";
      show(warn, true);
    } else show(warn, false);
  }

  function drawCharts(sc) {
    state.charts.forEach((c) => c.destroy());
    state.charts = [];
    if (typeof Chart === "undefined") return;      // CDN blocked: the numbers are still shown in the list
    Chart.defaults.color = "#8896b1";
    Chart.defaults.font.family = "ui-sans-serif, system-ui, sans-serif";
    const sev = SEVERITIES.map((s) => sc.severity_counts[s]);
    state.charts.push(new Chart($("chart-sev"), {
      type: "doughnut",
      data: { labels: SEVERITIES.map((s) => SEV_LABEL[s]), datasets: [{ data: sev, backgroundColor: SEVERITIES.map((s) => SEV_COLOR[s]), borderColor: "#111a2e", borderWidth: 2 }] },
      options: { maintainAspectRatio: false, cutout: "62%", plugins: { legend: { position: "right", labels: { boxWidth: 10, font: { size: 10 } } }, title: { display: true, text: "Findings", color: "#d6deec" } } },
    }));
    state.charts.push(new Chart($("chart-checks"), {
      type: "bar",
      data: { labels: ["Passed", "Failed", "Not tested", "Info"], datasets: [{ data: [sc.passed_checks, sc.failed_checks, sc.not_tested_checks, sc.informational_checks], backgroundColor: ["#3fb68b", "#ef5a5a", "#5f6b85", "#4d8dff"] }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: false }, title: { display: true, text: "Checks", color: "#d6deec" } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: "#1c2944" } }, x: { grid: { display: false } } } },
    }));
  }

  function renderTab() {
    const pane = $("tabpane");
    clear(pane);
    if (!state.current) return;
    const r = state.current.result;
    const fn = { findings: tabFindings, headers: tabHeaders, tls: tabTls, paths: tabPaths, cookies: tabCookies, server: tabServer, mixed: tabMixed, method: tabMethod }[state.activeTab];
    pane.append(fn(r));
  }

  /* ---- findings ---- */
  function tabFindings(r) {
    const wrap = el("div");
    if (!r.findings.length) {
      wrap.append(el("p", { class: "lead", text: "No findings were produced by the checks that were performed. That does not prove the site is secure: see “Method & limits”." }));
      return wrap;
    }
    wrap.append(el("p", { class: "lead", text: "Sorted by severity. Open a finding for the technical explanation, why it matters and how to fix it." }));
    r.findings.forEach((f) => {
      const body = el("div", { class: "finding-body" },
        el("h4", { text: "Technical explanation" }), el("p", { text: f.description }),
        el("h4", { text: "Why it matters" }), el("p", { text: f.why_it_matters }),
        el("h4", { text: "How to fix it" }), el("p", { text: f.remediation }),
        f.example ? [el("h4", { text: "Example configuration" }), el("pre", { class: "example", text: f.example })] : null,
        el("h4", { text: "Evidence (from the scan)" }), el("pre", { class: "example", text: JSON.stringify(f.evidence, null, 2) }));
      wrap.append(el("details", { class: "finding sev-" + f.severity }, el("summary", null, sevBadge(f.severity), el("span", { class: "finding-title", text: f.title })), body));
    });
    return wrap;
  }

  /* ---- headers ---- */
  function tabHeaders(r) {
    const m = r.modules.headers;
    const wrap = el("div");
    if (!m.data || !m.data.headers || !m.data.headers.length) {
      wrap.append(el("div", { class: "notice", text: "Not tested. " + (m.reason || "") }));
      return wrap;
    }
    wrap.append(el("p", { class: "lead", text: "Analysed from the real response (" + m.data.scanned_over.toUpperCase() + "). Values are shown exactly as the server returned them." }));
    const tbody = el("tbody");
    m.data.headers.forEach((h) => {
      tbody.append(el("tr", null,
        el("td", { text: h.name }),
        el("td", { class: "val", text: h.value === null ? "(not set)" : h.value }),
        el("td", null, stBadge(h.status)),
        el("td", null, sevBadge(h.severity)),
        el("td", null, el("div", { text: h.explanation }), h.notes && h.notes.length ? el("div", { class: "fine", text: h.notes.join(" ") }) : null,
          el("div", { class: "fine" }, "Recommended: ", el("code", { text: h.recommended })))));
    });
    wrap.append(el("div", { class: "table-wrap" }, el("table", { class: "table data" },
      el("thead", null, el("tr", null, ["Header", "Value returned", "Status", "Severity", "Explanation & recommendation"].map((t) => el("th", { text: t })))), tbody)));
    return wrap;
  }

  /* ---- tls ---- */
  function kv(rows) {
    const box = el("div", { class: "kv" });
    rows.forEach(([k, v]) => box.append(el("div", { class: "k", text: k }), el("div", { class: "v", text: val(v) })));
    return box;
  }
  function tabTls(r) {
    const m = r.modules.tls;
    const d = m.data || {};
    const wrap = el("div");
    if (m.status !== "completed" || d.state === "not_tested") {
      wrap.append(el("div", { class: "notice", text: "Not tested. " + (m.reason || d.note || "") }));
      return wrap;
    }
    const good = d.state === "valid";
    wrap.append(el("p", { class: "lead" }, stBadge(good ? "ok" : "failed", d.state_label)));
    wrap.append(kv([
      ["HTTPS available", d.https_available === null ? "Not tested" : (d.https_available ? "Yes" : "No")],
      ["Certificate verification", d.verified ? "Verified against the system trust store" : "Not verified"],
      ["Protocol negotiated", d.protocol], ["Cipher", d.cipher],
      ["Subject", d.subject], ["Issuer", d.issuer],
      ["Valid from", fmtDate(d.not_before)], ["Valid until", fmtDate(d.not_after)],
      ["Days remaining", d.days_remaining], ["Subject alternative names", (d.san || []).join(", ")],
      ["Verification error", d.verification_error || "none"],
      ["Certificate details source", d.details_source === "unverified_inspection" ? "Read without trusting it, for diagnosis only" : (d.details_source === "verified_handshake" ? "Verified handshake" : null)],
    ]));
    wrap.append(el("p", { class: "fine", text: d.note }));
    return wrap;
  }

  /* ---- paths ---- */
  function tabPaths(r) {
    const m = r.modules.paths;
    const d = m.data || {};
    const wrap = el("div");
    if (!d.entries || !d.entries.length) {
      wrap.append(el("div", { class: "notice", text: "Not tested. " + (m.reason || "") }));
      return wrap;
    }
    wrap.append(el("p", { class: "lead", text: d.note }));
    if (d.baseline) wrap.append(el("p", { class: "fine", text: "Baseline for a non-existent path: HTTP " + d.baseline.status_code + (d.baseline.content_type ? " (" + d.baseline.content_type + ")" : "") + ". Used to recognise catch-all pages." }));
    const tbody = el("tbody");
    d.entries.forEach((e) => {
      tbody.append(el("tr", null,
        el("td", { class: "val", text: e.path }),
        el("td", { text: e.status_code === null ? "–" : String(e.status_code) }),
        el("td", null, stBadge(e.outcome === "accessible" ? "misconfigured" : (e.outcome === "not_tested" ? "not_tested" : "info"), e.outcome.replace(/_/g, " "))),
        el("td", { class: "val", text: val(e.content_type) }),
        el("td", { text: e.content_length === null ? "–" : String(e.content_length) }),
        el("td", null, e.severity ? sevBadge(e.severity) : "–"),
        el("td", { text: e.assessment })));
    });
    wrap.append(el("div", { class: "table-wrap" }, el("table", { class: "table data" },
      el("thead", null, el("tr", null, ["Path", "HTTP", "Result", "Content type", "Size (bytes)", "Severity", "Assessment"].map((t) => el("th", { text: t })))), tbody)));
    return wrap;
  }

  /* ---- cookies ---- */
  function tabCookies(r) {
    const m = r.modules.cookies;
    const d = m.data || {};
    const wrap = el("div");
    if (m.status !== "completed") { wrap.append(el("div", { class: "notice", text: "Not tested. " + (m.reason || "") })); return wrap; }
    if (!d.cookies || !d.cookies.length) {
      wrap.append(el("p", { class: "lead", text: "No Set-Cookie headers were returned by the pages fetched in this scan." }));
      return wrap;
    }
    wrap.append(el("p", { class: "lead", text: d.note }));
    const yn = (b) => stBadge(b ? "ok" : "failed", b ? "yes" : "no");
    const tbody = el("tbody");
    d.cookies.forEach((c) => tbody.append(el("tr", null,
      el("td", { class: "val", text: c.name }), el("td", null, yn(c.secure)), el("td", null, yn(c.httponly)),
      el("td", { text: val(c.samesite) }), el("td", { text: c.persistent ? "persistent" : "session" }),
      el("td", { text: c.issues.join(", ") || "–" }))));
    wrap.append(el("div", { class: "table-wrap" }, el("table", { class: "table data" },
      el("thead", null, el("tr", null, ["Cookie", "Secure", "HttpOnly", "SameSite", "Lifetime", "Issues"].map((t) => el("th", { text: t })))), tbody)));
    return wrap;
  }

  /* ---- server & redirects ---- */
  function tabServer(r) {
    const wrap = el("div");
    const disc = r.modules.disclosure || {};
    wrap.append(el("h3", { class: "section-title", text: "Server information disclosure" }));
    if (disc.status !== "completed") wrap.append(el("div", { class: "notice", text: "Not tested. " + (disc.reason || "") }));
    else {
      const items = (disc.data && disc.data.disclosed) || [];
      wrap.append(el("p", { class: "lead", text: disc.data.note }));
      wrap.append(items.length ? kv(items.map((i) => [i.header, i.value])) : el("p", { class: "fine", text: "No disclosing headers observed." }));
    }
    wrap.append(el("h3", { class: "section-title", text: "Network & DNS" }));
    wrap.append(kv([["Resolved addresses", (r.target.resolved_ips || []).join(", ")], ["Main response", r.target.main_response ? "HTTP " + r.target.main_response.status + " " + r.target.main_response.reason : "Not available"],
      ["Scanned URL", r.target.scanned_url], ["Final URL", r.target.final_url]]));
    const red = r.modules.redirects || {};
    const d = red.data || {};
    wrap.append(el("h3", { class: "section-title", text: "Redirect analysis" }));
    if (red.status !== "completed") wrap.append(el("div", { class: "notice", text: "Not tested. " + (red.reason || "") }));
    else {
      wrap.append(kv([["HTTP probe URL", d.probe_url], ["Outcome", val(d.state).replace(/_/g, " ")], ["Redirects to HTTPS", d.redirects_to_https === null ? "Not determined" : (d.redirects_to_https ? "Yes" : "No")]]));
      const chain = (d.chain || []).concat((d.main_request_chain || []).map((h) => Object.assign({ from: h.from, to: h.to, status: h.status }, {})));
      if (chain.length) {
        const tbody = el("tbody");
        chain.forEach((h) => tbody.append(el("tr", null, el("td", { text: String(h.status) }), el("td", { class: "val", text: h.from }), el("td", { class: "val", text: h.to }))));
        wrap.append(el("div", { class: "table-wrap" }, el("table", { class: "table data" }, el("thead", null, el("tr", null, ["Status", "From", "To"].map((t) => el("th", { text: t })))), tbody)));
      }
    }
    return wrap;
  }

  /* ---- mixed content ---- */
  function tabMixed(r) {
    const m = r.modules.mixed_content || {};
    const d = m.data || {};
    const wrap = el("div");
    if (m.status !== "completed") wrap.append(el("div", { class: "notice", text: "Not tested. " + (m.reason || "") }));
    else {
      const c = d.counts || { active: 0, passive: 0, forms: 0 };
      wrap.append(kv([["Active (scripts, styles, frames)", c.active], ["Passive (images, media)", c.passive], ["Forms posting to http://", c.forms], ["Response truncated", d.truncated ? "Yes (partially analysed)" : "No"]]));
      const items = (d.active || []).concat(d.forms || [], d.passive || []);
      if (items.length) {
        const tbody = el("tbody");
        items.forEach((i) => tbody.append(el("tr", null, el("td", { text: i.tag }), el("td", { text: i.attribute }), el("td", { class: "val", text: i.url }))));
        wrap.append(el("div", { class: "table-wrap" }, el("table", { class: "table data" }, el("thead", null, el("tr", null, ["Tag", "Attribute", "URL (query string removed)"].map((t) => el("th", { text: t })))), tbody)));
      }
    }
    wrap.append(el("h3", { class: "section-title", text: "Limitations of this check" }));
    wrap.append(el("ul", { class: "limits" }, (d.limitations || []).map((l) => el("li", { text: l }))));
    return wrap;
  }

  /* ---- method ---- */
  function tabMethod(r) {
    const sc = r.score;
    const wrap = el("div");
    wrap.append(el("h3", { class: "section-title", text: "How the score is calculated" }));
    wrap.append(el("ul", { class: "limits" }, sc.methodology.map((l) => el("li", { text: l }))));
    wrap.append(el("p", { class: "lead", text: sc.disclaimer }));
    wrap.append(el("h3", { class: "section-title", text: "Points deducted in this scan" }));
    if (sc.deductions.length) {
      const tbody = el("tbody");
      sc.deductions.forEach((d) => tbody.append(el("tr", null, el("td", null, sevBadge(d.severity)), el("td", { text: d.title }), el("td", { text: "−" + d.points }))));
      wrap.append(el("div", { class: "table-wrap" }, el("table", { class: "table data" }, el("thead", null, el("tr", null, ["Severity", "Finding", "Points"].map((t) => el("th", { text: t })))), tbody)));
    } else wrap.append(el("p", { class: "fine", text: "No points were deducted." }));
    wrap.append(el("h3", { class: "section-title", text: "Scan limitations" }));
    wrap.append(el("ul", { class: "limits" }, r.limitations.map((l) => el("li", { text: l }))));
    wrap.append(el("h3", { class: "section-title", text: "All checks" }));
    const tbody = el("tbody");
    r.checks.forEach((c) => tbody.append(el("tr", null, el("td", { text: c.category }), el("td", { text: c.name }), el("td", null, stBadge(c.status)), el("td", { text: c.detail }))));
    wrap.append(el("div", { class: "table-wrap" }, el("table", { class: "table data" }, el("thead", null, el("tr", null, ["Category", "Check", "Result", "Detail"].map((t) => el("th", { text: t })))), tbody)));
    return wrap;
  }

  /* ---------------------------------------------------------------- history & compare */
  async function loadHistory() {
    const err = $("history-error");
    show(err, false);
    state.selected.clear();
    updateCompareButton();
    clear($("compare-out"));
    try {
      const d = await api("/api/history?limit=100");
      if (!d || !Array.isArray(d.scans)) throw new ApiError("The backend returned an invalid history response.", 0);
      renderHistory(d.scans);
    } catch (e) {
      err.textContent = e.message;
      show(err, true);
    }
  }

  function renderHistory(scans) {
    const body = $("history-body");
    clear(body);
    show($("history-empty"), scans.length === 0);
    scans.forEach((s) => {
      const done = s.status === "completed";
      const check = el("input", { type: "checkbox", class: "form-check-input", "aria-label": "Select for comparison", disabled: !done });
      check.addEventListener("change", () => {
        if (check.checked) state.selected.add(s.scan_id); else state.selected.delete(s.scan_id);
        updateCompareButton();
      });
      const view = el("button", { type: "button", class: "btn btn-sm ghost", text: "View", disabled: !done });
      view.addEventListener("click", () => openStored(s.scan_id));
      body.append(el("tr", null,
        el("td", null, check),
        el("td", { class: "val", text: s.target_url }),
        el("td", { text: fmtDate(s.created_at) }),
        el("td", null, done ? el("span", { class: "score-chip", text: s.score + " · " + s.rating }) : "–"),
        el("td", { text: done ? s.total_findings + " (C" + s.critical + " H" + s.high + " M" + s.medium + " L" + s.low + ")" : "–" }),
        el("td", null, stBadge(s.status === "completed" ? "ok" : (s.status === "failed" ? "failed" : "info"), s.status), s.error ? el("div", { class: "fine", text: s.error }) : null),
        el("td", null, view)));
    });
  }

  function updateCompareButton() {
    const btn = $("compare-btn");
    btn.disabled = state.selected.size !== 2;
  }

  async function openStored(scanId) {
    try {
      const d = validateStatus(await api("/api/scan/" + scanId));
      if (d.status !== "completed") throw new ApiError("This scan has no stored result.", 0);
      switchView("scan");
      show($("progress-panel"), false);
      showResult(d.result, scanId);
    } catch (e) {
      const err = $("history-error");
      err.textContent = e.message;
      show(err, true);
    }
  }

  async function runCompare() {
    const [a, b] = Array.from(state.selected);
    const out = $("compare-out");
    clear(out);
    try {
      const d = await api("/api/compare?a=" + a + "&b=" + b);
      const older = d.a.created_at <= d.b.created_at ? d.a : d.b;
      const newer = older === d.a ? d.b : d.a;
      const delta = older === d.a ? d.score_delta : -d.score_delta;
      const list = (title, items) => el("div", null, el("h4", { class: "section-title", text: title + " (" + items.length + ")" }),
        items.length ? el("ul", { class: "limits" }, items.map((i) => el("li", null, sevBadge(i.severity), " ", i.title))) : el("p", { class: "fine", text: "None" }));
      out.append(el("div", { class: "compare-box" },
        el("h3", { class: "section-title", text: "Comparison" }),
        el("p", { class: "lead" }, "Older: " + older.target_url + " (" + fmtDate(older.created_at) + ", score " + older.score + ")  →  newer: " + newer.target_url + " (" + fmtDate(newer.created_at) + ", score " + newer.score + "). ",
          el("strong", { class: delta >= 0 ? "delta-up" : "delta-down", text: "Score change: " + (delta > 0 ? "+" : "") + delta })),
        list("Resolved since the older scan", older === d.a ? d.resolved : d.new),
        list("New since the older scan", older === d.a ? d.new : d.resolved),
        list("Present in both", d.unchanged)));
    } catch (e) {
      out.append(el("div", { class: "alert-inline", text: e.message }));
    }
  }

  /* ---------------------------------------------------------------- init */
  document.addEventListener("DOMContentLoaded", () => {
    $("scan-form").addEventListener("submit", submitScan);
    document.querySelectorAll(".navbtn").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => switchTab(t.dataset.tab)));
    $("refresh-btn").addEventListener("click", loadHistory);
    $("compare-btn").addEventListener("click", runCompare);
    api("/api/health").catch((e) => setFormError(e.message));
  });
})();
