(function () {
  "use strict";

  const root = window.IDS_DASHBOARD_DATA || {};
  const $ = (selector) => document.querySelector(selector);
  const esc = (value) => String(value == null ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const num = (value) => Number(value || 0).toLocaleString("en-US");
  const pct = (value, total) => total ? (Number(value) / Number(total) * 100).toFixed(1) + "%" : "0.0%";
  const typeLabel = (value) => String(value || "unknown")
    .replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase())
    .replace("R2l", "R2L").replace("U2r", "U2R").replace("C2", "C2");

  if (!root.sources && !root.meta) {
    document.body.innerHTML = '<div style="padding:40px;color:#fff;font-family:sans-serif">' +
      '<h1>Dashboard data missing</h1><p>Run <code>python scripts/build_dashboard_data.py</code> first.</p></div>';
    return;
  }

  const COLORS = {
    cyan: "#35d6f5", blue: "#5b8cff", violet: "#9b7bff",
    red: "#ff5d73", amber: "#ffb547", green: "#43e0a1",
    muted: "#93a5c0", grid: "rgba(148,174,214,.12)"
  };
  const COLORS_CYCLE = [COLORS.cyan, COLORS.blue, COLORS.violet, COLORS.red, COLORS.amber, COLORS.green, "#7791b8"];

  let activeSource = root.activeSource || "sample";
  let payload = root.sources ? (root.sources[activeSource] || root.sources.sample) : root;
  let backend = false;
  const expectsBackend = location.port === "8765" || new URLSearchParams(location.search).has("backend");
  let status = { sniffing: { running: false }, blockRules: [], sources: {} };
  let charts = [];
  let toastTimer = null;
  let interfaceLoaded = false;
  let sourceRequest = 0;

  if (typeof Chart !== "undefined") {
    Chart.defaults.color = COLORS.muted;
    Chart.defaults.font.family = "Inter, system-ui, sans-serif";
    Chart.defaults.font.size = 11;
    Chart.defaults.plugins.legend.labels.usePointStyle = true;
    Chart.defaults.plugins.legend.labels.boxWidth = 8;
    Chart.defaults.plugins.tooltip.backgroundColor = "rgba(9,17,30,.95)";
    Chart.defaults.plugins.tooltip.borderColor = "rgba(148,174,214,.25)";
    Chart.defaults.plugins.tooltip.borderWidth = 1;
    Chart.defaults.plugins.tooltip.padding = 10;
  }

  function toast(message, error) {
    const box = $("#toast");
    box.textContent = message;
    box.className = "toast show" + (error ? " error" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { box.className = "toast"; }, 4200);
  }

  async function api(path, options) {
    const response = await fetch(path, Object.assign({ cache: "no-store" }, options || {}));
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`);
    return body;
  }

  function post(path, body) {
    return api(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {})
    });
  }

  function formatDate(raw) {
    if (!raw || raw === "—") return "—";
    const d = new Date(raw);
    if (isNaN(d)) return String(raw);
    return d.toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }) + " UTC";
  }

  function meta() { return payload.meta || {}; }
  function chartsData() { return payload.charts || {}; }
  function metrics() { return payload.metrics || {}; }
  function alerts() { return payload.alerts || []; }
  function flows() { return payload.flows || []; }

  function renderMeta() {
    const m = meta();
    $("#meta-generated").textContent = formatDate(m.generatedAt);
    $("#meta-dataset").textContent =
      (m.sourceDescription || "Network traffic dataset") +
      (m.triageMode ? ` · ${m.triageMode.replace(/_/g, " ")}` : "");
    $("#meta-threshold").textContent = String(m.threshold ? Number(m.threshold).toFixed(4) : "0.75");
    $("#meta-source").textContent = `${m.sourceLabel || activeSource} · ${num(m.flowsAvailable || m.totalFlows)} flows`;
    const sniff = status.sniffing || {};
    $("#meta-sniffer").textContent = sniff.running
      ? `Capturing · ${num(sniff.packets_seen)} packets · ${num(sniff.flows)} flows`
      : (sniff.error ? "Error: " + sniff.error.slice(0, 60) : "Idle");
    $("#repo-link").href = m.repoUrl || "https://github.com/rahulbscys015/ai-ids-cyber-law-mapping";
    $("#profile-link").href = m.profileUrl || "https://github.com/rahulbscys015";
    $("#disclaimer").textContent = m.disclaimer || "Indicative technical triage only. Not legal advice.";
    $("#alerts-caption").textContent = m.triageMode === "relative_live"
      ? `Showing ${alerts().length} relative-triage alerts from ${num(m.flaggedFlows)} flagged flows`
      : `Showing ${alerts().length} reported alerts from ${num(m.flaggedFlows)} flagged flows`;
    $("#traffic-caption").textContent =
      `${num(m.flowsInTable || flows().length)} flows in view · ${num(m.blockedFlows)} matched by block rules · protocol, endpoint and length shown`;
    $("#performance-caption").textContent = m.groundTruth === false
      ? "Reference-model metrics · live traffic has no ground truth"
      : "Held-out stratified evaluation";
    $("#confusion-caption").textContent = `${num(metrics().test_rows || m.totalFlows)} held-out flows`;
  }

  function renderKpis() {
    const severity = chartsData().severity || { values: [0, 0, 0] };
    const high = Number(severity.values[0] || 0) + Number(severity.values[1] || 0);
    const m = meta();
    const values = [
      { label: "Total flows analysed", value: num(m.totalFlows), note: `${num(m.flowsAvailable || m.totalFlows)} rows in source · ${m.sourceLabel || activeSource}`, color: COLORS.blue, icon: "≋" },
      { label: "Flagged anomalies", value: num(m.flaggedFlows), note: `${pct(m.flaggedFlows, m.totalFlows)} of all traffic`, color: COLORS.red, icon: "!" },
      { label: "High + critical", value: num(high), note: `${pct(high, m.flaggedFlows)} of flagged flows`, color: COLORS.amber, icon: "▲" },
      { label: "Model F1 score", value: Number(metrics().f1 || 0).toFixed(4), note: `precision ${Number(metrics().precision || 0).toFixed(4)} · recall ${Number(metrics().recall || 0).toFixed(4)}`, color: COLORS.green, icon: "◎" },
      { label: "Blocked / rules", value: `${num(m.blockedFlows)} / ${(status.blockRules || []).length}`, note: "Local capture matches + configured rules", color: COLORS.violet, icon: "⛔" }
    ];
    $("#kpis").innerHTML = values.map((item) => `
      <div class="kpi" style="--accent:${item.color}">
        <span class="kpi-icon" style="color:${item.color}">${item.icon}</span>
        <div class="kpi-label">${esc(item.label)}</div>
        <div class="kpi-value" style="color:${item.color}">${esc(item.value)}</div>
        <div class="kpi-note">${esc(item.note)}</div>
      </div>`).join("");
  }

  function makeChart(id, config) {
    const canvas = document.getElementById(id);
    if (!canvas || typeof Chart === "undefined") return;
    charts.push(new Chart(canvas, config));
  }

  function renderCharts() {
    charts.forEach((chart) => chart.destroy());
    charts = [];
    const c = chartsData();
    const gridX = { grid: { color: COLORS.grid, drawBorder: false } };
    const traffic = c.traffic || { labels: [], attacks: [], normal: [] };

    makeChart("trafficChart", {
      type: "bar",
      data: {
        labels: traffic.labels,
        datasets: [
          { label: "Normal flows", data: traffic.normal, backgroundColor: "rgba(91,140,255,.65)", borderColor: COLORS.blue, borderWidth: 1, stack: "flows" },
          { label: "Attack flows", data: traffic.attacks, backgroundColor: "rgba(255,93,115,.85)", borderColor: COLORS.red, borderWidth: 1, stack: "flows" }
        ]
      },
      options: {
        responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
        plugins: { legend: { display: false } },
        scales: {
          x: { ...gridX, stacked: true, ticks: { maxTicksLimit: 12, color: COLORS.muted } },
          y: { ...gridX, stacked: true, beginAtZero: true, ticks: { precision: 0 } }
        }
      }
    });

    const categories = c.categories || { labels: [], values: [] };
    makeChart("categoryChart", {
      type: "doughnut",
      data: { labels: categories.labels, datasets: [{ data: categories.values, backgroundColor: COLORS_CYCLE, borderColor: "#0c1627", borderWidth: 3, hoverOffset: 8 }] },
      options: {
        responsive: true, maintainAspectRatio: false, cutout: "62%",
        plugins: {
          legend: { position: "right", labels: { boxWidth: 9, padding: 10, generateLabels: (chart) => chart.data.labels.map((label, i) => ({
            text: `${label}  ${chart.data.datasets[0].data[i]}`, fillStyle: COLORS_CYCLE[i], strokeStyle: COLORS_CYCLE[i], index: i
          })) } },
          tooltip: { callbacks: { label: (ctx) => `${ctx.label}: ${num(ctx.parsed)} flows` } }
        }
      }
    });

    const severity = c.severity || { labels: [], values: [] };
    makeChart("severityChart", {
      type: "bar",
      data: { labels: severity.labels, datasets: [{ label: "Alerts", data: severity.values, backgroundColor: [COLORS.red, COLORS.amber, COLORS.cyan], borderRadius: 8, barPercentage: .7 }] },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: gridX, y: { ...gridX, beginAtZero: true, ticks: { precision: 0 } } }
      }
    });

    const frameworks = c.frameworks || { labels: [], values: [] };
    makeChart("frameworkChart", {
      type: "bar",
      data: { labels: frameworks.labels, datasets: [{ label: "Mapped alerts", data: frameworks.values, backgroundColor: "rgba(155,123,255,.72)", borderColor: COLORS.violet, borderWidth: 1, borderRadius: 6 }] },
      options: {
        indexAxis: "y", responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: { ...gridX, beginAtZero: true, ticks: { precision: 0 } }, y: { ...gridX, ticks: { font: { size: 10 } } } }
      }
    });

    const m = metrics();
    makeChart("performanceChart", {
      type: "radar",
      data: {
        labels: ["Precision", "Recall", "F1 score", "Accuracy", "Type accuracy"],
        datasets: [{
          label: "Held-out score",
          data: [m.precision, m.recall, m.f1, m.accuracy, m.category_accuracy_on_flagged].map((v) => Number(v || 0)),
          borderColor: COLORS.cyan, backgroundColor: "rgba(53,214,245,.16)", pointBackgroundColor: COLORS.cyan, borderWidth: 2
        }]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { callbacks: { label: (ctx) => `${ctx.label}: ${Number(ctx.parsed.r).toFixed(4)}` } } },
        scales: { r: { min: 0, max: 1, ticks: { stepSize: .25, backdropColor: "transparent", color: COLORS.muted }, grid: { color: COLORS.grid }, angleLines: { color: COLORS.grid }, pointLabels: { color: COLORS.text, font: { size: 10 } } } }
      }
    });

    $("#metrics-row").innerHTML = [
      ["Precision", m.precision], ["Recall", m.recall], ["F1", m.f1],
      ["Accuracy", m.accuracy], ["Type accuracy", m.category_accuracy_on_flagged]
    ].map(([label, value]) => `<span class="metric-chip">${label}<b>${Number(value || 0).toFixed(4)}</b></span>`).join("");

    const protocols = c.protocols || { labels: [], values: [] };
    makeChart("protocolChart", {
      type: "bar",
      data: { labels: protocols.labels, datasets: [{ label: "Flows", data: protocols.values, backgroundColor: "rgba(53,214,245,.7)", borderColor: COLORS.cyan, borderWidth: 1, borderRadius: 6 }] },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: gridX, y: { ...gridX, beginAtZero: true, ticks: { precision: 0 } } }
      }
    });

    const talkers = c.talkers || { labels: [], values: [] };
    makeChart("talkerChart", {
      type: "bar",
      data: { labels: talkers.labels, datasets: [{ label: "Flows", data: talkers.values, backgroundColor: "rgba(91,140,255,.72)", borderColor: COLORS.blue, borderWidth: 1, borderRadius: 6 }] },
      options: {
        indexAxis: "y", responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { x: { ...gridX, beginAtZero: true, ticks: { precision: 0 } }, y: { ...gridX, ticks: { font: { size: 9 } } } }
      }
    });
  }

  function renderConfusion() {
    const confusion = chartsData().confusion || { matrix: [[0, 0], [0, 0]], labels: ["normal", "anomaly"] };
    const matrix = confusion.matrix || [[0, 0], [0, 0]];
    const [[tn, fp], [fn, tp]] = matrix.length === 2 ? matrix : [[0, 0], [0, 0]];
    const labels = confusion.labels || ["normal", "anomaly"];
    $("#confusion").innerHTML = `
      <div class="corner"></div>
      <div class="axis">Predicted ${esc(labels[0])}</div>
      <div class="axis">Predicted ${esc(labels[1])}</div>
      <div class="axis">Actual ${esc(labels[0])}</div>
      <div class="cell hit">${num(tn)}</div>
      <div class="cell miss">${num(fp)}</div>
      <div class="axis">Actual ${esc(labels[1])}</div>
      <div class="cell miss">${num(fn)}</div>
      <div class="cell hit">${num(tp)}</div>`;
  }

  function populateFilters() {
    const fill = (selector, values, labeler) => {
      const select = $(selector);
      const current = select.value;
      select.innerHTML = '<option value="">All</option>';
      [...new Set(values.filter(Boolean))].sort().forEach((value) => {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = labeler ? labeler(value) : value;
        select.appendChild(option);
      });
      select.value = current;
    };
    fill("#severity-filter", alerts().map((a) => a.severity));
    fill("#type-filter", alerts().map((a) => a.attack_type), typeLabel);
    fill("#source-filter", alerts().map((a) => a.detection_source));
    fill("#protocol-filter", flows().map((f) => f.protocol));
    fill("#label-filter", flows().map((f) => f.label));
    fill("#traffic-severity-filter", alerts().map((a) => a.severity));
  }

  function filteredAlerts() {
    const q = $("#search").value.trim().toLowerCase();
    const severity = $("#severity-filter").value;
    const type = $("#type-filter").value;
    const source = $("#source-filter").value;
    return alerts().filter((a) => {
      if (severity && a.severity !== severity) return false;
      if (type && a.attack_type !== type) return false;
      if (source && a.detection_source !== source) return false;
      if (q && !JSON.stringify(a).toLowerCase().includes(q)) return false;
      return true;
    });
  }

  function renderAlertTable() {
    const rows = filteredAlerts();
    $("#visible-count").textContent = `${rows.length} of ${alerts().length} alerts shown`;
    $("#alerts-body").innerHTML = rows.map((a) => {
      const driver = (a.explanations && a.explanations[0] && a.explanations[0].reason) || a.explanation_text || "—";
      return `<tr data-id="${esc(a.alert_id)}">
        <td class="mono">${esc(a.alert_id)}</td>
        <td><span class="badge ${esc(a.severity)}">${esc(a.severity)}</span></td>
        <td>${esc(typeLabel(a.attack_type))}<div class="subcell">${esc(a.attack_description || "")}</div></td>
        <td><span class="badge source">${esc(a.detection_source)}</span></td>
        <td class="mono">${Number(a.anomaly_score).toFixed(4)}</td>
        <td class="mono">${Number(a.classifier_confidence).toFixed(2)}</td>
        <td class="driver" title="${esc(driver)}">${esc(driver)}</td>
        <td>${(a.mitre_techniques || []).map((t) => `<span class="tag">${esc(t)}</span>`).join("")}</td>
        <td class="row-arrow">›</td>
      </tr>`;
    }).join("");
    $("#alerts-body").querySelectorAll("tr").forEach((tr) => {
      tr.addEventListener("click", () => openAlertDrawer(tr.dataset.id));
    });
  }

  function filteredFlows() {
    const q = $("#traffic-search").value.trim().toLowerCase();
    const protocol = $("#protocol-filter").value;
    const label = $("#label-filter").value;
    const severity = $("#traffic-severity-filter").value;
    const blocked = $("#blocked-filter").checked;
    const alertByRow = new Map(alerts().map((a) => [Number(a.row_index), a]));
    return flows().filter((f) => {
      if (protocol && f.protocol !== protocol) return false;
      if (label && f.label !== label) return false;
      if (blocked && !f.blocked) return false;
      const alert = alertByRow.get(Number(f.rowIndex));
      if (severity && (!alert || alert.severity !== severity)) return false;
      if (q && !JSON.stringify(f).toLowerCase().includes(q)) return false;
      return true;
    }).map((f) => ({ ...f, alert: alertByRow.get(Number(f.rowIndex)) || null }));
  }

  function renderTrafficTable() {
    const all = filteredFlows();
    const size = Math.max(parseInt($("#page-size").value || "50", 10), 10);
    const rows = all.slice(0, size);
    $("#traffic-visible-count").textContent = `${rows.length} of ${all.length} matching flows shown`;
    $("#traffic-body").innerHTML = rows.map((f) => `
      <tr data-row="${esc(f.rowIndex)}">
        <td class="mono">${esc(f.no)}</td>
        <td class="mono">${esc(f.timestamp)}</td>
        <td class="mono">${esc(f.src_ip)}:${esc(f.src_port)}</td>
        <td class="mono">${esc(f.dst_ip)}:${esc(f.dst_port)}</td>
        <td><span class="tag protocol">${esc(f.protocol)}</span></td>
        <td class="mono">${num(f.length)}</td>
        <td class="info" title="${esc(f.info)}">${esc(f.info)}</td>
        <td>${esc(f.label)}</td>
        <td>${f.alert ? `<span class="badge ${esc(f.alert.severity)}">${esc(f.alert.severity)}</span>` : '<span class="muted">—</span>'}</td>
        <td>${f.blocked ? '<span class="badge blocked">BLOCKED</span>' : '<span class="muted">—</span>'}</td>
        <td class="row-arrow">›</td>
      </tr>`).join("");
    $("#traffic-body").querySelectorAll("tr").forEach((tr) => {
      tr.addEventListener("click", () => openFlowDrawer(Number(tr.dataset.row)));
    });
  }

  function openDrawer(html) {
    $("#drawer-content").innerHTML = html;
    $("#drawer").classList.add("open");
    $("#drawer").setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    $("#drawer").classList.remove("open");
    $("#drawer").setAttribute("aria-hidden", "true");
  }

  function openFlowDrawer(index) {
    const flow = flows().find((f) => Number(f.rowIndex) === Number(index));
    if (!flow) return;
    const features = flow.features || {};
    const alert = alerts().find((a) => Number(a.row_index) === Number(index));
    const featureRows = Object.keys(features).map((key) => `
      <div class="feature-row"><span>${esc(key)}</span><span>${esc(features[key])}</span></div>`).join("");
    openDrawer(`
      <h3 id="drawer-title">Flow ${esc(flow.no)} · ${esc(flow.protocol)}</h3>
      <div class="drawer-sub">${esc(flow.src_ip)}:${esc(flow.src_port)} → ${esc(flow.dst_ip)}:${esc(flow.dst_port)}</div>
      <div class="drawer-grid">
        <div class="drawer-stat"><span>Service</span><strong>${esc(flow.service)}</strong></div>
        <div class="drawer-stat"><span>Length</span><strong>${num(flow.length)} bytes</strong></div>
        <div class="drawer-stat"><span>Label</span><strong>${esc(flow.label)}</strong></div>
        <div class="drawer-stat"><span>Block state</span><strong>${flow.blocked ? 'Blocked' : 'Allowed'}</strong></div>
      </div>
      <h4>Packet / flow info</h4>
      <div class="explain-box">${esc(flow.info || "No packet summary recorded")}</div>
      ${flow.matched_rules ? `<h4>Matched block rules</h4><div class="tag">${esc(flow.matched_rules)}</div>` : ""}
      ${alert ? `<h4>Detection</h4><div class="law-box"><b>${esc(alert.alert_id)} · ${esc(alert.severity)} · ${esc(typeLabel(alert.attack_type))}</b><div style="margin-top:6px">${esc(alert.explanation_text || "")}</div></div><p><button type="button" class="btn-secondary" id="flow-open-alert">Open full alert</button></p>` : ""}
      <h4>Model features</h4>
      <div class="feature-list">${featureRows}</div>
      <p class="fine-print">Feature values are the exact model inputs. Analysis is indicative technical triage, not proof of an attack.</p>`);
    const button = $("#flow-open-alert");
    if (button && alert) button.addEventListener("click", () => openAlertDrawer(alert.alert_id));
  }

  function openAlertDrawer(id) {
    const a = alerts().find((item) => item.alert_id === id);
    if (!a) return;
    const mappings = a.compliance_mappings || [];
    const features = a.explanations || [];
    openDrawer(`
      <h3 id="drawer-title">${esc(a.alert_id)}</h3>
      <div class="drawer-sub">${esc(typeLabel(a.attack_type))} · ${esc(a.attack_description || "No description")}</div>
      <div class="drawer-grid">
        <div class="drawer-stat"><span>Severity</span><strong><span class="badge ${esc(a.severity)}">${esc(a.severity)}</span></strong></div>
        <div class="drawer-stat"><span>Detector</span><strong>${esc(a.detection_source)}</strong></div>
        <div class="drawer-stat"><span>Anomaly score</span><strong>${Number(a.anomaly_score).toFixed(4)} <small>(threshold ${Number(a.threshold).toFixed(4)})</small></strong></div>
        <div class="drawer-stat"><span>Confidence</span><strong>${Number(a.classifier_confidence).toFixed(2)}</strong></div>
      </div>
      <h4>Analyst explanation</h4>
      <div class="explain-box">${esc(a.explanation_text || "No explanation available.")}</div>
      <h4>Feature attribution</h4>
      <div class="feature-list">${features.map((f) => `
        <div class="feature-row"><span>${esc(f.feature)}: ${esc(f.value)} <small style="color:var(--muted)">(normal ${esc(f.normal_baseline)})</small></span><span>+${Number(f.contribution).toFixed(4)}</span></div>`).join("")}</div>
      <h4>MITRE ATT&amp;CK</h4>
      <div>${(a.mitre_techniques || []).map((t) => `<span class="tag">${esc(t)}</span>`).join("") || "—"}</div>
      <h4>Legal &amp; compliance mapping</h4>
      <div class="law-box">${mappings.map((m) => `
        <div class="law-item"><b>${esc(m.framework)} · ${esc(m.reference)}</b> — ${esc(m.title)}<div style="color:var(--muted);margin-top:2px">${esc(m.rationale || "")}</div></div>`).join("") || "No mapping recorded."}</div>
      <h4>Recommended response</h4>
      <ul class="action-list">${(a.response_actions || []).map((action) => `<li>${esc(action)}</li>`).join("")}</ul>
      <p class="fine-print">Indicative technical triage only. Not legal advice.</p>`);
  }

  function renderRules() {
    const rules = status.blockRules || [];
    $("#block-rules").innerHTML = rules.length ? rules.map((rule) => `
      <div class="rule-item">
        <span class="tag">${esc(rule.id)}</span>
        <b>${esc(rule.field)}</b> ${esc(rule.operator)} <span class="mono">${esc(rule.value)}</span>
        <span class="badge ${rule.action === 'block' ? 'blocked' : ''}">${esc(rule.action)}</span>
        <button type="button" class="rule-remove" data-id="${esc(rule.id)}" aria-label="Remove ${esc(rule.id)}">×</button>
      </div>`).join("") : '<p class="muted">No block rules configured.</p>';
    $("#block-rules").querySelectorAll(".rule-remove").forEach((button) => {
      button.addEventListener("click", async () => {
        if (!backend) return toast("Start the local server to manage rules", true);
        try {
          await post("/api/block/remove", { id: button.dataset.id });
          await refreshStatus();
          await reloadPayload();
          toast("Block rule removed");
        } catch (error) { toast(error.message, true); }
      });
    });

    const sniff = status.sniffing || {};
    // Local controls stay clickable in static view so the user gets an
    // actionable message instead of a silently disabled button. Capture can
    // only start when the Python backend is connected.
    $("#sniff-start").disabled = !!sniff.running;
    $("#sniff-stop").disabled = !backend || !sniff.running;
    $("#analyze").disabled = false;
    $("#report").disabled = false;
    const needsBackend = backend ? "" : "Requires the local backend: double-click START_LOCAL_DASHBOARD.bat";
    $("#sniff-start").title = needsBackend;
    $("#analyze").title = needsBackend;
    $("#report").title = needsBackend;
    document.querySelectorAll("#source-switch button").forEach((button) => {
      const available = status.sources && status.sources[button.dataset.source];
      button.disabled = !backend && !root.sources?.[button.dataset.source];
      button.title = available && !available.csv ? "CSV not generated yet" : "";
    });
  }

  async function loadInterfaces() {
    if (!backend || interfaceLoaded) return;
    try {
      const result = await api("/api/interfaces");
      const list = $("#interface-options");
      list.innerHTML = (result.interfaces || []).map((item) => {
        const value = String(item.value || "").replace(/&/g, "&amp;").replace(/"/g, "&quot;");
        const label = String(item.label || item.value || "").replace(/&/g, "&amp;").replace(/"/g, "&quot;");
        return `<option value="${value}" label="${label}"></option>`;
      }).join("");
      interfaceLoaded = true;
    } catch (error) {
      interfaceLoaded = false;
    }
  }

  async function refreshStatus() {
    if (!expectsBackend) {
      backend = false;
      status = { sniffing: { running: false }, blockRules: [], sources: {} };
      $("#app-status").innerHTML = '<span class="pulse pulse-static"></span> Static view';
      $("#control-hint").textContent = "Static view. Run: python -m ai_ids local --open  for sniffing, blocking and one-click reports.";
      renderMeta();
      renderRules();
      return;
    }
    try {
      status = await api("/api/status");
      backend = true;
      $("#app-status").innerHTML = '<span class="pulse"></span> Local backend connected';
      $("#control-hint").textContent = "Local mode active. Sniffing, filtering, analysis, blocking and one-click reports are available.";
      // Enable controls before the slow interface enumeration completes. This
      // avoids a window where the status says "connected" but Start is disabled.
      renderMeta();
      renderRules();
      await loadInterfaces();
      const report = status.latestReport;
      if (report && report.zip) {
        $("#download-report").href = `/api/download?name=${encodeURIComponent(report.zip.split(/[\\/]/).pop())}`;
        $("#download-report").setAttribute("aria-disabled", "false");
      }
    } catch (error) {
      backend = false;
      $("#app-status").innerHTML = '<span class="pulse pulse-static"></span> Static view';
      $("#control-hint").textContent = "Static view. Run: python -m ai_ids local --open  for sniffing, blocking and one-click reports.";
    }
    renderMeta();
    renderRules();
  }

  async function selectSource(source) {
    if (!root.sources?.[source] && !backend) {
      toast("Data for this source is not built yet", true);
      return;
    }
    const token = ++sourceRequest;
    activeSource = source;
    document.querySelectorAll("#source-switch button").forEach((button) => {
      button.classList.toggle("active", button.dataset.source === source);
    });
    try {
      let next;
      if (backend) {
        await post("/api/source", { source });
        next = await api(`/api/dashboard?source=${encodeURIComponent(source)}`);
      } else {
        next = root.sources[source];
      }
      // A later source switch or capture stop wins. Never let a slow Real
      // payload overwrite the Live view after Start sniffing.
      if (token !== sourceRequest) return;
      payload = next;
      renderAll();
      toast(`Switched to ${meta().sourceLabel || source}`);
    } catch (error) { if (token === sourceRequest) toast(error.message, true); }
  }

  async function reloadPayload() {
    if (!backend) return;
    const token = ++sourceRequest;
    const source = activeSource;
    const next = await api(`/api/dashboard?source=${encodeURIComponent(source)}`);
    if (token !== sourceRequest || source !== activeSource) return;
    payload = next;
    renderAll();
  }

  function renderAll() {
    renderMeta();
    renderKpis();
    renderCharts();
    renderConfusion();
    populateFilters();
    renderAlertTable();
    renderTrafficTable();
    renderRules();
  }

  function bindEvents() {
    document.querySelectorAll("#source-switch button").forEach((button) => {
      button.addEventListener("click", () => selectSource(button.dataset.source));
    });
    ["#search", "#severity-filter", "#type-filter", "#source-filter"].forEach((selector) => {
      $(selector).addEventListener("input", renderAlertTable);
      $(selector).addEventListener("change", renderAlertTable);
    });
    ["#traffic-search", "#protocol-filter", "#label-filter", "#traffic-severity-filter", "#blocked-filter", "#page-size"].forEach((selector) => {
      $(selector).addEventListener("input", renderTrafficTable);
      $(selector).addEventListener("change", renderTrafficTable);
    });
    document.querySelectorAll("[data-close]").forEach((el) => el.addEventListener("click", closeDrawer));
    document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeDrawer(); });

    $("#sniff-start").addEventListener("click", async () => {
      if (!backend) return toast("Start the local server first: double-click START_LOCAL_DASHBOARD.bat", true);
      try {
        const from = activeSource;
        const result = await post("/api/sniff/start", {
          interface: $("#interface").value.trim(),
          filter: $("#capture-filter").value.trim(),
          maxPackets: parseInt($("#max-packets").value || "0", 10),
          duration: parseInt($("#capture-seconds").value || "0", 10)
        });
        toast(result.error || (from === "live" ? "Sniffing started" : "Sniffing started · switching to Live local"));
        await refreshStatus();
        if (result.error) return;
        await selectSource("live");
        const poll = setInterval(async () => {
          try {
            const current = await api("/api/status");
            status = current;
            if (activeSource === "live") {
              payload = await api("/api/dashboard?source=live");
            }
            renderAll();
            if (!current.sniffing.running) {
              clearInterval(poll);
              await refreshStatus();
              await reloadPayload();
              toast(current.sniffing.packets_seen
                ? `Capture stopped · ${num(current.sniffing.flows)} flows analysed`
                : "Capture stopped with no packets. Generate traffic and retry.");
            }
          } catch (error) { clearInterval(poll); }
        }, 2000);
      } catch (error) { toast(error.message, true); }
    });

    $("#sniff-stop").addEventListener("click", async () => {
      if (!backend) return;
      try {
        const result = await post("/api/sniff/stop", {});
        await refreshStatus();
        await reloadPayload();
        if (result.status && result.status.error) toast(result.status.error, true);
        else toast(result.status && result.status.packets_seen
          ? `Sniffing stopped · ${num(result.status.flows)} flows analysed`
          : "Sniffing stopped with no packets");
      } catch (error) { toast(error.message, true); }
    });

    $("#analyze").addEventListener("click", async () => {
      if (!backend) return toast("Start the local server first: double-click START_LOCAL_DASHBOARD.bat", true);
      try {
        const result = await post("/api/analyze", { source: activeSource });
        toast(`Analysed ${num(result.summary.total_flows)} flows from ${activeSource}`);
        await reloadPayload();
        await refreshStatus();
      } catch (error) { toast(error.message, true); }
    });

    $("#report").addEventListener("click", async () => {
      if (!backend) return toast("Start the local server first: double-click START_LOCAL_DASHBOARD.bat", true);
      try {
        const result = await post("/api/report", { source: activeSource });
        $("#download-report").href = result.download;
        $("#download-report").setAttribute("aria-disabled", "false");
        await refreshStatus();
        toast(`Report bundle created: ${result.zip.split(/[\\/]/).pop()}`);
      } catch (error) { toast(error.message, true); }
    });

    $("#download-report").addEventListener("click", (event) => {
      if ($(event.currentTarget).getAttribute("aria-disabled") === "true") {
        event.preventDefault();
        toast("Generate a report first", true);
      }
    });

    $("#block-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!backend) return toast("Start the local server to manage rules", true);
      try {
        await post("/api/block/add", {
          field: $("#block-field").value,
          operator: $("#block-operator").value,
          value: $("#block-value").value.trim(),
          action: $("#block-action").value
        });
        $("#block-value").value = "";
        await refreshStatus();
        await reloadPayload();
        toast("Block rule added and applied to traffic view");
      } catch (error) { toast(error.message, true); }
    });

    $("#firewall-generate").addEventListener("click", async () => {
      if (!backend) return toast("Start the local server to generate firewall commands", true);
      try {
        const platform = $("#firewall-platform").value;
        const commands = [];
        for (const rule of status.blockRules || []) {
          commands.push(`# ${rule.id} ${rule.field} ${rule.value}`);
          const result = await post("/api/block/firewall", { rule, platform });
          commands.push(...result.commands);
        }
        $("#firewall-output").textContent = commands.length ? commands.join("\n") : "No rules configured.";
        toast(commands.length ? "Firewall commands generated for review" : "No rules configured");
      } catch (error) { toast(error.message, true); }
    });

    $("#firewall-copy").addEventListener("click", async () => {
      const text = $("#firewall-output").textContent;
      if (!text || text === "No rules yet.") return toast("No commands to copy", true);
      try { await navigator.clipboard.writeText(text); toast("Commands copied"); }
      catch (error) { toast("Clipboard unavailable; select the text manually", true); }
    });
  }

  bindEvents();
  renderAll();
  const params = new URLSearchParams(location.search);
  const alertParam = params.get("alert");
  const flowParam = params.get("flow");
  if (alertParam) openAlertDrawer(decodeURIComponent(alertParam));
  else if (flowParam) openFlowDrawer(Number(flowParam));
  refreshStatus();
})();
