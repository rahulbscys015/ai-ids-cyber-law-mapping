(function () {
  "use strict";

  const data = window.IDS_DASHBOARD_DATA;
  const $ = (selector) => document.querySelector(selector);
  const esc = (value) => String(value == null ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const num = (value) => Number(value || 0).toLocaleString("en-US");
  const pct = (value) => (Number(value) * 100).toFixed(1) + "%";

  if (!data) {
    document.body.innerHTML = '<div style="padding:40px;color:#fff;font-family:sans-serif">' +
      '<h1>Dashboard data missing</h1><p>Run <code>python scripts/build_dashboard_data.py</code> first.</p></div>';
    return;
  }

  const meta = data.meta;
  const metrics = data.metrics;
  const charts = data.charts;
  const alerts = data.alerts || [];

  const COLORS = {
    cyan: "#35d6f5", blue: "#5b8cff", violet: "#9b7bff",
    red: "#ff5d73", amber: "#ffb547", green: "#43e0a1",
    muted: "#93a5c0", grid: "rgba(148,174,214,.12)"
  };
  const categoryColors = [COLORS.cyan, COLORS.blue, COLORS.violet, COLORS.red, COLORS.amber, COLORS.green, "#7791b8"];

  Chart.defaults.color = COLORS.muted;
  Chart.defaults.font.family = "Inter, system-ui, sans-serif";
  Chart.defaults.font.size = 11;
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.boxWidth = 8;
  Chart.defaults.plugins.tooltip.backgroundColor = "rgba(9,17,30,.95)";
  Chart.defaults.plugins.tooltip.borderColor = "rgba(148,174,214,.25)";
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  Chart.defaults.plugins.tooltip.padding = 10;

  function formatDate(raw) {
    const d = new Date(raw);
    if (isNaN(d)) return raw;
    return d.toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }) + " UTC";
  }

  function renderMeta() {
    $("#meta-generated").textContent = formatDate(meta.generatedAt);
    $("#repo-link").href = meta.repoUrl;
    $("#profile-link").href = meta.profileUrl;
    $("#disclaimer").textContent = meta.disclaimer;
    $("#alerts-caption").textContent =
      `Showing ${alerts.length} reported alerts from ${num(meta.flaggedFlows)} flagged flows`;
  }

  function renderKpis() {
    const high = charts.severity.values[0] + charts.severity.values[1];
    const items = [
      { label: "Total flows analysed", value: num(meta.totalFlows), note: `${num(meta.model.normal_rows)} benign · ${num(meta.model.attack_rows)} attack`, color: COLORS.blue, icon: "≋" },
      { label: "Flagged anomalies", value: num(meta.flaggedFlows), note: `${pct(meta.anomalyRate)} of all traffic`, color: COLORS.red, icon: "!" },
      { label: "High + critical", value: num(high), note: `${pct(high / meta.flaggedFlows)} of flagged flows`, color: COLORS.amber, icon: "▲" },
      { label: "Model F1 score", value: metrics.f1.toFixed(4), note: `precision ${metrics.precision.toFixed(4)} · recall ${metrics.recall.toFixed(4)}`, color: COLORS.green, icon: "◎" },
      { label: "Framework coverage", value: String(charts.frameworks.labels.length), note: "MITRE · NIST · ISO · PCI · GDPR · HIPAA · PECA", color: COLORS.violet, icon: "§" }
    ];
    $("#kpis").innerHTML = items.map((item) => `
      <div class="kpi" style="--accent:${item.color}">
        <span class="kpi-icon" style="color:${item.color}">${item.icon}</span>
        <div class="kpi-label">${esc(item.label)}</div>
        <div class="kpi-value" style="color:${item.color}">${esc(item.value)}</div>
        <div class="kpi-note">${esc(item.note)}</div>
      </div>`).join("");
  }

  function renderCharts() {
    const gridX = { grid: { color: COLORS.grid, drawBorder: false } };

    new Chart($("#trafficChart"), {
      type: "bar",
      data: {
        labels: charts.traffic.labels,
        datasets: [
          { label: "Normal flows", data: charts.traffic.normal, backgroundColor: "rgba(91,140,255,.65)", borderColor: COLORS.blue, borderWidth: 1, stack: "flows" },
          { label: "Attack flows", data: charts.traffic.attacks, backgroundColor: "rgba(255,93,115,.85)", borderColor: COLORS.red, borderWidth: 1, stack: "flows" }
        ]
      },
      options: {
        responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
        plugins: { legend: { display: false }, tooltip: { callbacks: { afterBody: (items) => `Window: ${items[0].label}` } } },
        scales: {
          x: { ...gridX, stacked: true, ticks: { maxTicksLimit: 12, color: COLORS.muted }, title: { display: true, text: "Observation windows (100 flows each)" } },
          y: { ...gridX, stacked: true, beginAtZero: true, ticks: { precision: 0 } }
        }
      }
    });

    new Chart($("#categoryChart"), {
      type: "doughnut",
      data: {
        labels: charts.categories.labels,
        datasets: [{ data: charts.categories.values, backgroundColor: categoryColors, borderColor: "#0c1627", borderWidth: 3, hoverOffset: 8 }]
      },
      options: {
        responsive: true, maintainAspectRatio: false, cutout: "62%",
        plugins: {
          legend: { position: "right", labels: { boxWidth: 9, padding: 10, generateLabels: (chart) => chart.data.labels.map((label, i) => ({
            text: `${label}  ${chart.data.datasets[0].data[i]}`, fillStyle: categoryColors[i], strokeStyle: categoryColors[i], index: i
          })) } },
          tooltip: { callbacks: { label: (ctx) => `${ctx.label}: ${num(ctx.parsed)} flows (${pct(ctx.parsed / meta.flaggedFlows)})` } }
        }
      }
    });

    new Chart($("#severityChart"), {
      type: "bar",
      data: {
        labels: charts.severity.labels,
        datasets: [{ label: "Alerts", data: charts.severity.values, backgroundColor: [COLORS.red, COLORS.amber, COLORS.cyan], borderRadius: 8, barPercentage: .7 }]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { callbacks: { label: (ctx) => `${num(ctx.parsed.y)} alerts (${pct(ctx.parsed.y / meta.flaggedFlows)})` } } },
        scales: { x: gridX, y: { ...gridX, beginAtZero: true, ticks: { precision: 0 } } }
      }
    });

    new Chart($("#frameworkChart"), {
      type: "bar",
      data: {
        labels: charts.frameworks.labels,
        datasets: [{ label: "Mapped alerts", data: charts.frameworks.values, backgroundColor: "rgba(155,123,255,.72)", borderColor: COLORS.violet, borderWidth: 1, borderRadius: 6 }]
      },
      options: {
        indexAxis: "y", responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { callbacks: { label: (ctx) => `${num(ctx.parsed.x)} mapped alerts` } } },
        scales: { x: { ...gridX, beginAtZero: true, ticks: { precision: 0 } }, y: { ...gridX, ticks: { font: { size: 10 } } } }
      }
    });

    new Chart($("#performanceChart"), {
      type: "radar",
      data: {
        labels: ["Precision", "Recall", "F1 score", "Accuracy", "Attack-type accuracy"],
        datasets: [{
          label: "Held-out score",
          data: [metrics.precision, metrics.recall, metrics.f1, metrics.accuracy, metrics.category_accuracy_on_flagged],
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
      ["Precision", metrics.precision], ["Recall", metrics.recall], ["F1", metrics.f1],
      ["Accuracy", metrics.accuracy], ["Type accuracy", metrics.category_accuracy_on_flagged]
    ].map(([label, value]) => `<span class="metric-chip">${label}<b>${Number(value).toFixed(4)}</b></span>`).join("");
  }

  function renderConfusion() {
    const [[tn, fp], [fn, tp]] = charts.confusion.matrix;
    const labels = charts.confusion.labels;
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

  const typeLabel = (value) => String(value || "unknown").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()).replace("C2", "C2").replace("R2l", "R2L").replace("U2r", "U2R");

  function populateFilters() {
    const unique = (key) => [...new Set(alerts.map((a) => a[key]).filter(Boolean))].sort();
    [["#severity-filter", "severity"], ["#type-filter", "attack_type"], ["#source-filter", "detection_source"]].forEach(([sel, key]) => {
      unique(key).forEach((value) => {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = key === "attack_type" ? typeLabel(value) : value;
        $(sel).appendChild(option);
      });
    });
  }

  function filteredAlerts() {
    const q = $("#search").value.trim().toLowerCase();
    const severity = $("#severity-filter").value;
    const type = $("#type-filter").value;
    const source = $("#source-filter").value;
    return alerts.filter((a) => {
      if (severity && a.severity !== severity) return false;
      if (type && a.attack_type !== type) return false;
      if (source && a.detection_source !== source) return false;
      if (q && !JSON.stringify(a).toLowerCase().includes(q)) return false;
      return true;
    });
  }

  function renderTable() {
    const rows = filteredAlerts();
    $("#visible-count").textContent = `${rows.length} of ${alerts.length} alerts shown`;
    $("#alerts-body").innerHTML = rows.map((a) => {
      const driver = (a.explanations && a.explanations[0] && a.explanations[0].reason) || a.explanation_text || "—";
      return `<tr data-id="${esc(a.alert_id)}">
        <td class="mono">${esc(a.alert_id)}</td>
        <td><span class="badge ${esc(a.severity)}">${esc(a.severity)}</span></td>
        <td>${esc(typeLabel(a.attack_type))}<div style="color:var(--muted);font-size:10px">${esc(a.attack_description || "")}</div></td>
        <td><span class="badge source">${esc(a.detection_source)}</span></td>
        <td class="mono">${Number(a.anomaly_score).toFixed(4)}</td>
        <td class="mono">${Number(a.classifier_confidence).toFixed(2)}</td>
        <td class="driver" title="${esc(driver)}">${esc(driver)}</td>
        <td>${(a.mitre_techniques || []).map((t) => `<span class="tag">${esc(t)}</span>`).join("")}</td>
        <td class="row-arrow">›</td>
      </tr>`;
    }).join("");
    $("#alerts-body").querySelectorAll("tr").forEach((tr) => {
      tr.addEventListener("click", () => openDrawer(tr.dataset.id));
    });
  }

  function openDrawer(id) {
    const a = alerts.find((item) => item.alert_id === id);
    if (!a) return;
    const mappings = a.compliance_mappings || [];
    const features = a.explanations || [];
    $("#drawer-content").innerHTML = `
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
      <p style="color:var(--muted);font-size:10px;margin-top:22px">Indicative technical triage only. Not legal advice.</p>`;
    $("#drawer").classList.add("open");
    $("#drawer").setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    $("#drawer").classList.remove("open");
    $("#drawer").setAttribute("aria-hidden", "true");
  }

  renderMeta();
  renderKpis();
  renderCharts();
  renderConfusion();
  populateFilters();
  renderTable();

  ["#search", "#severity-filter", "#type-filter", "#source-filter"].forEach((selector) => {
    $(selector).addEventListener("input", renderTable);
    $(selector).addEventListener("change", renderTable);
  });
  document.querySelectorAll("[data-close]").forEach((el) => el.addEventListener("click", closeDrawer));
  document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeDrawer(); });
})();
