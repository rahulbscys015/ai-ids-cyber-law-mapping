# AI-Based Intrusion Detection System with Cyber Law Mapping

Machine-learning intrusion detection with explainable alerts, real public-data
evaluation, local live-traffic capture and a Wireshark-style SOC dashboard.

**Intended static dashboard (currently unavailable while the source repo is private):** [https://rahulbscys015.github.io/ai-ids-dashboard/](https://rahulbscys015.github.io/ai-ids-dashboard/). Use the local backend or the static preview instructions below.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3%2B-orange.svg)](https://scikit-learn.org/)
[![Tests](https://img.shields.io/badge/tests-57%20passed-brightgreen.svg)](#testing)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## One-click local run

**Windows:** double-click `START_LOCAL_DASHBOARD.bat`.

**Any platform:**

```powershell
python scripts/one_click_local.py --port 8765
# or
python -m ai_ids local --port 8765 --open
```

Open `http://127.0.0.1:8765/`. Local APIs are detected automatically on port
`8765`; if you choose a different port, append `?backend=1` to the URL. The local
server uses only the Python standard library for HTTP, so FastAPI, uvicorn and
Node are not required. Live capture uses Scapy; on Windows it needs Npcap and
usually administrator rights.

See [docs/LOCAL_DASHBOARD.md](docs/LOCAL_DASHBOARD.md) for the full workflow.

## What it does

1. **Detects** anomalous network flows with an Isolation Forest calibrated on
   benign traffic, reinforced by a supervised Random Forest attack classifier.
2. **Explains** each alert with perturbation/occlusion feature attribution,
   comparing observed values to a benign baseline. No SHAP dependency.
3. **Maps** alerts to MITRE ATT&CK, NIST CSF 2.0, ISO/IEC 27001:2022, PCI DSS
   v4.0, GDPR, HIPAA and PECA 2016, with recommended response actions.
4. **Works on three sources** — synthetic sample, real NSL-KDD data and live
   local traffic captured by the machine running the dashboard.
5. **Enables local analysis** — Wireshark-like flow table, protocol view,
   filters, start/stop sniffing, block rules, one-click reports and saved graphs.

> Legal mappings are indicative technical triage support, not legal advice.

## Key features

- Hybrid detection: anomaly score **or** high-confidence classification, with
  the firing detector recorded (`isolation_forest`, `classifier`, `both`).
  Live mode additionally produces a bounded relative-triage queue
  (`relative_live`) so benign captures still yield a reviewable alert list.
- Real public dataset: NSL-KDD `KDDTrain+` / `KDDTest+` mapped to the project's
  21-feature schema. See [docs/DATASET_REAL.md](docs/DATASET_REAL.md).
- Local Scapy sniffer aggregates packets into flows, shows them in the dashboard
  while capture is running, and writes `data/live_traffic.csv` with endpoints,
  ports, protocol, service, flags, entropy and block-rule matches. Windows
  friendly interface names such as `Wi-Fi` are resolved automatically.
- Dashboard source switch: Sample / Real / Live local. **Start sniffing works
  from any source** and switches the UI to Live local automatically; Sample and
  Real payloads are cached so switching back is fast.
- Traffic analysis table with search, protocol, label, severity and blocked
  filters, plus click-through feature and alert detail.
- Block rules by IP, port, protocol, service, flag or any key; capture-level
  blocking and reviewable Windows/Linux firewall commands.
- One-click report bundles: JSON, Markdown, HTML, scored CSV, evaluation, block
  log, firewall commands, summary and ZIP.
- Static graphs saved under `docs/graphs/` for sample, real and local modes.
- 57 automated tests covering the original pipeline and the new local runtime.

## Architecture

```text
CSV / live packets
       |
       v
21-feature preprocessing (StandardScaler + OneHotEncoder)
       |
       +--> Isolation Forest (benign flows only) -> anomaly threshold
       +--> Random Forest (labelled flows) -> category + confidence
       |
Hybrid decision -> severity -> explanation -> law/compliance mapping
       |
       +--> JSON / Markdown / HTML reports
       +--> dashboard data.js (static GitHub Pages)
       +--> local APIs (analysis, sniffing, blocking, reports)
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e .

# Reproducible sample run: generate, train, detect, evaluate
python -m ai_ids demo

# Interactive local dashboard
python -m ai_ids local --open
```

On macOS/Linux use `source .venv/bin/activate`.

## Datasets and results

### Sample dataset (deterministic, seed 42)

2,900 flows: 1,400 normal plus 250 each of six attack classes.

| Metric | Value |
| --- | ---: |
| Precision | 0.9675 |
| Recall | 0.9926 |
| F1 score | 0.9799 |
| Accuracy | 0.9874 |
| Attack-type accuracy on flagged flows | 1.0000 |
| Confusion matrix `[[TN, FP], [FN, TP]]` | `[[591, 9], [2, 268]]` |

The sample demo flagged 920 anomalies: 300 Critical, 450 High and 170 Medium.

### Real dataset (NSL-KDD)

20,000 prepared training rows and 8,000 separate KDDTest+ rows.

| Metric | Value |
| --- | ---: |
| Precision | 0.9816 |
| Recall | 0.4172 |
| F1 score | 0.5855 |
| Accuracy | 0.5275 |
| Attack-family accuracy on flagged attacks | 0.8710 |
| False positives | 50 / 1,600 normal flows |

Per-family recall: `dos` 0.7300, `probe` 0.8669, `r2l` 0.0456, `u2r` 0.0262.
These are reported honestly. The balanced sample over-represents rare
families, NSL-KDD contains no C2/exfiltration classes, and KDDTest+ includes
attack types absent from KDDTrain+. No tuning was performed on the test set.
Details: [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

Reproduce:

```powershell
python scripts/prepare_real_dataset.py
python scripts/train_real.py
```

### Live local traffic

Live flows are scored with the saved model. There is no ground truth, so the
dashboard explicitly labels performance figures as reference-model metrics.
Stopping a capture flushes and analyses `data/live_traffic.csv`.

## CLI reference

| Command | Purpose | Notable options |
| --- | --- | --- |
| `generate-data` | Create a deterministic labelled dataset | `--normal`, `--per-attack`, `--seed` |
| `train` | Fit and persist the model bundle | `--input`, `--output` |
| `detect` | Score flows and write reports | `--input`, `--model`, `--output`, `--limit` |
| `evaluate` | Held-out metrics and confusion matrix | `--input`, `--test-size` |
| `demo` | Full sample pipeline in one step | `--output`, `--max-alerts` |
| `local` | Start the interactive dashboard/API | `--host`, `--port`, `--open` |
| `analyze` | Analyse sample, real or live traffic | `--source`, `--max-alerts` |
| `report` | Generate a one-click report bundle | `--source` |
| `sniff` | Capture local traffic until Ctrl+C or a limit | `--interface`, `--filter`, `--max-packets`, `--duration`, `--list-interfaces` |

Use `python -m ai_ids --help` for full help.

## Dashboard controls

| Control | Action |
| --- | --- |
| Sample / Real / Live local | Switch dataset, metrics, alerts and traffic view |
| Interface / BPF filter / Seconds / Max packets | Configure bounded local capture, then Start sniffing from Sample, Real or Live; the UI switches to Live local automatically and rows refresh every 2 seconds |
| Stop | End capture, write CSV, analyse live traffic |
| Analyse | Rescore the selected source |
| Generate report / Download | Create and retrieve a timestamped ZIP bundle |
| Static view local controls | Clickable with an actionable setup message; a browser alone cannot capture packets or write files |
| Traffic filters | Search or filter by protocol, label, severity, blocked state |
| Block rules | Add/remove rules and generate OS firewall commands |

Full instructions: [docs/LOCAL_DASHBOARD.md](docs/LOCAL_DASHBOARD.md) and
[docs/BLOCKING.md](docs/BLOCKING.md).

## Screenshots and saved graphs

### Dashboard

![AI-IDS dashboard overview](docs/screenshots/dashboard_overview.png)

<details>
<summary>Full-page dashboard</summary>

![AI-IDS full dashboard](docs/screenshots/dashboard_full_page.png)

</details>

<details>
<summary>Alert detail with explanation and legal mapping</summary>

![AI-IDS alert detail](docs/screenshots/dashboard_alert_detail.png)

</details>

### Sample graphs

| Chart | Preview |
| --- | --- |
| Traffic and detections | ![Traffic and detections](docs/graphs/traffic_and_detections.png) |
| Attack categories | ![Attack categories](docs/graphs/attack_categories.png) |
| Severity distribution | ![Severity distribution](docs/graphs/severity_distribution.png) |
| Framework coverage | ![Framework coverage](docs/graphs/framework_coverage.png) |
| Model metrics | ![Model metrics](docs/graphs/model_metrics.png) |
| Confusion matrix | ![Confusion matrix](docs/graphs/confusion_matrix.png) |

### Real NSL-KDD graphs

| Chart | Preview |
| --- | --- |
| Attack categories | ![Real attack categories](docs/graphs/real_attack_categories.png) |
| Severity distribution | ![Real severity](docs/graphs/real_severity_distribution.png) |
| Framework coverage | ![Real framework coverage](docs/graphs/real_framework_coverage.png) |
| Model metrics | ![Real model metrics](docs/graphs/real_model_metrics.png) |
| Confusion matrix | ![Real confusion matrix](docs/graphs/real_confusion_matrix.png) |

### Local-mode preview graphs

| Chart | Preview |
| --- | --- |
| Protocol distribution | ![Local protocol preview](docs/graphs/live_preview_protocols.png) |
| Alert severity | ![Local severity preview](docs/graphs/live_preview_severity.png) |
| Traffic and detections | ![Local traffic preview](docs/graphs/live_preview_traffic.png) |

Regenerate with:

```powershell
python scripts/build_graph_images.py
python scripts/train_real.py
python scripts/build_live_graphs.py
python scripts/build_dashboard_data.py
```

## Example alert (abridged)

```json
{
  "alert_id": "IDS-00042",
  "severity": "High",
  "attack_type": "dos",
  "detection_source": "both",
  "explanation_text": "Primary drivers: count is 620 connections in the observation window; normal baseline is 8; serror_rate is 0.94 compared with a normal baseline of 0.025.",
  "mitre_techniques": ["T1498"],
  "compliance_mappings": [
    {"framework": "NIST CSF 2.0", "reference": "DE.CM-01", "title": "Networks and network activity are monitored"},
    {"framework": "ISO/IEC 27001:2022", "reference": "A.8.16", "title": "Monitoring activities"},
    {"framework": "PECA 2016 (Pakistan)", "reference": "s.5", "title": "Interference with information system or data"}
  ]
}
```

## Legal and compliance coverage

| Framework | Examples |
| --- | --- |
| MITRE ATT&CK | T1498, T1046, T1110, T1068, T1071, T1041, T1027 |
| NIST CSF 2.0 | DE.CM-01, DE.AE-02, PR.AA-05, PR.DS-02, RS.MA-02 |
| ISO/IEC 27001:2022 | A.8.16, A.8.7, A.8.12, A.8.5, A.8.2, A.8.18 |
| PCI DSS v4.0 | Req 8.3, 8.3.1, 10.6, 7.2 |
| GDPR | Art. 32(1)(a), 32(1)(b), 33 (72-hour notification) |
| HIPAA Security Rule | 164.312(a)(1), 164.312(a)(2)(ii), 164.312(e)(1) |
| PECA 2016 (Pakistan) | s.3, s.4, s.5, s.7, s.23 |

Full rules, rationale and response playbooks: `config/law_rules.json` and
[docs/LAW_MAPPING.md](docs/LAW_MAPPING.md).

> **Disclaimer:** The mapping is indicative technical triage support, not legal
> advice. It does not determine liability or reporting obligations. Statutory
> references must be confirmed against current law and qualified counsel.

## Project structure

```text
ai-ids-cyber-law-mapping/
├── START_LOCAL_DASHBOARD.bat      # Windows one-click launcher
├── config/
│   ├── detection.json
│   ├── law_rules.json
│   └── block_rules.json
├── data/
│   ├── README.md
│   ├── sample_traffic.csv
│   ├── real_traffic.csv
│   ├── live_traffic.csv           # created by sniffing
│   └── raw/nsl_kdd/               # unmodified + prepared NSL-KDD CSVs
├── dashboard/
│   ├── index.html, styles.css, app.js
│   └── data.js                    # generated multi-source payload
├── docs/
│   ├── ARCHITECTURE.md, METHODOLOGY.md, LAW_MAPPING.md
│   ├── DATASET_REAL.md, LOCAL_DASHBOARD.md, BLOCKING.md
│   ├── graphs/                    # sample, real and local preview PNGs
│   └── screenshots/
├── models/
│   ├── ids_model.joblib           # sample/live model
│   └── real/ids_model.joblib      # NSL-KDD model
├── outputs/
│   ├── sample, real and source-specific reports
│   ├── block_log.jsonl
│   └── reports/                   # one-click bundles + ZIP files
├── scripts/
│   ├── prepare_real_dataset.py, train_real.py
│   ├── build_dashboard_data.py, build_graph_images.py, build_live_graphs.py
│   └── one_click_local.py
├── src/ai_ids/
│   ├── cli.py, config.py, data.py, features.py, model.py, pipeline.py
│   ├── alerting.py, explain.py, law_mapping.py
│   ├── blocking.py, sniffer.py, local_analysis.py, local_server.py
│   └── __main__.py
├── tests/                          # 57 pytest tests
├── requirements.txt
├── pyproject.toml
└── LICENSE
```

## Configuration

`config/detection.json` controls the anomaly quantile, classifier confidence
threshold, explanation depth, severity rules and response actions.
`config/law_rules.json` controls legal/compliance mappings.
`config/block_rules.json` controls local traffic blocking rules.

## Testing

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Expected result: `57 passed`.

Tests cover data generation, model persistence, explanations, legal mapping,
pipeline, CLI, block rules, flow aggregation, multi-source analysis and the
local HTTP APIs.

## Limitations

- Live capture on Windows requires Npcap and usually elevation; failures are
  reported in the dashboard instead of crashing the application.
- Static hosting cannot capture packets or write reports. Its local controls
  stay clickable and explain how to start the Python backend.
- Local capture-level blocking does not change OS firewall state. Generated
  commands must be reviewed and applied by an administrator/root user.
- NSL-KDD is a legacy dataset; `unique_dst_ports` and `payload_entropy` are
  documented proxies, and C2/exfiltration classes are absent.
- Live traffic has no ground truth. Its alerts are bounded relative triage,
  not calibrated detections, and displayed metrics are reference metrics.
- Explanations describe model sensitivity, not causal proof of an attack.
- Legal mappings are starting points and must be reviewed for jurisdiction,
  industry and current law.

## Author

Rahul Kumar — Cybersecurity student and SOC intern focused on practical
detection engineering and defensible security work.

## License

MIT. See [LICENSE](LICENSE).
