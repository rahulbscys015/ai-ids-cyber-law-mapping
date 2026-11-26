# AI-Based Intrusion Detection System with Cyber Law Mapping

Machine-learning anomaly detection with explainable alerts mapped to cybersecurity law and compliance requirements.

**Live web dashboard:** [https://rahulbscys015.github.io/ai-ids-dashboard/](https://rahulbscys015.github.io/ai-ids-dashboard/)

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3%2B-orange.svg)](https://scikit-learn.org/)
[![Tests](https://img.shields.io/badge/tests-27%20passed-brightgreen.svg)](#testing)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Overview

This project implements a practical SOC assistant that does three things:

1. **Detects** anomalous network flows with a semi-supervised Isolation Forest calibrated on benign traffic, reinforced by a supervised Random Forest attack-type classifier.
2. **Explains** every alert in analyst language using perturbation-based feature attribution: it shows which observed values pushed the model toward the alert and compares them with a benign baseline.
3. **Maps** each alert to MITRE ATT&CK techniques, NIST CSF 2.0 outcomes, ISO/IEC 27001:2022 Annex A controls, PCI DSS v4.0, GDPR, HIPAA and Pakistan's Prevention of Electronic Crimes Act 2016 (PECA), together with recommended response actions.

Reports are produced as structured JSON, analyst Markdown and a self-contained HTML dashboard that works offline.

## Key features

- Hybrid detection: anomaly score **or** high-confidence classification, with the firing detector recorded per alert (`isolation_forest`, `classifier`, `both`).
- Deterministic synthetic flow generator covering normal traffic, DoS, reconnaissance, remote-to-local brute force, user-to-root escalation, C2 beaconing and data exfiltration.
- Model-agnostic explanations that require no SHAP dependency and work against the persisted model bundle.
- Declarative legal mapping in `config/law_rules.json`; add a framework or statutory reference without changing code.
- Severity escalation based on attack category and anomaly-score margin.
- Evidence-ready exports: JSON for SOAR/ELK ingestion, Markdown for tickets, HTML for briefings.
- 27 automated tests covering data, model persistence, explanations, mapping rules, pipeline and CLI.

## Architecture

```text
CSV flow records
      |
      v
Preprocessing (StandardScaler + OneHotEncoder)
      |
      +--> Isolation Forest (trained on benign flows only)
      |         -> anomaly score -> calibrated threshold
      |
      +--> Random Forest (trained on labelled flows)
                -> attack type + confidence

Hybrid decision -> severity -> per-alert explanation -> law/compliance mapping
                -> JSON / Markdown / HTML reports
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design.

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install -e .

# One-command demonstration (generates data, trains, detects, writes reports)
python -m ai_ids demo
```

On macOS/Linux use `source .venv/bin/activate`.

### Step-by-step usage

```powershell
python -m ai_ids generate-data --output data/sample_traffic.csv --normal 4000 --per-attack 250
python -m ai_ids train --input data/sample_traffic.csv --output models
python -m ai_ids detect --input data/sample_traffic.csv --model models --output outputs
python -m ai_ids evaluate --input data/sample_traffic.csv --output outputs/evaluation.json
```

Results after `demo`:

| Artefact | Path |
| --- | --- |
| Machine-readable alerts | `outputs/alerts.json` |
| Analyst report | `outputs/alerts.md` |
| HTML briefing | `outputs/ids_report.html` |
| Held-out metrics | `outputs/evaluation.json` |

## CLI reference

| Command | Purpose | Notable options |
| --- | --- | --- |
| `generate-data` | Create a deterministic labelled dataset | `--normal`, `--per-attack`, `--seed`, `--output` |
| `train` | Fit and persist the model bundle | `--input`, `--output`, `--quantile`, `--seed` |
| `detect` | Score flows and write all three reports | `--input`, `--model`, `--output`, `--limit`, `--max-alerts` |
| `evaluate` | Held-out precision/recall/F1 and confusion matrix | `--input`, `--test-size`, `--output` |
| `demo` | Run the whole pipeline end to end | `--output`, `--max-alerts` |

Use `python -m ai_ids --help` or `python -m ai_ids detect --help` for full help.

## Results

Held-out evaluation on a 70/30 stratified split of the generated dataset:

| Metric | Value |
| --- | ---: |
| Precision | 0.9675 |
| Recall | 0.9926 |
| F1 score | 0.9799 |
| Accuracy | 0.9874 |
| Attack-type accuracy on flagged flows | 1.0000 |
| Confusion matrix (normal / anomaly) | `[[591, 9], [2, 268]]` |

These figures apply to the synthetic evaluation dataset. Detector settings and the evaluation protocol are documented in [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

A demo run over 2,900 flows flagged 920 anomalies across all six attack classes: 300 Critical, 450 High and 170 Medium. The 20 `unknown` alerts are benign flows above the calibrated threshold and are routed for manual triage.

## Screenshots and charts

### Live dashboard

![AI-IDS dashboard overview](docs/screenshots/dashboard_overview.png)

<details>
<summary>Full-page dashboard</summary>

![AI-IDS full dashboard](docs/screenshots/dashboard_full_page.png)

</details>

<details>
<summary>Alert detail with explanation and legal mapping</summary>

![AI-IDS alert detail](docs/screenshots/dashboard_alert_detail.png)

</details>

### Static graphs

| Chart | Preview |
| --- | --- |
| Traffic and detections | ![Traffic and detections](docs/graphs/traffic_and_detections.png) |
| Attack categories | ![Attack categories](docs/graphs/attack_categories.png) |
| Severity distribution | ![Severity distribution](docs/graphs/severity_distribution.png) |
| Framework coverage | ![Framework coverage](docs/graphs/framework_coverage.png) |
| Model metrics | ![Model metrics](docs/graphs/model_metrics.png) |
| Confusion matrix | ![Confusion matrix](docs/graphs/confusion_matrix.png) |

Regenerate these images with `python scripts/build_graph_images.py`.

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
| PCI DSS v4.0 | Req 8.3, Req 8.3.1, Req 10.6, Req 7.2 |
| GDPR | Art. 32(1)(a), Art. 32(1)(b), Art. 33 (72-hour notification) |
| HIPAA Security Rule | 164.312(a)(1), 164.312(a)(2)(ii), 164.312(e)(1) |
| PECA 2016 (Pakistan) | s.3, s.4, s.5, s.7, s.23 |

Full rules, rationale and response playbooks live in `config/law_rules.json` and are explained in [docs/LAW_MAPPING.md](docs/LAW_MAPPING.md).

> **Disclaimer:** The mapping is indicative technical triage support, not legal advice. It does not determine liability or reporting obligations. Statutory references must be confirmed against the current version of the relevant instrument and with qualified counsel.

## Project structure

```text
ai-ids-cyber-law-mapping/
├── config/
│   ├── detection.json          # thresholds, severity rules, settings
│   └── law_rules.json          # legal/framework mapping rules
├── data/
│   ├── README.md               # feature dictionary
│   └── sample_traffic.csv      # deterministic generated dataset
├── docs/
│   ├── ARCHITECTURE.md
│   ├── LAW_MAPPING.md
│   └── METHODOLOGY.md
├── outputs/                    # generated sample reports and metrics
├── scripts/                    # thin CLI wrappers
├── src/ai_ids/
│   ├── __main__.py             # python -m ai_ids entry point
│   ├── cli.py
│   ├── config.py
│   ├── data.py
│   ├── explain.py
│   ├── features.py
│   ├── law_mapping.py
│   ├── model.py
│   └── pipeline.py
├── tests/                      # 27 pytest tests
├── requirements.txt
├── requirements-dev.txt
├── pyproject.toml
└── LICENSE
```

## Configuration

`config/detection.json` controls:

- `anomaly_threshold_quantile` — benign-score percentile used as the decision threshold (default `0.99`).
- `classifier_confidence_threshold` — minimum classifier confidence for a non-normal category to raise an alert (default `0.75`).
- `max_explanation_features` — number of top drivers shown per alert (default `5`).
- `severity_rules` — category severity and score-margin escalation multipliers.
- `response_actions` — fallback analyst actions.

`config/law_rules.json` controls category mappings, feature-triggered mappings and response playbooks. No code change is needed to add a framework.

## Testing

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Expected result: `27 passed`.

## Limitations

- The bundled dataset is synthetic and deterministic. It demonstrates the pipeline; it is not a substitute for a real packet capture or a production IDS evaluation.
- Explanations describe correlation in the trained model, not causal proof of an attack.
- Legal mappings are starting points for triage and must be reviewed for jurisdiction, industry and the current law.
- The model must be retrained when feature definitions change; `load()` validates the saved bundle but not the caller's schema beyond the declared columns.

## Author

Rahul Kumar — Cybersecurity student and SOC intern focused on practical detection engineering and defensible security work.

## License

MIT. See [LICENSE](LICENSE).
