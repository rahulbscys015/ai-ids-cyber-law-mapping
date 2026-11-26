# Outputs

These files are committed as evidence of real end-to-end runs.

## Sample run (`python -m ai_ids demo`)

| File | Purpose |
| --- | --- |
| `alerts.json` | Machine-readable alerts with explanations, MITRE techniques and legal mappings; suitable for SOAR or SIEM ingestion |
| `alerts.md` | Analyst-readable Markdown report with summary tables and detailed alert sections |
| `ids_report.html` | Self-contained HTML briefing that opens offline in any browser |
| `evaluation.json` | Held-out precision, recall, F1, accuracy and confusion matrix |

## Real NSL-KDD run (`python scripts/train_real.py`)

| File | Purpose |
| --- | --- |
| `real_alerts.json`, `real_alerts.md`, `real_ids_report.html` | Real-dataset detection reports |
| `real_evaluation.json` | Held-out metrics and per-family recall |
| `real_dataset_manifest.json` | Source hashes, row counts and sampling provenance |

See [docs/DATASET_REAL.md](../docs/DATASET_REAL.md) for attribution and limitations.

## Local dashboard / live mode

| File or folder | Purpose |
| --- | --- |
| `block_log.jsonl` | Append-only record of flows matched by a block rule during capture |
| `live_reports/` | Reports produced by analysing `data/live_traffic.csv` |
| `sample_reports/`, `real_reports/` | Source-specific reports produced by the dashboard Analyse action |
| `reports/` | One-click bundles: `alerts.json`, `alerts.md`, `ids_report.html`, scored flows, evaluation, block log, firewall commands, summary and ZIP |
| `latest_report.json` | Pointer to the most recent generated bundle |

`live_reports/` is intentionally absent from a clean checkout because it would
otherwise contain traffic captured on a contributor's machine. It is created by
the dashboard or `python -m ai_ids report --source live`.

Regenerate the sample run with:

```powershell
python -m ai_ids demo --output outputs
python -m ai_ids evaluate --output outputs/evaluation.json
```

Regenerate the real run with:

```powershell
python scripts/prepare_real_dataset.py
python scripts/train_real.py
```

Generate a one-click bundle from the dashboard, or:

```powershell
python -m ai_ids report --source live
```
