# Sample outputs

These files are committed as evidence of a real end-to-end run (`python -m ai_ids demo` on 2,900 generated flows, after `python -m pip install -e .`).

| File | Purpose |
| --- | --- |
| `alerts.json` | Machine-readable alerts with explanations, MITRE techniques and legal mappings; suitable for SOAR or SIEM ingestion |
| `alerts.md` | Analyst-readable Markdown report with summary tables and detailed alert sections |
| `ids_report.html` | Self-contained HTML briefing that opens offline in any browser |
| `evaluation.json` | Held-out precision, recall, F1, accuracy and confusion matrix |

Regenerate everything with:

```powershell
python -m ai_ids demo --output outputs
python -m ai_ids evaluate --output outputs/evaluation.json
```

The trained model in `models/` is intentionally not committed because it is fully reproducible from the dataset and configuration.
