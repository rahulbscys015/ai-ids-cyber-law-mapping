"""Build static dashboard data from AI-IDS outputs and the generated traffic CSV."""
from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
DASHBOARD = ROOT / "dashboard"
BUCKET_SIZE = 100


def load_json(name: str) -> dict:
    with (OUTPUTS / name).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def traffic_series(csv_path: Path, bucket_size: int = BUCKET_SIZE) -> dict:
    labels, attacks, normal = [], [], []
    bucket_total = 0
    bucket_attacks = 0
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        for row_number, row in enumerate(csv.DictReader(handle), start=1):
            bucket_total += 1
            if row.get("label", "").strip().lower() != "normal":
                bucket_attacks += 1
            if bucket_total == bucket_size:
                labels.append(f"{(row_number - bucket_size + 1)}-{row_number}")
                attacks.append(bucket_attacks)
                normal.append(bucket_total - bucket_attacks)
                bucket_total = 0
                bucket_attacks = 0
    if bucket_total:
        labels.append(f"{(row_number - bucket_total + 1)}-{row_number}")
        attacks.append(bucket_attacks)
        normal.append(bucket_total - bucket_attacks)
    return {"labels": labels, "attacks": attacks, "normal": normal}


def title_case(value: str) -> str:
    return value.replace("_", " ").replace("c2", "C2").replace("r2l", "R2L").replace("u2r", "U2R").title()


def main() -> None:
    alerts_doc = load_json("alerts.json")
    evaluation = load_json("evaluation.json")
    summary = alerts_doc["summary"]

    categories = summary["category_counts"]
    severities = summary["severity_counts"]
    frameworks = summary["framework_counts"]

    payload = {
        "meta": {
            "generatedAt": summary["generated_at"],
            "totalFlows": summary["total_flows"],
            "flaggedFlows": summary["flagged_flows"],
            "anomalyRate": summary["anomaly_rate"],
            "threshold": summary["threshold"],
            "alertsReported": summary["alerts_reported"],
            "model": summary["model"],
            "disclaimer": alerts_doc["disclaimer"],
            "repoUrl": "https://github.com/rahulbscys015/ai-ids-cyber-law-mapping",
            "profileUrl": "https://github.com/rahulbscys015",
        },
        "metrics": evaluation,
        "charts": {
            "traffic": traffic_series(ROOT / "data" / "sample_traffic.csv"),
            "categories": {
                "labels": [title_case(k) for k in categories],
                "values": [categories[k] for k in categories],
                "raw": categories,
            },
            "severity": {
                "labels": ["Critical", "High", "Medium"],
                "values": [severities.get(k, 0) for k in ("Critical", "High", "Medium")],
            },
            "frameworks": {
                "labels": list(frameworks),
                "values": [frameworks[k] for k in frameworks],
            },
            "confusion": {
                "matrix": evaluation["confusion_matrix"],
                "labels": evaluation["confusion_matrix_labels"],
            },
        },
        "alerts": alerts_doc["alerts"],
    }

    DASHBOARD.mkdir(parents=True, exist_ok=True)
    target = DASHBOARD / "data.js"
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    target.write_text(f"window.IDS_DASHBOARD_DATA = {encoded};\n", encoding="utf-8")
    print(f"Wrote {target} ({target.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
