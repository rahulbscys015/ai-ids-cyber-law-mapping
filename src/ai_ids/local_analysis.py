"""Source-aware analysis, dashboard payload building and one-click report bundles."""

from __future__ import annotations

import json
import math
import platform
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from .alerting import save_reports
from .blocking import firewall_commands, load_rules
from .config import PROJECT_ROOT, Settings
from .data import ATTACK_COLUMN, FEATURE_COLUMNS, LABEL_COLUMN
from .law_mapping import LawMappingEngine
from .model import IDSModel
from .pipeline import run_detection
from .sniffer import EXTRA_COLUMNS, PORT_SERVICES

SOURCE_CONFIG: dict[str, dict[str, Any]] = {
    "sample": {
        "label": "Sample dataset",
        "csv": PROJECT_ROOT / "data" / "sample_traffic.csv",
        "model": PROJECT_ROOT / "models",
        "alerts": [
            PROJECT_ROOT / "outputs" / "alerts.json",
            PROJECT_ROOT / "outputs" / "sample_reports" / "alerts.json",
        ],
        "evaluation": [PROJECT_ROOT / "outputs" / "evaluation.json"],
        "description": "Deterministic synthetic flows covering all seven modelled categories.",
        "ground_truth": True,
    },
    "real": {
        "label": "Real public dataset",
        "csv": PROJECT_ROOT / "data" / "real_traffic.csv",
        "model": PROJECT_ROOT / "models" / "real",
        "alerts": [
            PROJECT_ROOT / "outputs" / "real_alerts.json",
            PROJECT_ROOT / "outputs" / "real_reports" / "alerts.json",
        ],
        "evaluation": [PROJECT_ROOT / "outputs" / "real_evaluation.json"],
        "description": "NSL-KDD flows mapped into the project's 21-feature schema.",
        "ground_truth": True,
    },
    "live": {
        "label": "Live local traffic",
        "csv": PROJECT_ROOT / "data" / "live_traffic.csv",
        "model": PROJECT_ROOT / "models",
        "alerts": [
            PROJECT_ROOT / "outputs" / "live_alerts.json",
            PROJECT_ROOT / "outputs" / "live_reports" / "alerts.json",
        ],
        "evaluation": [PROJECT_ROOT / "outputs" / "evaluation.json"],
        "description": "Flows aggregated from a local Scapy capture. No ground-truth labels exist.",
        "ground_truth": False,
    },
}

DISCLAIMER = (
    "Indicative technical triage only. Legal mappings are not legal advice. "
    "Live traffic has no ground truth; live alerts use bounded relative triage "
    "and performance figures shown in live mode come from the reference model evaluation."
)


def sources() -> list[str]:
    return list(SOURCE_CONFIG)


def _empty_frame() -> pd.DataFrame:
    columns = FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_COLUMN] + EXTRA_COLUMNS
    return pd.DataFrame(columns=columns)


def _first_existing(paths: list[Path]) -> Path | None:
    for path in paths:
        if path.exists():
            return path
    return None


def _find_output(source: str, kind: str) -> Path | None:
    config = SOURCE_CONFIG[source]
    candidates = list(config.get(kind, []))
    if kind == "evaluation":
        candidates.extend(sorted((PROJECT_ROOT / "outputs").glob(f"*_{source}_evaluation.json")))
        candidates.append(PROJECT_ROOT / "outputs" / f"{source}_reports" / f"{source}_evaluation.json")
    extra_patterns = {
        "alerts": ["*alerts*.json", "*report*.json"],
        "evaluation": ["*evaluation*.json", "*metrics*.json"],
    }
    outputs = PROJECT_ROOT / "outputs"
    for pattern in extra_patterns.get(kind, []):
        candidates.extend(sorted(outputs.glob(pattern)))
    if source != "sample":
        candidates = [
            path for path in candidates
            if source in path.name.lower() or f"{source}_reports" in str(path).lower()
        ]
    return _first_existing(candidates)


def _synthetic_metadata(frame: pd.DataFrame, source: str) -> pd.DataFrame:
    result = frame.copy()
    count = len(result)
    base = datetime.now(timezone.utc).replace(microsecond=0)
    services = result["service"].astype(str) if "service" in result else pd.Series(["other"] * count)
    protocols = result["protocol_type"].astype(str) if "protocol_type" in result else pd.Series(["tcp"] * count)

    def ip_for(index: int, offset: int) -> str:
        return f"{198 + offset}.18.{(index // 254) % 256}.{(index % 254) + 1}"

    result["src_ip"] = [ip_for(i, 0) for i in range(count)]
    result["dst_ip"] = [ip_for(i, 1) for i in range(count)]
    result["src_port"] = [49152 + (i % 16000) for i in range(count)]
    result["dst_port"] = [next((port for port, name in PORT_SERVICES.items() if name == service), 443) for service in services]
    result["protocol"] = protocols.str.lower()
    result["service"] = services
    result["flag"] = result["flag"].astype(str) if "flag" in result else "SF"
    result["timestamp"] = [(base.replace(second=i % 60)).isoformat(timespec="seconds") for i in range(count)]
    result["packet_count"] = 1
    result["blocked"] = False
    result["matched_rules"] = ""
    result["info"] = [
        f"{str(protocol).upper()} {src}:{sport} > {dst}:{dport}"
        for protocol, src, sport, dst, dport in zip(
            result["protocol"], result["src_ip"], result["src_port"],
            result["dst_ip"], result["dst_port"],
        )
    ]
    if LABEL_COLUMN not in result:
        result[LABEL_COLUMN] = "normal"
    if ATTACK_COLUMN not in result:
        result[ATTACK_COLUMN] = "unknown"
    return result


def load_flows(source: str, apply_rules: bool = True) -> pd.DataFrame:
    """Load a source CSV and enrich it with Wireshark-style metadata."""
    if source not in SOURCE_CONFIG:
        raise ValueError(f"unknown source: {source}")
    path = SOURCE_CONFIG[source]["csv"]
    if not path.exists():
        return _empty_frame()
    frame = pd.read_csv(path, low_memory=False)
    needs_metadata = any(column not in frame.columns for column in EXTRA_COLUMNS)
    if needs_metadata:
        frame = _synthetic_metadata(frame, source)
    else:
        if LABEL_COLUMN not in frame.columns:
            frame[LABEL_COLUMN] = "normal"
        if ATTACK_COLUMN not in frame.columns:
            frame[ATTACK_COLUMN] = "unknown"
    if apply_rules:
        rules = load_rules()
        # With no rules the per-row Python loop is pure overhead. Large real
        # datasets have 28,000 rows, so skipping it keeps source switching fast.
        if rules:
            for index, row in frame.iterrows():
                already = bool(row.get("blocked", False))
                matched = str(row.get("matched_rules") or "")
                values = row.to_dict()
                blocked, ids = _evaluate(values, rules)
                frame.at[index, "blocked"] = already or blocked
                if ids:
                    frame.at[index, "matched_rules"] = ",".join(
                        sorted(set(filter(None, [matched, *ids])))
                    )
    return frame


def _evaluate(values: dict[str, Any], rules: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    from .blocking import evaluate_flow
    return evaluate_flow(values, rules)


def _default_evaluation() -> dict[str, Any]:
    return {
        "precision": 0.0, "recall": 0.0, "f1": 0.0, "accuracy": 0.0,
        "category_accuracy_on_flagged": 0.0,
        "confusion_matrix": [[0, 0], [0, 0]],
        "confusion_matrix_labels": ["normal", "anomaly"],
        "note": "No held-out evaluation is available for this source.",
    }


def _load_json(path: Path | None) -> dict[str, Any] | None:
    if not path:
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def analyze_source(
    source: str,
    max_alerts: int = 200,
    model_dir: Path | str | None = None,
    frame_override: pd.DataFrame | None = None,
) -> dict[str, Any]:
    """Score a source CSV, persist reports and return generated paths."""
    if source not in SOURCE_CONFIG:
        raise ValueError(f"unknown source: {source}")
    if frame_override is not None:
        frame = frame_override.copy()
        if LABEL_COLUMN not in frame.columns:
            frame[LABEL_COLUMN] = "normal"
        if ATTACK_COLUMN not in frame.columns:
            frame[ATTACK_COLUMN] = "unknown"
    else:
        frame = load_flows(source, apply_rules=False)
    if frame.empty:
        raise ValueError(f"No flows available for source '{source}'. Capture traffic or choose another source.")
    config = SOURCE_CONFIG[source]
    model_path = Path(model_dir) if model_dir else config["model"]
    if not (model_path / "ids_model.joblib").exists():
        raise ValueError(f"Model bundle not found at {model_path}")
    model = IDSModel.load(model_path)
    settings = Settings.load()
    normal = frame[frame[LABEL_COLUMN].astype(str).str.lower() == "normal"]
    if len(normal) < 10:
        normal = frame
    relative_top = None
    if source == "live" and settings.live_triage_enabled:
        # Local captures usually contain only benign traffic, so the calibrated
        # threshold can produce no alerts. Flag a small, bounded relative triage
        # queue instead and label it clearly as relative_live.
        relative_top = max(
            1,
            min(
                int(settings.live_triage_top_n),
                math.ceil(len(frame) * float(settings.live_triage_percent)),
            ),
        )
    result = run_detection(
        dataset=frame,
        model=model,
        normal_dataset=normal,
        settings=settings,
        law_engine=LawMappingEngine(),
        max_alerts=max_alerts,
        relative_top=relative_top,
    )
    output_dir = PROJECT_ROOT / "outputs" / f"{source}_reports"
    prefix = f"{source}_"
    paths = save_reports(result.alerts, result.summary, DISCLAIMER, output_dir)
    scored_path = output_dir / f"{prefix}scored_flows.csv"
    result.scored.to_csv(scored_path, index=False)

    evaluation_path = output_dir / f"{prefix}evaluation.json"
    reference = _load_json(_find_output("sample", "evaluation")) or _default_evaluation()
    if source == "real":
        real_eval = _find_output("real", "evaluation")
        if real_eval:
            reference = _load_json(real_eval) or reference
    evaluation = dict(reference)
    evaluation["source"] = source
    if not config.get("ground_truth"):
        evaluation["note"] = (
            "Live traffic has no ground truth; alerts use bounded relative triage "
            "and performance figures are reference-model metrics."
        )
    evaluation_path.write_text(json.dumps(evaluation, indent=2) + "\n", encoding="utf-8")
    paths["scored"] = scored_path
    paths["evaluation"] = evaluation_path
    return {
        "source": source,
        "summary": result.summary,
        "paths": {key: str(value) for key, value in paths.items()},
    }


def traffic_series(frame: pd.DataFrame) -> dict[str, Any]:
    """Bucket flows into a compact time/order series for charts."""
    total = len(frame)
    if total == 0:
        return {"labels": [], "attacks": [], "normal": []}
    bucket = 100 if total > 3000 else max(1, math.ceil(total / 30))
    labels: list[str] = []
    attacks: list[int] = []
    normal: list[int] = []
    bucket_total = 0
    bucket_attacks = 0
    for number, (_, row) in enumerate(frame.iterrows(), start=1):
        label = str(row.get(LABEL_COLUMN, "normal")).lower()
        is_attack = label not in ("normal", "") or str(row.get("predicted_severity", "")).lower() in ("high", "critical")
        bucket_total += 1
        bucket_attacks += int(is_attack)
        if bucket_total == bucket:
            labels.append(f"{number - bucket + 1}-{number}")
            attacks.append(bucket_attacks)
            normal.append(bucket_total - bucket_attacks)
            bucket_total = 0
            bucket_attacks = 0
    if bucket_total:
        labels.append(f"{total - bucket_total + 1}-{total}")
        attacks.append(bucket_attacks)
        normal.append(bucket_total - bucket_attacks)
    return {"labels": labels, "attacks": attacks, "normal": normal}


def _value_counts(frame: pd.DataFrame, column: str, limit: int = 10) -> dict[str, int]:
    if column not in frame.columns or frame.empty:
        return {}
    counts = frame[column].fillna("unknown").astype(str).value_counts().head(limit)
    return {str(key): int(value) for key, value in counts.items()}


def build_payload(
    source: str,
    traffic_limit: int = 2500,
    frame_override: pd.DataFrame | None = None,
) -> dict[str, Any]:
    """Build the dashboard payload for one data source.

    ``frame_override`` lets the local server render in-memory live flows while a
    capture is still running, before they are flushed to CSV.
    """
    if source not in SOURCE_CONFIG:
        raise ValueError(f"unknown source: {source}")
    config = SOURCE_CONFIG[source]
    alerts_doc = _load_json(_find_output(source, "alerts")) or {"alerts": [], "summary": {}}
    evaluation = _load_json(_find_output(source, "evaluation")) or _default_evaluation()
    summary = alerts_doc.get("summary", {}) or {}
    if frame_override is not None:
        frame = frame_override.copy()
        if LABEL_COLUMN not in frame.columns:
            frame[LABEL_COLUMN] = "normal"
        if ATTACK_COLUMN not in frame.columns:
            frame[ATTACK_COLUMN] = "unknown"
    else:
        frame = load_flows(source)
    flows = frame.head(traffic_limit).copy() if traffic_limit else frame

    flow_records: list[dict[str, Any]] = []
    for number, (_, row) in enumerate(flows.iterrows(), start=1):
        record = {
            "no": int(row.name) + 1 if isinstance(row.name, (int, float)) else number,
            "rowIndex": int(row.name) if isinstance(row.name, (int, float)) else number - 1,
            "timestamp": str(row.get("timestamp", "")),
            "src_ip": str(row.get("src_ip", "")),
            "dst_ip": str(row.get("dst_ip", "")),
            "src_port": int(row.get("src_port") or 0),
            "dst_port": int(row.get("dst_port") or 0),
            "protocol": str(row.get("protocol") or row.get("protocol_type") or "unknown").upper(),
            "service": str(row.get("service", "unknown")),
            "length": round(float(row.get("src_bytes", 0)) + float(row.get("dst_bytes", 0)), 2),
            "info": str(row.get("info", ""))[:240],
            "label": str(row.get(LABEL_COLUMN, "normal")),
            "attack_type": str(row.get(ATTACK_COLUMN, "unknown")),
            "blocked": bool(row.get("blocked", False)),
            "matched_rules": str(row.get("matched_rules", "")),
            "flag": str(row.get("flag", "")),
            "features": {column: row.get(column, "") for column in FEATURE_COLUMNS},
        }
        flow_records.append(record)

    severity = summary.get("severity_counts", {}) or {}
    categories = summary.get("category_counts", {}) or {}
    frameworks = summary.get("framework_counts", {}) or {}
    protocol_counts = _value_counts(frame, "protocol", 10)
    service_counts = _value_counts(frame, "service", 10)
    talkers = _value_counts(frame, "src_ip", 8)
    ports = _value_counts(frame, "dst_port", 10)

    return {
        "meta": {
            "generatedAt": summary.get("generated_at", datetime.now(timezone.utc).isoformat(timespec="seconds")),
            "totalFlows": int(summary.get("total_flows", len(frame))),
            "flaggedFlows": int(summary.get("flagged_flows", 0)),
            "anomalyRate": float(summary.get("anomaly_rate", 0.0)),
            "threshold": float(summary.get("threshold", 0.0)),
            "alertsReported": int(summary.get("alerts_reported", len(alerts_doc.get("alerts", [])))),
            "triageMode": str(summary.get("triage_mode", "")),
            "model": summary.get("model", {}),
            "disclaimer": alerts_doc.get("disclaimer", DISCLAIMER),
            "repoUrl": "https://github.com/rahulbscys015/ai-ids-cyber-law-mapping",
            "profileUrl": "https://github.com/rahulbscys015",
            "source": source,
            "sourceLabel": config["label"],
            "sourceDescription": config["description"],
            "groundTruth": bool(config["ground_truth"]),
            "csvPath": str(config["csv"]),
            "modelPath": str(config["model"]),
            "flowsAvailable": len(frame),
            "flowsInTable": len(flow_records),
            "blockedFlows": int(frame["blocked"].sum()) if "blocked" in frame else 0,
        },
        "metrics": evaluation,
        "charts": {
            "traffic": traffic_series(frame),
            "categories": {
                "labels": [key.replace("_", " ").title() for key in categories],
                "values": list(categories.values()),
                "raw": categories,
            },
            "severity": {
                "labels": ["Critical", "High", "Medium"],
                "values": [severity.get(key, 0) for key in ("Critical", "High", "Medium")],
            },
            "frameworks": {"labels": list(frameworks), "values": list(frameworks.values())},
            "confusion": {
                "matrix": evaluation.get("confusion_matrix", [[0, 0], [0, 0]]),
                "labels": evaluation.get("confusion_matrix_labels", ["normal", "anomaly"]),
            },
            "protocols": {"labels": list(protocol_counts), "values": list(protocol_counts.values())},
            "services": {"labels": list(service_counts), "values": list(service_counts.values())},
            "talkers": {"labels": list(talkers), "values": list(talkers.values())},
            "ports": {"labels": list(ports), "values": list(ports.values())},
        },
        "alerts": alerts_doc.get("alerts", []),
        "flows": flow_records,
    }


def generate_report_bundle(source: str) -> dict[str, Any]:
    """Create one-click logs, reports, firewall commands and a ZIP bundle."""
    analysis = analyze_source(source)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_dir = PROJECT_ROOT / "outputs" / "reports" / f"{source}_{stamp}"
    report_dir.mkdir(parents=True, exist_ok=True)
    paths = {key: Path(value) for key, value in analysis["paths"].items()}
    for key in ("json", "markdown", "html", "scored", "evaluation"):
        origin = paths.get(key)
        if origin and origin.exists():
            shutil.copy2(origin, report_dir / origin.name)

    block_log = PROJECT_ROOT / "outputs" / "block_log.jsonl"
    if block_log.exists():
        shutil.copy2(block_log, report_dir / "block_log.jsonl")

    rules = load_rules()
    commands: list[str] = []
    sysplatform = platform.system().lower()
    for rule in rules:
        commands.append(f"# {rule.get('id')} {rule.get('field')} {rule.get('value')}")
        commands.extend(firewall_commands(rule, sysplatform))
    (report_dir / "firewall_commands.txt").write_text("\n".join(commands) + "\n", encoding="utf-8")

    summary = analysis["summary"]
    summary_lines = [
        "AI-IDS local analysis summary",
        f"Generated: {summary.get('generated_at')}",
        f"Source: {source}",
        f"Flows analysed: {summary.get('total_flows', 0)}",
        f"Flagged flows: {summary.get('flagged_flows', 0)}",
        f"Anomaly rate: {summary.get('anomaly_rate', 0):.2%}",
        f"Decision threshold: {summary.get('threshold', 0):.4f}",
        f"Block rules configured: {len(rules)}",
        "Legal mapping is indicative technical triage only and is not legal advice.",
    ]
    (report_dir / "analysis_summary.txt").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")

    zip_path = report_dir.with_suffix(".zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in sorted(report_dir.iterdir()):
            if item.is_file():
                archive.write(item, arcname=item.name)

    latest = PROJECT_ROOT / "outputs" / "latest_report.json"
    latest.write_text(
        json.dumps({
            "source": source,
            "folder": str(report_dir.relative_to(PROJECT_ROOT)),
            "zip": str(zip_path.relative_to(PROJECT_ROOT)),
            "generated_at": summary.get("generated_at"),
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    return {
        "source": source,
        "folder": str(report_dir),
        "zip": str(zip_path),
        "download": f"/api/download?name={zip_path.name}",
        "files": sorted(item.name for item in report_dir.iterdir() if item.is_file()),
    }
