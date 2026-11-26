"""End-to-end detection, explanation and legal-mapping pipeline."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

import numpy as np
import pandas as pd

from .alerting import Alert
from .config import Settings
from .data import ATTACK_COLUMN, ATTACK_DESCRIPTIONS, FEATURE_COLUMNS, LABEL_COLUMN
from .explain import explain_records, format_explanation
from .law_mapping import LawMappingEngine, framework_counts
from .model import IDSModel


@dataclass
class DetectionResult:
    """Alerts, aggregate statistics and the scored input dataset."""

    alerts: list[Alert]
    summary: dict[str, Any]
    scored: pd.DataFrame


def _serialisable(value: Any) -> Any:
    if isinstance(value, np.generic):
        value = value.item()
    if isinstance(value, float):
        return round(value, 4)
    return value


def run_detection(
    dataset: pd.DataFrame,
    model: IDSModel,
    normal_dataset: pd.DataFrame | None = None,
    settings: Settings | None = None,
    law_engine: LawMappingEngine | None = None,
    max_alerts: int | None = None,
    relative_top: int | None = None,
    relative_quantile: float | None = None,
    threshold_override: float | None = None,
) -> DetectionResult:
    """Detect, explain and map anomalies in *dataset*."""
    settings = settings or Settings.load()
    law_engine = law_engine or LawMappingEngine()
    prediction = model.predict(
        dataset,
        threshold_override=threshold_override,
        relative_top=relative_top,
        relative_quantile=relative_quantile,
    )

    scored = dataset.copy()
    records = prediction.as_records()
    for column in (
        "anomaly_score",
        "is_anomaly",
        "attack_type",
        "confidence",
        "severity",
        "detection_source",
    ):
        scored[column] = [record[column] for record in records]

    flagged = np.flatnonzero(prediction.is_anomaly)
    baseline = normal_dataset
    if baseline is None or baseline.empty:
        mask = dataset[LABEL_COLUMN].astype(str).str.lower() == "normal"
        baseline = dataset[mask] if int(mask.sum()) >= 10 else dataset

    severities: dict[str, int] = {}
    categories: dict[str, int] = {}
    all_framework_counts: dict[str, int] = {}

    for index in flagged:
        attack = str(prediction.attack_types[index])
        severity = str(prediction.severities[index])
        severities[severity] = severities.get(severity, 0) + 1
        categories[attack] = categories.get(attack, 0) + 1
        mappings = law_engine.mappings_for(
            attack,
            {column: _serialisable(dataset.iloc[index][column]) for column in FEATURE_COLUMNS},
        )
        for framework, count in framework_counts(mappings).items():
            all_framework_counts[framework] = all_framework_counts.get(framework, 0) + count

    selected = flagged[:max_alerts] if max_alerts else flagged
    selected_frame = dataset.iloc[selected].reset_index(drop=True)
    explanations = explain_records(
        model,
        selected_frame,
        baseline,
        top_k=settings.max_explanation_features,
    )

    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    alerts: list[Alert] = []
    for position, index in enumerate(selected):
        attack = str(prediction.attack_types[index])
        features = {
            column: _serialisable(dataset.iloc[index][column])
            for column in FEATURE_COLUMNS
        }
        mappings = law_engine.mappings_for(attack, features)
        mapping_dicts = [mapping.to_dict() for mapping in mappings]
        technique_refs = [
            mapping.reference
            for mapping in mappings
            if mapping.framework == "MITRE ATT&CK"
        ]
        explanation_items = [
            item.to_dict() for item in explanations[position]
        ] if position < len(explanations) else []
        alerts.append(
            Alert(
                alert_id=f"IDS-{int(index):05d}",
                timestamp=generated_at,
                row_index=int(index),
                anomaly_score=round(float(prediction.anomaly_scores[index]), 4),
                threshold=round(float(prediction.threshold), 4),
                severity=str(prediction.severities[index]),
                detection_source=str(prediction.detection_sources[index]),
                attack_type=attack,
                attack_description=ATTACK_DESCRIPTIONS.get(
                    attack, "Unclassified anomalous behaviour"
                ),
                classifier_confidence=round(float(prediction.confidences[index]), 4),
                features=features,
                explanations=explanation_items,
                explanation_text=format_explanation(explanations[position])
                if position < len(explanations)
                else "Explanation not generated for this alert.",
                mitre_techniques=technique_refs,
                compliance_mappings=mapping_dicts,
                response_actions=law_engine.response_actions_for(attack)
                or list(settings.response_actions.get(attack, [])),
            )
        )

    summary: dict[str, Any] = {
        "generated_at": generated_at,
        "total_flows": int(len(dataset)),
        "flagged_flows": int(len(flagged)),
        "anomaly_rate": round(float(len(flagged) / max(len(dataset), 1)), 4),
        "threshold": round(float(prediction.threshold), 4),
        "triage_mode": (
            "relative_live"
            if (relative_top or relative_quantile or threshold_override is not None)
            else "calibrated"
        ),
        "severity_counts": dict(sorted(severities.items())),
        "category_counts": dict(sorted(categories.items())),
        "framework_counts": dict(sorted(all_framework_counts.items())),
        "alerts_reported": len(alerts),
        "model": dict(model.metadata),
        "legal_disclaimer": law_engine.disclaimer,
        "labelled_rows": (
            int((dataset[ATTACK_COLUMN].astype(str).str.lower() != "normal").sum())
            if ATTACK_COLUMN in dataset.columns
            else 0
        ),
    }
    return DetectionResult(alerts=alerts, summary=summary, scored=scored)
