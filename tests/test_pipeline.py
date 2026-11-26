"""End-to-end tests for detection and reporting."""

from __future__ import annotations

import json

from ai_ids.alerting import save_reports
from ai_ids.data import generate_dataset
from ai_ids.model import IDSModel
from ai_ids.pipeline import run_detection


def test_pipeline_produces_enriched_alerts() -> None:
    dataset = generate_dataset(n_normal=300, n_per_attack=30, seed=11)
    model = IDSModel().fit(dataset)
    normal = dataset[dataset["label"] == "normal"]
    result = run_detection(dataset, model, normal)

    assert result.summary["total_flows"] == len(dataset)
    assert result.summary["flagged_flows"] > 0
    assert result.alerts
    assert {"dos", "probe", "r2l", "u2r", "c2_beacon", "exfiltration"}.issubset(
        set(result.summary["category_counts"])
    )
    for alert in result.alerts:
        assert alert.explanations
        assert alert.compliance_mappings
        assert alert.mitre_techniques
        assert alert.response_actions


def test_reports_are_written(tmp_path) -> None:
    dataset = generate_dataset(n_normal=200, n_per_attack=20, seed=13)
    model = IDSModel().fit(dataset)
    result = run_detection(dataset, model, max_alerts=5)
    paths = save_reports(result.alerts, result.summary, "test disclaimer", tmp_path)

    assert all(path.exists() for path in paths.values())
    assert "test disclaimer" in paths["html"].read_text(encoding="utf-8")
    assert "AI-Based Intrusion Detection" in paths["markdown"].read_text(encoding="utf-8")
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert len(payload["alerts"]) == len(result.alerts)
    assert payload["summary"]["total_flows"] == len(dataset)


def test_max_alerts_caps_reported_alerts() -> None:
    dataset = generate_dataset(n_normal=200, n_per_attack=20, seed=17)
    model = IDSModel().fit(dataset)
    result = run_detection(dataset, model, max_alerts=3)
    assert len(result.alerts) == 3
    assert result.summary["flagged_flows"] > 3
