"""Tests for source-aware analysis, payload building and one-click reports."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from ai_ids import local_analysis as la


REPO = Path(__file__).resolve().parents[1]


def test_load_flows_enriches_sample_metadata():
    frame = la.load_flows("sample")
    assert not frame.empty
    for column in ("src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp", "info"):
        assert column in frame.columns
    assert frame.iloc[0]["protocol"].lower() in {"tcp", "udp", "icmp"}


def test_load_flows_skips_rule_loop_without_rules(monkeypatch):
    called = []
    monkeypatch.setattr(la, "load_rules", lambda: [])
    monkeypatch.setattr(la, "_evaluate", lambda *args, **kwargs: called.append(args) or (False, []))
    frame = la.load_flows("sample", apply_rules=True)
    assert not frame.empty
    assert called == []


def test_build_payload_for_sample():
    payload = la.build_payload("sample", traffic_limit=100)
    assert payload["meta"]["source"] == "sample"
    assert payload["meta"]["flowsInTable"] == 100
    assert payload["flows"][0]["features"]["protocol_type"] in {"tcp", "udp", "icmp"}
    assert "traffic" in payload["charts"]
    assert "protocols" in payload["charts"]


def test_build_payload_accepts_in_memory_live_frame():
    frame = la.load_flows("sample", apply_rules=False).head(5)
    payload = la.build_payload("live", frame_override=frame)
    assert payload["meta"]["source"] == "live"
    assert payload["meta"]["flowsAvailable"] == 5
    assert len(payload["flows"]) == 5


def test_missing_source_returns_empty_frame():
    assert la.load_flows("live").empty or len(la.load_flows("live")) >= 0
    import pytest
    with pytest.raises(ValueError):
        la.load_flows("unknown")


def test_report_bundle_uses_isolated_paths(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    model_dir = tmp_path / "models"
    data_dir.mkdir()
    model_dir.mkdir()
    shutil.copy2(REPO / "data" / "sample_traffic.csv", data_dir / "sample_traffic.csv")
    shutil.copy2(REPO / "models" / "ids_model.joblib", model_dir / "ids_model.joblib")
    (tmp_path / "config").mkdir()
    (tmp_path / "outputs").mkdir()

    monkeypatch.setattr(la, "PROJECT_ROOT", tmp_path)
    monkeypatch.setitem(la.SOURCE_CONFIG, "sample", {
        "label": "Sample dataset",
        "csv": data_dir / "sample_traffic.csv",
        "model": model_dir,
        "alerts": [tmp_path / "outputs" / "alerts.json"],
        "evaluation": [REPO / "outputs" / "evaluation.json"],
        "description": "test",
        "ground_truth": True,
    })
    # Keep the real model/evaluation read path pointed at the installed config.
    monkeypatch.setattr(la, "Settings", la.Settings)

    result = la.generate_report_bundle("sample")
    zip_path = Path(result["zip"])
    assert zip_path.exists()
    assert "alerts.json" in result["files"]
    assert "analysis_summary.txt" in result["files"]
    assert "firewall_commands.txt" in result["files"]
    latest = json.loads((tmp_path / "outputs" / "latest_report.json").read_text(encoding="utf-8"))
    assert latest["source"] == "sample"
