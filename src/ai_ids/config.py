"""Configuration loading for the IDS project."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    """Runtime settings loaded from ``config/detection.json``."""

    anomaly_threshold_quantile: float = 0.99
    random_seed: int = 42
    max_explanation_features: int = 5
    classifier_confidence_threshold: float = 0.75
    live_triage_enabled: bool = True
    live_triage_top_n: int = 10
    live_triage_percent: float = 0.02
    severity_rules: dict[str, Any] = field(default_factory=dict)
    response_actions: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None = None) -> "Settings":
        source = Path(path) if path else PROJECT_ROOT / "config" / "detection.json"
        data = json.loads(source.read_text(encoding="utf-8"))
        return cls(
            anomaly_threshold_quantile=float(
                data.get("anomaly_threshold_quantile", 0.99)
            ),
            random_seed=int(data.get("random_seed", 42)),
            max_explanation_features=int(data.get("max_explanation_features", 5)),
            classifier_confidence_threshold=float(
                data.get("classifier_confidence_threshold", 0.75)
            ),
            live_triage_enabled=bool(data.get("live_triage_enabled", True)),
            live_triage_top_n=int(data.get("live_triage_top_n", 10)),
            live_triage_percent=float(data.get("live_triage_percent", 0.02)),
            severity_rules=dict(data.get("severity_rules", {})),
            response_actions={
                str(k): list(v) for k, v in data.get("response_actions", {}).items()
            },
        )


def load_json(path: Path | str) -> Any:
    """Read a UTF-8 JSON document from *path*."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
