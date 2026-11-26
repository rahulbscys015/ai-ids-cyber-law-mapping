"""Model-agnostic, perturbation-based explanations for individual alerts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np
import pandas as pd

from .data import (
    CATEGORICAL_FEATURES,
    FEATURE_COLUMNS,
    NUMERIC_FEATURES,
)
from .model import IDSModel

RATE_FEATURES = {
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_serror_rate",
}

COUNT_FEATURES = {
    "count",
    "srv_count",
    "dst_host_count",
    "dst_host_srv_count",
    "unique_dst_ports",
    "failed_logins",
}

BYTE_FEATURES = {"src_bytes", "dst_bytes"}


@dataclass(frozen=True)
class FeatureContribution:
    """How much one feature pushed a flow toward the anomaly decision."""

    feature: str
    value: str
    baseline: str
    contribution: float
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "feature": self.feature,
            "value": self.value,
            "normal_baseline": self.baseline,
            "contribution": round(float(self.contribution), 4),
            "reason": self.reason,
        }


def baseline_values(normal_dataset: pd.DataFrame) -> dict[str, object]:
    """Median values for numeric features and modes for categorical features."""
    if normal_dataset.empty:
        raise ValueError("Cannot calculate a baseline from an empty dataset")
    baseline: dict[str, object] = {
        feature: float(normal_dataset[feature].median()) for feature in NUMERIC_FEATURES
    }
    for feature in CATEGORICAL_FEATURES:
        modes = normal_dataset[feature].mode()
        baseline[feature] = str(modes.iloc[0]) if not modes.empty else "unknown"
    return baseline


def _display(feature: str, value: object) -> str:
    if feature in BYTE_FEATURES or feature in COUNT_FEATURES:
        return f"{float(value):,.0f}"
    if isinstance(value, str):
        return value
    return f"{float(value):.3f}" if feature in RATE_FEATURES else f"{float(value):.2f}"


def describe_feature(feature: str, value: object, baseline: object) -> str:
    """Produce a human-readable reason for a feature's contribution."""
    if feature in BYTE_FEATURES:
        reference = max(float(baseline), 1.0)
        ratio = float(value) / reference
        unit = "bytes"
        return (
            f"{feature} is {_display(feature, value)} {unit} "
            f"({ratio:.1f}x the normal baseline of {_display(feature, baseline)} {unit})"
        )
    if feature in RATE_FEATURES:
        return (
            f"{feature} is {float(value):.2f} compared with a normal baseline "
            f"of {float(baseline):.3f}"
        )
    if feature == "failed_logins":
        return (
            f"{int(float(value))} failed logins observed; normal baseline "
            f"is {int(float(baseline))}"
        )
    if feature == "unique_dst_ports":
        return (
            f"{int(float(value))} distinct destination ports contacted; "
            f"normal baseline is {int(float(baseline))}"
        )
    if feature in COUNT_FEATURES:
        return (
            f"{feature} is {int(float(value))} connections in the observation "
            f"window; normal baseline is {int(float(baseline))}"
        )
    if feature == "payload_entropy":
        return (
            f"payload entropy is {float(value):.2f} versus a normal baseline "
            f"of {float(baseline):.2f}"
        )
    if feature == "duration":
        return (
            f"session duration is {float(value):.1f}s versus a normal baseline "
            f"of {float(baseline):.1f}s"
        )
    if feature in CATEGORICAL_FEATURES:
        return f"{feature} is '{value}' while typical traffic uses '{baseline}'"
    return f"{feature} deviates from its normal baseline of {baseline}"


def explain_records(
    model: IDSModel,
    records: pd.DataFrame,
    normal_dataset: pd.DataFrame,
    top_k: int = 5,
) -> list[list[FeatureContribution]]:
    """Explain each record by measuring score change when a feature is reset.

    A positive contribution means the observed feature value increased the
    anomaly score relative to benign behaviour. This works with any model that
    exposes :meth:`IDSModel.score` and needs no access to model internals.
    """
    if records.empty:
        return []

    baseline = baseline_values(normal_dataset)
    original_scores = model.score(records)

    contributions: dict[str, np.ndarray] = {}
    for feature in FEATURE_COLUMNS:
        perturbed = records.copy()
        perturbed[feature] = baseline[feature]
        contributions[feature] = original_scores - model.score(perturbed)

    explanations: list[list[FeatureContribution]] = []
    for position in range(len(records)):
        row = records.iloc[position]
        candidates = [
            FeatureContribution(
                feature=feature,
                value=_display(feature, row[feature]),
                baseline=_display(feature, baseline[feature]),
                contribution=float(contributions[feature][position]),
                reason=describe_feature(feature, row[feature], baseline[feature]),
            )
            for feature in FEATURE_COLUMNS
        ]
        positive = [item for item in candidates if item.contribution > 0]
        pool = positive if positive else candidates
        ranked = sorted(pool, key=lambda item: abs(item.contribution), reverse=True)
        explanations.append(ranked[: max(1, top_k)])
    return explanations


def format_explanation(contributions: Sequence[FeatureContribution]) -> str:
    """Render a one-paragraph explanation suitable for an analyst."""
    if not contributions:
        return "No individual feature dominated this decision."
    return "Primary drivers: " + "; ".join(item.reason for item in contributions) + "."
