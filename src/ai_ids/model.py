"""Semi-supervised anomaly detector plus supervised attack-type classifier."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .data import ATTACK_COLUMN, FEATURE_COLUMNS, LABEL_COLUMN
from .features import build_preprocessor

DEFAULT_SEVERITY_RULES = {
    "category_severity": {
        "normal": "Low",
        "unknown": "Medium",
        "probe": "Medium",
        "dos": "High",
        "r2l": "High",
        "c2_beacon": "High",
        "u2r": "Critical",
        "exfiltration": "Critical",
    },
    "critical_score_multiplier": 1.6,
    "high_score_multiplier": 1.3,
}

_SEVERITY_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
_ORDER_TO_SEVERITY = {value: key for key, value in _SEVERITY_ORDER.items()}

MODEL_FILENAME = "ids_model.joblib"


@dataclass(frozen=True)
class PredictionResult:
    """Vectorised predictions for a batch of network flows."""

    anomaly_scores: np.ndarray
    is_anomaly: np.ndarray
    attack_types: np.ndarray
    confidences: np.ndarray
    severities: np.ndarray
    detection_sources: np.ndarray
    threshold: float = 0.0

    def as_records(self) -> list[dict[str, object]]:
        """Convert to a list of plain dictionaries."""
        return [
            {
                "anomaly_score": round(float(score), 4),
                "is_anomaly": bool(flag),
                "attack_type": str(attack),
                "confidence": round(float(confidence), 4),
                "severity": str(severity),
                "detection_source": str(source),
            }
            for score, flag, attack, confidence, severity, source in zip(
                self.anomaly_scores,
                self.is_anomaly,
                self.attack_types,
                self.confidences,
                self.severities,
                self.detection_sources,
            )
        ]


class IDSModel:
    """Isolation Forest trained on benign traffic, with a labelled classifier.

    The anomaly threshold is calibrated from the anomaly scores of the benign
    training set, so no attack labels are required to set the detection limit.
    The labelled classifier only supplies an attack category for alerts that
    the Isolation Forest has already flagged.
    """

    def __init__(
        self,
        quantile: float = 0.99,
        seed: int = 42,
        severity_rules: dict[str, object] | None = None,
        classifier_confidence_threshold: float = 0.75,
    ) -> None:
        self.quantile = float(quantile)
        self.seed = int(seed)
        self.severity_rules = dict(severity_rules or DEFAULT_SEVERITY_RULES)
        self.classifier_confidence_threshold = float(classifier_confidence_threshold)
        self.preprocessor = build_preprocessor()
        self.forest = IsolationForest(
            n_estimators=200,
            contamination="auto",
            random_state=self.seed,
            n_jobs=-1,
        )
        self.classifier = RandomForestClassifier(
            n_estimators=150,
            random_state=self.seed,
            class_weight="balanced_subsample",
            n_jobs=-1,
        )
        self.threshold = 0.0
        self.classes: list[str] = []
        self.metadata: dict[str, object] = {}
        self.is_fitted = False

    def fit(self, dataset: pd.DataFrame) -> "IDSModel":
        """Fit preprocessing, anomaly detector, threshold and classifier."""
        missing = [
            column for column in FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_COLUMN]
            if column not in dataset.columns
        ]
        if missing:
            raise ValueError(f"Training data is missing columns: {', '.join(missing)}")

        normal_mask = (
            dataset[LABEL_COLUMN].astype(str).str.strip().str.lower() == "normal"
        )
        if int(normal_mask.sum()) < 10:
            raise ValueError("At least 10 normal flows are required for training")

        features = dataset[FEATURE_COLUMNS]
        transformed = self.preprocessor.fit_transform(features)
        self.forest.fit(transformed[normal_mask])

        normal_scores = -self.forest.score_samples(transformed[normal_mask])
        self.threshold = float(np.quantile(normal_scores, self.quantile))

        self.classifier.fit(transformed, dataset[ATTACK_COLUMN].astype(str))
        self.classes = [str(value) for value in self.classifier.classes_]

        self.metadata = {
            "training_rows": int(len(dataset)),
            "normal_rows": int(normal_mask.sum()),
            "attack_rows": int((~normal_mask).sum()),
            "threshold_quantile": self.quantile,
            "threshold": self.threshold,
            "feature_count": int(transformed.shape[1]),
        }
        self.is_fitted = True
        return self

    def _require_fitted(self) -> None:
        if not self.is_fitted:
            raise RuntimeError("Model is not fitted. Call fit() or load() first.")

    def score(self, dataset: pd.DataFrame) -> np.ndarray:
        """Return anomaly scores where higher means more anomalous."""
        self._require_fitted()
        transformed = self.preprocessor.transform(dataset[FEATURE_COLUMNS])
        return -self.forest.score_samples(transformed)

    def predict(
        self,
        dataset: pd.DataFrame,
        *,
        threshold_override: float | None = None,
        relative_top: int | None = None,
        relative_quantile: float | None = None,
    ) -> PredictionResult:
        """Score flows, flag anomalies and assign categories and severities.

        ``threshold_override`` lowers or raises the calibrated anomaly limit for
        a specific run. ``relative_top`` and ``relative_quantile`` add a bounded
        within-batch triage queue: the most anomalous flows in the current
        capture are flagged even when none cross the fixed model threshold. This
        is intended for live local triage, where no ground truth exists, and is
        reported separately as ``relative_live`` so it is never mistaken for a
        calibrated detection.
        """
        self._require_fitted()
        transformed = self.preprocessor.transform(dataset[FEATURE_COLUMNS])
        scores = -self.forest.score_samples(transformed)
        base_threshold = (
            float(threshold_override) if threshold_override is not None else self.threshold
        )
        anomaly_flags = scores >= base_threshold

        relative_flags = np.zeros(len(scores), dtype=bool)
        effective_threshold = base_threshold
        if relative_top is not None and int(relative_top) > 0 and len(scores):
            count = min(int(relative_top), len(scores))
            positions = np.argsort(scores)[-count:]
            relative_flags[positions] = True
            effective_threshold = min(base_threshold, float(scores[positions].min()))
        elif relative_quantile is not None and len(scores):
            cutoff = float(np.quantile(scores, float(relative_quantile)))
            relative_flags = scores >= cutoff
            effective_threshold = min(base_threshold, cutoff)

        probabilities = self.classifier.predict_proba(transformed)
        best = probabilities.argmax(axis=1)
        attacks = np.array(self.classes, dtype=object)[best]
        confidences = probabilities.max(axis=1)

        # Hybrid decision: an alert fires when the unsupervised anomaly detector
        # crosses its calibrated threshold OR the supervised classifier is
        # confidently assigns a non-normal category. Relative live triage adds a
        # third, explicitly labelled path for captures with no fixed-threshold
        # hits.
        classifier_flags = (attacks != "normal") & (
            confidences >= self.classifier_confidence_threshold
        )
        flags = anomaly_flags | classifier_flags | relative_flags
        sources = np.select(
            [
                anomaly_flags & classifier_flags,
                anomaly_flags & ~classifier_flags,
                classifier_flags & ~anomaly_flags,
                relative_flags & ~anomaly_flags & ~classifier_flags,
            ],
            ["both", "isolation_forest", "classifier", "relative_live"],
            default="none",
        )

        rules = self.severity_rules
        category_severity = rules.get("category_severity", DEFAULT_SEVERITY_RULES["category_severity"])
        critical_multiplier = float(rules.get("critical_score_multiplier", 1.6))
        high_multiplier = float(rules.get("high_score_multiplier", 1.3))

        severities: list[str] = []
        for score, attack, flagged in zip(scores, attacks, flags):
            if not flagged:
                severities.append("Low")
                continue
            category = str(attack)
            if category == "normal":
                category = "unknown"
            severity = str(category_severity.get(category, "Medium"))
            if score >= effective_threshold * critical_multiplier:
                severity = "Critical"
            elif score >= effective_threshold * high_multiplier and _SEVERITY_ORDER[severity] < 2:
                severity = "High"
            severities.append(severity)

        relative_only = relative_flags & ~anomaly_flags & ~classifier_flags
        resolved_attacks = np.where(
            (flags & (attacks == "normal")) | relative_only,
            "unknown",
            attacks,
        )

        return PredictionResult(
            anomaly_scores=scores,
            is_anomaly=flags,
            attack_types=np.asarray(resolved_attacks, dtype=object),
            confidences=confidences,
            severities=np.asarray(severities),
            detection_sources=np.asarray(sources),
            threshold=effective_threshold,
        )

    def save(self, directory: Path | str) -> Path:
        """Persist the fitted model bundle to *directory*."""
        self._require_fitted()
        target = Path(directory)
        target.mkdir(parents=True, exist_ok=True)
        payload = {
            "quantile": self.quantile,
            "seed": self.seed,
            "severity_rules": self.severity_rules,
            "classifier_confidence_threshold": self.classifier_confidence_threshold,
            "preprocessor": self.preprocessor,
            "forest": self.forest,
            "classifier": self.classifier,
            "threshold": self.threshold,
            "classes": self.classes,
            "metadata": self.metadata,
        }
        destination = target / MODEL_FILENAME
        joblib.dump(payload, destination)
        return destination

    @classmethod
    def load(cls, directory: Path | str) -> "IDSModel":
        """Load a model bundle written by :meth:`save`."""
        source = Path(directory) / MODEL_FILENAME
        payload = joblib.load(source)
        model = cls(
            quantile=payload["quantile"],
            seed=payload["seed"],
            severity_rules=payload.get("severity_rules"),
            classifier_confidence_threshold=payload.get(
                "classifier_confidence_threshold", 0.75
            ),
        )
        model.preprocessor = payload["preprocessor"]
        model.forest = payload["forest"]
        model.classifier = payload["classifier"]
        model.threshold = payload["threshold"]
        model.classes = payload["classes"]
        model.metadata = payload["metadata"]
        model.is_fitted = True
        return model
