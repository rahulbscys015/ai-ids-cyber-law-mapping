"""Tests for training, prediction and model persistence."""

from __future__ import annotations

import numpy as np
import pytest

from ai_ids.data import generate_dataset
from ai_ids.model import IDSModel
from ai_ids.pipeline import run_detection


@pytest.fixture(scope="module")
def trained_model() -> tuple:
    dataset = generate_dataset(n_normal=300, n_per_attack=30, seed=3)
    return dataset, IDSModel().fit(dataset)


def test_prediction_shapes_and_sources(trained_model) -> None:
    dataset, model = trained_model
    prediction = model.predict(dataset)
    assert len(prediction.anomaly_scores) == len(dataset)
    assert len(prediction.is_anomaly) == len(dataset)
    assert {"isolation_forest", "classifier", "both", "none"}.issuperset(
        set(prediction.detection_sources)
    )
    assert prediction.is_anomaly.sum() > 0


def test_relative_top_creates_bounded_live_triage(trained_model) -> None:
    dataset, model = trained_model
    live_like = dataset[dataset["label"] == "normal"].head(30)
    triage = model.predict(live_like, relative_top=3)
    assert int(triage.is_anomaly.sum()) == 3
    assert "relative_live" in set(triage.detection_sources)
    assert triage.threshold < model.threshold


def test_pipeline_labels_relative_live_triage(trained_model) -> None:
    dataset, model = trained_model
    live_like = dataset[dataset["label"] == "normal"].head(30)
    result = run_detection(live_like, model, live_like, max_alerts=10, relative_top=3)
    assert result.summary["triage_mode"] == "relative_live"
    assert len(result.alerts) >= 3
    assert all(
        alert.threshold == pytest.approx(result.summary["threshold"])
        for alert in result.alerts
    )


def test_save_load_roundtrip(trained_model, tmp_path) -> None:
    dataset, model = trained_model
    model.save(tmp_path)
    restored = IDSModel.load(tmp_path)
    assert restored.threshold == pytest.approx(model.threshold)
    np.testing.assert_allclose(restored.score(dataset), model.score(dataset))


def test_unfitted_model_raises() -> None:
    with pytest.raises(RuntimeError):
        IDSModel().score(generate_dataset(n_normal=50, n_per_attack=5))


def test_training_requires_normal_traffic() -> None:
    dataset = generate_dataset(n_normal=300, n_per_attack=30)
    attack_only = dataset[dataset["label"] == "anomaly"]
    with pytest.raises(ValueError, match="normal flows"):
        IDSModel().fit(attack_only)
