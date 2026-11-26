"""Tests for perturbation-based explanations."""

from __future__ import annotations

import pytest

from ai_ids.data import FEATURE_COLUMNS, generate_dataset
from ai_ids.explain import baseline_values, explain_records, format_explanation
from ai_ids.model import IDSModel


@pytest.fixture(scope="module")
def setup() -> tuple:
    dataset = generate_dataset(n_normal=300, n_per_attack=30, seed=5)
    normal = dataset[dataset["label"] == "normal"]
    model = IDSModel().fit(dataset)
    return model, normal, dataset[dataset["attack_type"] == "dos"].head(3)


def test_baseline_values(setup) -> None:
    _, normal, _ = setup
    baseline = baseline_values(normal)
    assert set(baseline) == set(FEATURE_COLUMNS)
    assert 0 <= baseline["serror_rate"] <= 1


def test_explanations_are_ranked_and_readable(setup) -> None:
    model, normal, attacks = setup
    explanations = explain_records(model, attacks, normal, top_k=5)
    assert len(explanations) == len(attacks)
    for items in explanations:
        assert 1 <= len(items) <= 5
        assert all(item.feature in FEATURE_COLUMNS for item in items)
        assert any(item.contribution > 0 for item in items)
        assert "Primary drivers" in format_explanation(items)

    top_features = {item.feature for item in explanations[0]}
    assert top_features.intersection({"count", "srv_count", "serror_rate", "dst_host_count"})


def test_empty_records(setup) -> None:
    model, normal, _ = setup
    assert explain_records(model, normal.head(0), normal) == []
