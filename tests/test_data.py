"""Tests for dataset generation and validation."""

from __future__ import annotations

import pandas as pd
import pytest

from ai_ids.data import (
    ATTACK_COLUMN,
    ATTACK_TYPES,
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    generate_dataset,
    load_dataset,
)


def test_generate_dataset_is_deterministic() -> None:
    first = generate_dataset(n_normal=150, n_per_attack=15, seed=7)
    second = generate_dataset(n_normal=150, n_per_attack=15, seed=7)
    pd.testing.assert_frame_equal(first, second)


def test_dataset_shape_and_columns() -> None:
    dataset = generate_dataset(n_normal=120, n_per_attack=10, seed=1)
    assert len(dataset) == 120 + 6 * 10
    assert set(FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_COLUMN]).issubset(dataset.columns)
    assert set(dataset[ATTACK_COLUMN].unique()) == set(ATTACK_TYPES)
    assert set(dataset[LABEL_COLUMN].unique()) == {"normal", "anomaly"}


def test_generation_rejects_invalid_sizes() -> None:
    with pytest.raises(ValueError):
        generate_dataset(n_normal=2, n_per_attack=10)


def test_load_dataset_validates_columns(tmp_path) -> None:
    invalid = tmp_path / "invalid.csv"
    pd.DataFrame({"duration": [1.0, 2.0]}).to_csv(invalid, index=False)
    with pytest.raises(ValueError, match="missing required columns"):
        load_dataset(invalid)

    valid = tmp_path / "valid.csv"
    generate_dataset(n_normal=50, n_per_attack=5).to_csv(valid, index=False)
    assert len(load_dataset(valid)) == 80
