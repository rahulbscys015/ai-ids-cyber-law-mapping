"""Tests for legal and compliance mapping rules."""

from __future__ import annotations

import pytest

from ai_ids.data import ATTACK_TYPES
from ai_ids.law_mapping import LawMappingEngine, framework_counts


@pytest.fixture(scope="module")
def engine() -> LawMappingEngine:
    return LawMappingEngine()


@pytest.mark.parametrize("category", ATTACK_TYPES)
def test_every_category_has_core_frameworks(engine: LawMappingEngine, category: str) -> None:
    mappings = engine.mappings_for(category)
    frameworks = {mapping.framework for mapping in mappings}
    assert "NIST CSF 2.0" in frameworks
    assert "ISO/IEC 27001:2022" in frameworks
    assert "GDPR" in frameworks
    assert any(mapping.framework == "MITRE ATT&CK" for mapping in mappings)
    assert engine.response_actions_for(category)


def test_feature_trigger_adds_specific_control(engine: LawMappingEngine) -> None:
    references = {
        mapping.reference
        for mapping in engine.mappings_for("r2l", {"failed_logins": 9})
    }
    assert "Req 8.3.1" in references


def test_mappings_are_deduplicated(engine: LawMappingEngine) -> None:
    mappings = engine.mappings_for(
        "exfiltration", {"dst_bytes": 5_000_000, "payload_entropy": 7.1}
    )
    identities = [(item.framework, item.reference) for item in mappings]
    assert len(identities) == len(set(identities))


def test_unknown_category_falls_back(engine: LawMappingEngine) -> None:
    assert engine.mappings_for("never_seen_before")
    assert framework_counts(engine.mappings_for("dos"))["NIST CSF 2.0"] >= 2


def test_disclaimer_present(engine: LawMappingEngine) -> None:
    assert "not legal advice" in engine.disclaimer.lower()
