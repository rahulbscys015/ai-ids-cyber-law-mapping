"""Rule engine that maps detected behaviour to laws and control frameworks."""

from __future__ import annotations

import operator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .config import PROJECT_ROOT, load_json

_COMPARATORS: dict[str, Callable[[Any, Any], bool]] = {
    ">=": operator.ge,
    "<=": operator.le,
    ">": operator.gt,
    "<": operator.lt,
    "==": operator.eq,
}


@dataclass(frozen=True)
class ComplianceMapping:
    """A single legal, regulatory or framework obligation."""

    framework: str
    reference: str
    title: str
    rationale: str

    def to_dict(self) -> dict[str, str]:
        return {
            "framework": self.framework,
            "reference": self.reference,
            "title": self.title,
            "rationale": self.rationale,
        }


class LawMappingEngine:
    """Load ``config/law_rules.json`` and evaluate category/feature rules."""

    def __init__(
        self,
        rules: Mapping[str, Any] | None = None,
        path: Path | str | None = None,
    ) -> None:
        source = Path(path) if path else PROJECT_ROOT / "config" / "law_rules.json"
        self.rules = dict(rules) if rules is not None else load_json(source)
        self.disclaimer = str(
            self.rules.get(
                "disclaimer",
                "Mappings are indicative and do not constitute legal advice.",
            )
        )

    def _matches(self, condition: Mapping[str, Any], features: Mapping[str, Any]) -> bool:
        current = features.get(str(condition.get("feature", "")))
        if current is None:
            return False
        target = condition.get("value")
        comparator = _COMPARATORS.get(str(condition.get("operator", "==")))
        if comparator is None:
            return False
        try:
            current_value: Any = float(current)
            target_value: Any = float(target)
        except (TypeError, ValueError):
            current_value, target_value = str(current), str(target)
        try:
            return bool(comparator(current_value, target_value))
        except TypeError:
            return False

    def mappings_for(
        self,
        category: str,
        features: Mapping[str, Any] | None = None,
    ) -> list[ComplianceMapping]:
        """Return deduplicated mappings for a category and observed features."""
        categories = self.rules.get("categories", {})
        key = str(category).lower()
        if key not in categories:
            key = "unknown"
        entries = list(categories.get(key, {}).get("mappings", []))
        features = dict(features or {})

        for trigger in self.rules.get("feature_triggers", []):
            if self._matches(trigger.get("condition", {}), features):
                entries.extend(trigger.get("mappings", []))

        results: list[ComplianceMapping] = []
        seen: set[tuple[str, str]] = set()
        for entry in entries:
            mapping = ComplianceMapping(
                framework=str(entry.get("framework", "Unspecified")),
                reference=str(entry.get("reference", "")),
                title=str(entry.get("title", "")),
                rationale=str(entry.get("rationale", "")),
            )
            identity = (mapping.framework, mapping.reference)
            if identity not in seen:
                seen.add(identity)
                results.append(mapping)
        return results

    def response_actions_for(self, category: str) -> list[str]:
        """Return recommended triage and containment actions."""
        categories = self.rules.get("categories", {})
        key = str(category).lower()
        if key not in categories:
            key = "unknown"
        return [str(action) for action in categories.get(key, {}).get("response_actions", [])]


def framework_counts(mappings: list[ComplianceMapping]) -> dict[str, int]:
    """Count mappings grouped by framework."""
    counts: dict[str, int] = {}
    for mapping in mappings:
        counts[mapping.framework] = counts.get(mapping.framework, 0) + 1
    return dict(sorted(counts.items()))
