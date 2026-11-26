"""Block rules, local traffic matching and firewall command generation.

Rules are declarative and stored in ``config/block_rules.json``. They are used
by the live sniffer to mark matching flows as blocked and by the dashboard to
highlight matching traffic. Actual host-level blocking requires operating
system firewall privileges; this module generates the exact commands instead
of silently changing firewall state.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .config import PROJECT_ROOT

DEFAULT_RULES_PATH = PROJECT_ROOT / "config" / "block_rules.json"

BLOCKABLE_FIELDS = (
    "key",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "service",
    "flag",
)

OPERATORS = ("equals", "contains", "prefix")

_SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:/*\-]+$")


def load_rules(path: Path | str | None = None) -> list[dict[str, Any]]:
    """Load block rules, returning an empty list when the file does not exist."""
    source = Path(path) if path else DEFAULT_RULES_PATH
    if not source.exists():
        return []
    payload = json.loads(source.read_text(encoding="utf-8"))
    if isinstance(payload, dict):
        payload = payload.get("rules", [])
    if not isinstance(payload, list):
        raise ValueError("block rule file must contain a JSON list")
    return [rule for rule in payload if isinstance(rule, dict) and rule.get("enabled", True)]


def save_rules(rules: list[dict[str, Any]], path: Path | str | None = None) -> Path:
    """Persist block rules atomically enough for a small local application."""
    target = Path(path) if path else DEFAULT_RULES_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(rules, indent=2) + "\n", encoding="utf-8")
    return target


def normalise_rule(rule: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalise a rule submitted by the dashboard."""
    field = str(rule.get("field", "")).strip().lower()
    if field not in BLOCKABLE_FIELDS:
        raise ValueError(f"field must be one of: {', '.join(BLOCKABLE_FIELDS)}")
    operator = str(rule.get("operator", "equals")).strip().lower()
    if operator not in OPERATORS:
        raise ValueError(f"operator must be one of: {', '.join(OPERATORS)}")
    value = str(rule.get("value", "")).strip()
    if not value or len(value) > 200:
        raise ValueError("value must contain 1 to 200 characters")
    action = str(rule.get("action", "block")).strip().lower()
    if action not in ("block", "alert"):
        raise ValueError("action must be block or alert")
    return {
        "id": str(rule.get("id") or f"BR-{uuid.uuid4().hex[:6].upper()}"),
        "field": field,
        "operator": operator,
        "value": value,
        "action": action,
        "enabled": bool(rule.get("enabled", True)),
        "created_at": str(rule.get("created_at") or datetime.now(timezone.utc).isoformat(timespec="seconds")),
    }


def add_rule(
    rule: Mapping[str, Any],
    path: Path | str | None = None,
) -> dict[str, Any]:
    """Append a validated rule and return the stored document."""
    existing = load_rules(path)
    stored = normalise_rule(rule)
    if any(item.get("id") == stored["id"] for item in existing):
        raise ValueError(f"rule id already exists: {stored['id']}")
    existing.append(stored)
    save_rules(existing, path)
    return stored


def remove_rule(rule_id: str, path: Path | str | None = None) -> bool:
    """Remove a rule by id. Return True when a rule was removed."""
    existing = load_rules(path)
    kept = [rule for rule in existing if str(rule.get("id")) != str(rule_id)]
    if len(kept) == len(existing):
        return False
    save_rules(kept, path)
    return True


def _compare(actual: Any, operator: str, expected: str) -> bool:
    left = str(actual).strip().lower()
    right = expected.strip().lower()
    if operator == "equals":
        return left == right
    if operator == "contains":
        return right in left
    if operator == "prefix":
        return left.startswith(right)
    return False


def rule_matches(flow: Mapping[str, Any], rule: Mapping[str, Any]) -> bool:
    """Return True when a flow satisfies a rule."""
    if not rule.get("enabled", True):
        return False
    field = str(rule.get("field", "")).lower()
    operator = str(rule.get("operator", "equals")).lower()
    expected = str(rule.get("value", ""))
    if field == "key":
        haystack = " ".join(str(value) for value in flow.values())
        return _compare(haystack, operator, expected)
    if field not in flow:
        return False
    return _compare(flow[field], operator, expected)


def evaluate_flow(
    flow: Mapping[str, Any],
    rules: list[Mapping[str, Any]] | None = None,
) -> tuple[bool, list[str]]:
    """Return ``(blocked, matched_rule_ids)`` for a flow."""
    active = rules if rules is not None else load_rules()
    matched = [str(rule["id"]) for rule in active if rule_matches(flow, rule)]
    blocked = any(
        str(rule.get("action", "block")).lower() == "block"
        for rule in active
        if rule_matches(flow, rule)
    )
    return blocked, matched


def _clean(value: Any) -> str:
    text = str(value).strip()
    if not _SAFE_VALUE.match(text):
        raise ValueError(f"unsafe character in rule value: {text!r}")
    return text


def firewall_commands(
    rule: Mapping[str, Any],
    platform: str = "windows",
) -> list[str]:
    """Generate reviewable firewall commands for a rule.

    Commands are returned, never executed. Run them in an administrator or
    root shell if you intend to enforce the block at host level.
    """
    stored = normalise_rule(rule)
    field = stored["field"]
    value = _clean(stored["value"])
    name = f"AI-IDS {stored['id']} {field} {value}"

    if platform.startswith("win"):
        parts = [
            "netsh advfirewall firewall add rule",
            f'name="{name}"',
            "dir=in",
            "action=block",
            "enable=yes",
        ]
        if field == "src_ip":
            parts.append(f"remoteip={value}")
        elif field == "dst_ip":
            parts.append(f"localip={value}")
        elif field == "src_port":
            parts.extend(["protocol=TCP", f"remoteport={value}"])
        elif field == "dst_port":
            parts.extend(["protocol=TCP", f"localport={value}"])
        elif field in ("protocol", "service"):
            protocol = "TCP" if field == "service" else value.upper()
            parts.append(f"protocol={protocol}")
        else:
            return [f"rem AI-IDS rule {stored['id']} ({field}) has no direct Windows firewall equivalent; use enable=yes field={field} value={value}"]
        return [" ".join(parts)]

    if platform.startswith("linux") or platform.startswith("darwin"):
        parts = ["sudo iptables -A INPUT"]
        if field == "src_ip":
            parts.append(f"-s {value}")
        elif field == "dst_ip":
            parts.append(f"-d {value}")
        elif field == "protocol":
            parts.append(f"-p {value.lower()}")
        elif field == "service":
            parts.append("-p tcp")
        elif field in ("src_port", "dst_port"):
            parts.extend(["-p tcp", f"--sport {value}" if field == "src_port" else f"--dport {value}"])
        else:
            return [f"# AI-IDS rule {stored['id']} ({field}) has no direct iptables equivalent; value={value}"]
        parts.append("-j DROP")
        return [" ".join(parts)]

    raise ValueError(f"unsupported platform: {platform}")
