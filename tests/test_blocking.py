"""Tests for block-rule persistence, matching and firewall command generation."""

from __future__ import annotations

import pytest

from ai_ids import blocking


def test_add_list_remove_rules(tmp_path):
    path = tmp_path / "block_rules.json"
    stored = blocking.add_rule(
        {"field": "protocol", "operator": "equals", "value": "tcp"}, path
    )
    assert stored["id"].startswith("BR-")
    assert blocking.load_rules(path)[0]["value"] == "tcp"
    assert blocking.remove_rule(stored["id"], path) is True
    assert blocking.load_rules(path) == []
    assert blocking.remove_rule("missing", path) is False


def test_rule_matching_and_block_decision(tmp_path):
    path = tmp_path / "block_rules.json"
    blocking.add_rule({"field": "dst_port", "value": "23"}, path)
    blocking.add_rule({"field": "key", "operator": "contains", "value": "scan", "action": "alert"}, path)
    flow = {
        "src_ip": "192.0.2.10", "dst_ip": "198.51.100.7",
        "protocol": "tcp", "dst_port": 23, "info": "port scan detected",
    }
    blocked, matched = blocking.evaluate_flow(flow, blocking.load_rules(path))
    assert blocked is True
    assert len(matched) == 2


def test_invalid_rule_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        blocking.add_rule({"field": "unknown", "value": "x"}, tmp_path / "rules.json")
    with pytest.raises(ValueError):
        blocking.add_rule({"field": "src_ip", "value": ""}, tmp_path / "rules.json")


def test_firewall_commands_are_generated_not_executed():
    windows = blocking.firewall_commands(
        {"field": "src_ip", "value": "192.0.2.10"}, "windows"
    )
    linux = blocking.firewall_commands(
        {"field": "dst_port", "value": "23"}, "linux"
    )
    assert windows[0].startswith("netsh advfirewall firewall add rule")
    assert "remoteip=192.0.2.10" in windows[0]
    assert linux[0].startswith("sudo iptables -A INPUT")
    assert "--dport 23" in linux[0]


def test_unsafe_value_is_rejected():
    with pytest.raises(ValueError):
        blocking.firewall_commands(
            {"field": "src_ip", "value": "1.2.3.4; rm -rf /"}, "linux"
        )
