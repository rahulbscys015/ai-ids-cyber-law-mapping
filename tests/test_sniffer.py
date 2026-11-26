"""Tests for local flow aggregation and safe sniffer state handling."""

from __future__ import annotations

from ai_ids.sniffer import EXTRA_COLUMNS, FlowAggregator, LiveSniffer, payload_entropy
from ai_ids.data import FEATURE_COLUMNS


def packet(**overrides):
    base = {
        "timestamp": "2026-01-01T00:00:00+00:00",
        "src_ip": "192.0.2.1", "dst_ip": "198.51.100.2",
        "src_port": 51000, "dst_port": 80, "protocol": "tcp",
        "service": "http", "flag": "S", "info": "TCP 192.0.2.1:51000 > 198.51.100.2:80",
        "payload_len": 100.0, "entropy": payload_entropy(b"abcdef" * 20),
    }
    base.update(overrides)
    return base


def test_entropy_range():
    assert payload_entropy(b"") == 0.0
    assert payload_entropy(b"aaaaaaaa") == 0.0
    assert 0 < payload_entropy(b"abcdef") <= 8.0


def test_flow_aggregation_uses_model_schema():
    aggregator = FlowAggregator()
    first = aggregator.add_packet(packet())
    second = aggregator.add_packet(packet(flag="S", payload_len=50.0))
    assert first is not None and second is not None
    frame = aggregator.snapshot()
    assert list(frame.columns) == FEATURE_COLUMNS + EXTRA_COLUMNS
    assert len(frame) == 1
    row = frame.iloc[0]
    assert row["protocol_type"] == "tcp"
    assert row["packet_count"] == 2
    assert row["src_bytes"] == 150.0
    assert row["service"] == "http"


def test_block_rule_marks_flow(tmp_path):
    rules = tmp_path / "block_rules.json"
    rules.write_text(
        '[{"id":"BR-TEST","field":"dst_port","operator":"equals","value":"80","action":"block","enabled":true}]',
        encoding="utf-8",
    )
    aggregator = FlowAggregator(block_rules_path=rules)
    record = aggregator.add_packet(packet())
    assert record["blocked"] is True
    assert "BR-TEST" in record["matched_rules"]
    assert aggregator.packets_blocked == 1


def test_mapping_packets_are_accepted():
    sniffer = LiveSniffer()
    record = sniffer._parse_packet(packet())
    assert record["src_ip"] == "192.0.2.1"
    assert record["protocol"] == "tcp"
    assert sniffer.status()["running"] is False


def test_write_creates_csv(tmp_path):
    aggregator = FlowAggregator()
    aggregator.add_packet(packet())
    target = aggregator.write(tmp_path / "live.csv")
    assert target.exists()
    assert "protocol_type" in target.read_text(encoding="utf-8")


def test_capture_thread_failure_is_reported():
    class BrokenSniffer:
        running = True

        def join(self):
            raise RuntimeError("bad BPF filter")

        def stop(self):
            return None

    sniffer = LiveSniffer()
    sniffer._sniffer = BrokenSniffer()
    sniffer._run_sniffer()
    status = sniffer.status()
    assert status["running"] is False
    assert "Capture thread stopped" in status["error"]
