"""Tests for local flow aggregation and safe sniffer state handling."""

from __future__ import annotations

from ai_ids import sniffer as sniffer_module
from ai_ids.sniffer import (
    EXTRA_COLUMNS,
    FlowAggregator,
    LiveSniffer,
    payload_entropy,
    resolve_interface,
)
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


def test_bounded_capture_triggers_finish_callback(tmp_path):
    finished: list[dict] = []
    sniffer = LiveSniffer(output=tmp_path / "live.csv", on_finish=lambda status: finished.append(status))
    sniffer._handle_packet(packet())

    class DoneSniffer:
        running = False

        def join(self):
            return None

        def stop(self):
            return None

    sniffer._sniffer = DoneSniffer()
    sniffer._manual_stop = False
    sniffer._run_sniffer()
    assert len(finished) == 1
    assert finished[0]["packets_seen"] == 1
    assert (tmp_path / "live.csv").exists()


def test_friendly_interface_name_is_resolved(monkeypatch):
    canonical = "\\Device\\NPF_{3EFA59E9-9B85-464F-B266-6B22126857C3}"
    monkeypatch.setattr(sniffer_module, "interface_choices", lambda: [{
        "value": canonical,
        "label": "Wi-Fi (192.168.100.60)",
        "name": "Wi-Fi",
        "description": "Intel(R) Dual Band Wireless-AC 8265",
        "guid": "3EFA59E9-9B85-464F-B266-6B22126857C3",
    }])
    resolved, error = resolve_interface("Wi-Fi")
    assert error == ""
    assert resolved == canonical
    resolved, error = resolve_interface("missing-adapter")
    assert resolved is None
    assert "Available interfaces" in error


def test_duration_is_passed_to_scapy(monkeypatch):
    import scapy.all

    captured: dict[str, object] = {}

    class FakeAsyncSniffer:
        running = True

        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.running = True

        def start(self):
            self.running = True

        def join(self):
            self.running = False

        def stop(self):
            self.running = False

    monkeypatch.setattr(scapy.all, "AsyncSniffer", FakeAsyncSniffer)
    monkeypatch.setattr(sniffer_module, "resolve_interface", lambda value: (None, ""))

    sniffer = LiveSniffer(duration=7)
    sniffer.start()
    assert captured["timeout"] == 7.0
    assert sniffer.status()["duration"] == 7


def test_reset_clears_live_state(tmp_path):
    target = tmp_path / "live.csv"
    sniffer = LiveSniffer(output=target)
    sniffer._handle_packet(packet())
    assert not sniffer.aggregator.snapshot().empty
    sniffer.reset()
    assert sniffer.aggregator.snapshot().empty
    assert sniffer.status()["packets_seen"] == 0
    assert target.exists()
    assert ",".join(FEATURE_COLUMNS + EXTRA_COLUMNS) in target.read_text(encoding="utf-8")
