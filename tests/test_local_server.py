"""HTTP-level tests for the local dashboard server APIs."""

from __future__ import annotations

import http.client
import json
import threading

import pytest

from ai_ids import blocking, local_server as ls


@pytest.fixture()
def running_server(monkeypatch):
    rules = []

    monkeypatch.setattr(ls, "load_rules", lambda: list(rules))

    def fake_add(rule):
        stored = blocking.normalise_rule(rule)
        rules.append(stored)
        return stored

    def fake_remove(rule_id):
        before = len(rules)
        rules[:] = [item for item in rules if item["id"] != rule_id]
        return len(rules) != before

    monkeypatch.setattr(ls, "add_rule", fake_add)
    monkeypatch.setattr(ls, "remove_rule", fake_remove)
    build_calls: list[tuple[str, dict]] = []

    def fake_build_payload(source, **kwargs):
        build_calls.append((source, kwargs))
        return {
            "meta": {"source": source, "sourceLabel": source, "totalFlows": 10,
                     "flaggedFlows": 2, "anomalyRate": .2, "threshold": .5,
                     "alertsReported": 1, "flowsAvailable": 10, "flowsInTable": 10,
                     "disclaimer": "test"},
            "metrics": {"f1": .9},
            "charts": {},
            "alerts": [],
            "flows": [{"rowIndex": 0, "no": 1, "protocol": "TCP", "label": "normal", "blocked": False}],
        }

    monkeypatch.setattr(ls, "build_payload", fake_build_payload)
    monkeypatch.setattr(ls, "interface_choices", lambda: [
        {"value": "\\Device\\NPF_{TEST}", "label": "Test NIC (192.0.2.1)"}
    ])

    server = ls.create_server("127.0.0.1", 0)
    server.build_calls = build_calls
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server, rules
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


def request(server, method, path, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if payload else {}
    connection.request(method, path, body=payload, headers=headers)
    response = connection.getresponse()
    data = response.read().decode("utf-8")
    connection.close()
    return response.status, json.loads(data)


def test_health_status_and_static_page(running_server):
    server, _ = running_server
    status, body = request(server, "GET", "/api/health")
    assert status == 200 and body["ok"] is True
    status, body = request(server, "GET", "/api/status")
    assert status == 200
    assert body["activeSource"] == "sample"
    assert "sample" in body["sources"]
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    connection.request("GET", "/")
    response = connection.getresponse()
    html = response.read().decode("utf-8")
    connection.close()
    assert response.status == 200
    assert "Traffic capture view" in html


def test_source_switch_and_traffic_filter(running_server):
    server, _ = running_server
    status, body = request(server, "POST", "/api/source", {"source": "real"})
    assert status == 200 and body["meta"]["source"] == "real"
    status, body = request(server, "GET", "/api/traffic?source=real&protocol=tcp")
    assert status == 200 and body["count"] == 1


def test_payload_is_cached_until_rules_change(running_server):
    server, rules = running_server
    status, _ = request(server, "GET", "/api/dashboard?source=sample")
    assert status == 200
    status, _ = request(server, "GET", "/api/dashboard?source=sample")
    assert status == 200
    sample_calls = [source for source, _ in server.build_calls if source == "sample"]
    assert len(sample_calls) == 1

    rules.append(blocking.normalise_rule({"field": "protocol", "value": "tcp"}))
    status, _ = request(server, "GET", "/api/dashboard?source=sample")
    assert status == 200
    sample_calls = [source for source, _ in server.build_calls if source == "sample"]
    assert len(sample_calls) == 2


def test_block_rule_endpoints(running_server):
    server, rules = running_server
    status, body = request(server, "POST", "/api/block/add", {
        "field": "protocol", "value": "tcp", "action": "block"
    })
    assert status == 200 and len(body["rules"]) == 1
    rule_id = body["rule"]["id"]
    status, body = request(server, "POST", "/api/block/test", {
        "flow": {"protocol": "tcp"}
    })
    assert status == 200 and body["blocked"] is True
    status, body = request(server, "GET", "/api/block/rules")
    assert len(body["rules"]) == 1
    status, body = request(server, "POST", "/api/block/remove", {"id": rule_id})
    assert status == 200 and body["removed"] is True and body["rules"] == []


def test_firewall_endpoint(running_server):
    server, _ = running_server
    status, body = request(server, "POST", "/api/block/firewall", {
        "rule": {"field": "src_ip", "value": "192.0.2.5"}, "platform": "windows"
    })
    assert status == 200
    assert "remoteip=192.0.2.5" in body["commands"][0]


def test_interfaces_endpoint(running_server):
    server, _ = running_server
    status, body = request(server, "GET", "/api/interfaces")
    assert status == 200
    assert body["interfaces"][0]["label"] == "Test NIC (192.0.2.1)"


def test_live_payload_uses_in_memory_flows(running_server):
    server, _ = running_server
    server.app.sniffer.aggregator.packets_seen = 1
    status, body = request(server, "GET", "/api/dashboard?source=live")
    assert status == 200 and body["meta"]["source"] == "live"
    live_calls = [kwargs for source, kwargs in server.build_calls if source == "live"]
    assert live_calls and live_calls[-1].get("frame_override") is not None
