"""Local live traffic capture and flow aggregation using Scapy.

The sniffer is deliberately local and conservative: it aggregates packets into
the same 21 features used by the trained model, records source/destination
metadata for a Wireshark-like view, and marks packets matched by block rules.
It never applies host firewall changes; see :mod:`ai_ids.blocking`.
"""

from __future__ import annotations

import json
import math
import threading
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import pandas as pd

from .blocking import evaluate_flow, load_rules
from .config import PROJECT_ROOT
from .data import CATEGORICAL_FEATURES, FEATURE_COLUMNS, NUMERIC_FEATURES

DEFAULT_LIVE_CSV = PROJECT_ROOT / "data" / "live_traffic.csv"
DEFAULT_BLOCK_LOG = PROJECT_ROOT / "outputs" / "block_log.jsonl"

PORT_SERVICES = {
    20: "ftp", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 80: "http", 110: "pop3", 123: "ntp", 143: "imap",
    443: "https", 445: "smb", 587: "smtp", 993: "imaps", 995: "pop3s",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 8080: "http",
}

# ``service`` and ``flag`` already exist in FEATURE_COLUMNS, so they are not
# repeated here. Keeping one column per field avoids duplicate DataFrame labels.
EXTRA_COLUMNS = [
    "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "packet_count", "blocked", "matched_rules", "info",
]


def interface_choices() -> list[dict[str, str]]:
    """Return Scapy interfaces with friendly labels and canonical values.

    Windows exposes GUID-style NPF names through ``get_if_list()`` while users
    normally think in terms of names such as ``Wi-Fi`` or ``Ethernet``. This
    helper collects both forms so the dashboard can offer a usable list and the
    sniffer can resolve either spelling.
    """
    try:
        from scapy.all import get_if_list

        values = [str(value) for value in get_if_list()]
    except Exception:
        values = []

    choices: list[dict[str, str]] = []
    seen: set[str] = set()

    try:
        from scapy.arch import get_windows_if_list

        details = get_windows_if_list()
    except Exception:
        details = []

    for item in details:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "").strip()
        description = str(item.get("description") or "").strip()
        guid = str(item.get("guid") or "").strip()
        addresses = [str(ip) for ip in (item.get("ips") or []) if ip]
        value = f"\\Device\\NPF_{guid}" if guid else name
        label = name or description or value
        if addresses:
            label = f"{label} ({', '.join(addresses[:2])})"
        key = value.lower()
        if key not in seen:
            choices.append({
                "value": value,
                "label": label,
                "name": name,
                "description": description,
                "guid": guid.strip("{}"),
            })
            seen.add(key)

    for value in values:
        key = value.lower()
        if key not in seen:
            choices.append({
                "value": value,
                "label": value,
                "name": value,
                "description": "",
                "guid": "",
            })
            seen.add(key)
    return choices


def resolve_interface(requested: str | None) -> tuple[str | None, str]:
    """Resolve a user-supplied interface name to a canonical Scapy value.

    Returns ``(canonical_value, error)``. An empty request means the Scapy
    default interface and produces no error.
    """
    if not requested or not requested.strip():
        return None, ""
    needle = requested.strip().lower()
    haystacks = interface_choices()
    if haystacks:
        for choice in haystacks:
            candidates = [choice["value"], choice["label"], choice["name"], choice["description"], choice["guid"]]
            if any(needle == candidate.lower() for candidate in candidates if candidate):
                return choice["value"], ""
        for choice in haystacks:
            candidates = [choice["value"], choice["label"], choice["name"], choice["description"], choice["guid"]]
            if any(needle in candidate.lower() for candidate in candidates if candidate):
                return choice["value"], ""
        preview = ", ".join(choice["label"] for choice in haystacks[:4]) or "none detected"
        return None, (
            f"Could not start capture: interface {requested!r} was not found. "
            f"Available interfaces: {preview}. Leave the interface blank to use the default."
        )
    return requested.strip(), ""


def payload_entropy(payload: bytes) -> float:
    """Return Shannon entropy of a payload in bits per byte."""
    if not payload:
        return 0.0
    counts = Counter(payload)
    length = len(payload)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


@dataclass
class FlowAggregator:
    """Aggregate packets into bidirectional flow records."""

    block_rules_path: Path | None = None
    flush_interval: int = 25
    _flows: dict[tuple[Any, ...], dict[str, Any]] = field(default_factory=dict)
    _port_sets: dict[tuple[Any, ...], set[int]] = field(default_factory=lambda: defaultdict(set))
    _lock: threading.RLock = field(default_factory=threading.RLock)
    packets_seen: int = 0
    packets_blocked: int = 0

    @staticmethod
    def service_for(port: int, protocol: str) -> str:
        return PORT_SERVICES.get(int(port or 0), "other" if protocol != "icmp" else "icmp")

    def _new_flow(self, key: tuple[Any, ...], packet: Mapping[str, Any]) -> dict[str, Any]:
        now = str(packet.get("timestamp") or datetime.now(timezone.utc).isoformat(timespec="seconds"))
        return {
            "timestamp": now,
            "src_ip": str(packet.get("src_ip") or ""),
            "dst_ip": str(packet.get("dst_ip") or ""),
            "src_port": int(packet.get("src_port") or 0),
            "dst_port": int(packet.get("dst_port") or 0),
            "protocol": str(packet.get("protocol") or "other").lower(),
            "service": str(packet.get("service") or self.service_for(
                packet.get("dst_port") or 0, str(packet.get("protocol") or "")
            )),
            "flag": str(packet.get("flag") or ""),
            "packet_count": 0,
            "src_bytes": 0.0,
            "dst_bytes": 0.0,
            "count": 0.0,
            "srv_count": 0.0,
            "error_rate": 0.0,
            "srv_error_rate": 0.0,
            "reerror_rate": 0.0,
            "same_srv_rate": 1.0,
            "diff_srv_rate": 0.0,
            "dst_host_count": 1.0,
            "dst_host_srv_count": 1.0,
            "dst_host_same_srv_rate": 1.0,
            "dst_host_diff_srv_rate": 0.0,
            "dst_host_error_rate": 0.0,
            "failed_logins": 0.0,
            "entropy_sum": 0.0,
            "blocked": False,
            "matched_rules": [],
            "info": str(packet.get("info") or ""),
            "_start": pd.Timestamp.now(),
            "_last": pd.Timestamp.now(),
        }

    def add_packet(self, packet: Mapping[str, Any]) -> dict[str, Any] | None:
        """Add one parsed packet mapping and return the updated flow record."""
        required = ("src_ip", "dst_ip", "protocol")
        if not all(packet.get(key) for key in required):
            return None
        key = (
            str(packet["src_ip"]), str(packet["dst_ip"]),
            int(packet.get("src_port") or 0), int(packet.get("dst_port") or 0),
            str(packet["protocol"]).lower(),
        )
        with self._lock:
            self.packets_seen += 1
            flow = self._flows.get(key)
            if flow is None:
                flow = self._new_flow(key, packet)
                self._flows[key] = flow
            now = pd.Timestamp.now()
            flow["_last"] = now
            flow["packet_count"] += 1
            payload_len = float(packet.get("payload_len") or 0)
            flow["src_bytes"] += payload_len
            flow["count"] += 1
            flow["srv_count"] += 1
            flow["entropy_sum"] += float(packet.get("entropy") or 0.0)
            flow["dst_host_count"] = max(flow["dst_host_count"], flow["count"])
            flow["dst_host_srv_count"] = max(flow["dst_host_srv_count"], flow["srv_count"])
            if packet.get("flag"):
                flow["flag"] = str(packet["flag"])
            if packet.get("info"):
                flow["info"] = str(packet["info"])[:240]
            port = int(packet.get("dst_port") or 0)
            if port:
                self._port_sets[key].add(port)
            blocked, matched = evaluate_flow(self.as_flow_dict(flow), load_rules(self.block_rules_path))
            if blocked:
                self.packets_blocked += 1
            flow["blocked"] = flow["blocked"] or blocked
            for rule_id in matched:
                if rule_id not in flow["matched_rules"]:
                    flow["matched_rules"].append(rule_id)
            return self.as_flow_dict(flow)

    def as_flow_dict(self, flow: Mapping[str, Any]) -> dict[str, Any]:
        """Convert internal state to the model feature schema plus metadata."""
        packets = max(int(flow.get("packet_count") or 1), 1)
        duration = max((flow["_last"] - flow["_start"]).total_seconds(), 0.0)
        unique_ports = len(self._port_sets.get(tuple([
            flow["src_ip"], flow["dst_ip"], int(flow.get("src_port") or 0),
            int(flow.get("dst_port") or 0), str(flow.get("protocol") or "").lower()
        ]), set())) or 1
        record: dict[str, Any] = {
            "duration": round(duration, 3),
            "src_bytes": round(float(flow["src_bytes"]), 2),
            "dst_bytes": round(float(flow["dst_bytes"]), 2),
            "count": round(float(flow["count"]), 2),
            "srv_count": round(float(flow["srv_count"]), 2),
            "serror_rate": round(float(flow["error_rate"]), 4),
            "srv_serror_rate": round(float(flow["srv_error_rate"]), 4),
            "rerror_rate": round(float(flow["reerror_rate"]), 4),
            "same_srv_rate": round(float(flow["same_srv_rate"]), 4),
            "diff_srv_rate": round(float(flow["diff_srv_rate"]), 4),
            "dst_host_count": round(float(flow["dst_host_count"]), 2),
            "dst_host_srv_count": round(float(flow["dst_host_srv_count"]), 2),
            "dst_host_same_srv_rate": round(float(flow["dst_host_same_srv_rate"]), 4),
            "dst_host_diff_srv_rate": round(float(flow["dst_host_diff_srv_rate"]), 4),
            "dst_host_serror_rate": round(float(flow["dst_host_error_rate"]), 4),
            "failed_logins": round(float(flow["failed_logins"]), 2),
            "unique_dst_ports": float(unique_ports),
            "payload_entropy": round(float(flow["entropy_sum"]) / packets, 4),
            "protocol_type": str(flow["protocol"]),
            "service": str(flow["service"]),
            "flag": str(flow["flag"]) or "SF",
        }
        for column in EXTRA_COLUMNS:
            record[column] = flow.get(column, "" if column not in ("packet_count",) else 0)
        record["matched_rules"] = ",".join(flow.get("matched_rules", []))
        record["blocked"] = bool(flow.get("blocked", False))
        return record

    def snapshot(self) -> pd.DataFrame:
        """Return a DataFrame of current flows."""
        with self._lock:
            records = [self.as_flow_dict(flow) for flow in self._flows.values()]
        if not records:
            return pd.DataFrame(columns=FEATURE_COLUMNS + EXTRA_COLUMNS)
        return pd.DataFrame(records)[FEATURE_COLUMNS + EXTRA_COLUMNS]

    def write(self, destination: Path | str = DEFAULT_LIVE_CSV) -> Path:
        """Persist the current capture snapshot to CSV."""
        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        frame = self.snapshot()
        frame.to_csv(target, index=False)
        return target


@dataclass
class LiveSniffer:
    """Thread-managed Scapy sniffer with safe start/stop semantics."""

    output: Path = DEFAULT_LIVE_CSV
    block_log: Path = DEFAULT_BLOCK_LOG
    interface: str | None = None
    bpf_filter: str = ""
    max_packets: int = 0
    duration: int = 0
    rules_path: Path | None = None
    on_update: Callable[[dict[str, Any]], None] | None = None
    on_finish: Callable[[dict[str, Any]], None] | None = None
    aggregator: FlowAggregator = field(default_factory=FlowAggregator)
    _sniffer: Any = None
    _thread: threading.Thread | None = None
    _error: str = ""
    _manual_stop: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self.aggregator.block_rules_path = self.rules_path
        self.aggregator.flush_interval = max(int(self.aggregator.flush_interval), 1)

    def flush(self) -> Path:
        """Persist the in-memory capture snapshot for live analysis."""
        return self.aggregator.write(self.output)

    def reset(self) -> None:
        """Stop any capture and clear previous live capture state."""
        self.stop()
        with self.aggregator._lock:
            self.aggregator._flows.clear()
            self.aggregator._port_sets.clear()
            self.aggregator.packets_seen = 0
            self.aggregator.packets_blocked = 0
        self._error = ""
        self.flush()

    def status(self) -> dict[str, Any]:
        return {
            "running": bool(self._sniffer and getattr(self._sniffer, "running", False)),
            "interface": self.interface or "default",
            "filter": self.bpf_filter or "(none)",
            "duration": int(self.duration),
            "packets_seen": self.aggregator.packets_seen,
            "packets_blocked": self.aggregator.packets_blocked,
            "flows": len(self.aggregator._flows),
            "output": str(self.output),
            "error": self._error,
        }

    def _log_block(self, record: Mapping[str, Any]) -> None:
        self.block_log.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": record.get("timestamp"),
            "src_ip": record.get("src_ip"),
            "dst_ip": record.get("dst_ip"),
            "protocol": record.get("protocol"),
            "dst_port": record.get("dst_port"),
            "matched_rules": record.get("matched_rules"),
            "action": "blocked-in-local-capture",
        }
        with self.block_log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")

    def _handle_packet(self, packet: Any) -> None:
        record = self._parse_packet(packet)
        if not record:
            return
        previous = self.aggregator.packets_blocked
        flow = self.aggregator.add_packet(record)
        if flow and self.aggregator.packets_blocked > previous:
            self._log_block(flow)
        if self.aggregator.packets_seen % self.aggregator.flush_interval == 0:
            self.aggregator.write(self.output)
        if self.on_update:
            self.on_update(self.status())

    @staticmethod
    def _parse_packet(packet: Any) -> dict[str, Any] | None:
        """Parse a Scapy packet (or compatible mapping) into flow metadata."""
        if isinstance(packet, Mapping):
            return dict(packet)
        try:
            from scapy.layers.inet import ICMP, IP, TCP, UDP
            from scapy.layers.l2 import ARP
        except Exception as exc:  # pragma: no cover - depends on local install
            raise RuntimeError("Scapy is required for live capture. Install it with: python -m pip install scapy") from exc

        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "src_ip": "", "dst_ip": "", "src_port": 0, "dst_port": 0,
            "protocol": "other", "flag": "", "info": "",
        }
        if IP in packet:
            ip = packet[IP]
            record["src_ip"] = ip.src
            record["dst_ip"] = ip.dst
            proto = ip.proto
            if TCP in packet:
                tcp = packet[TCP]
                record.update({
                    "protocol": "tcp", "src_port": int(tcp.sport),
                    "dst_port": int(tcp.dport), "flag": str(tcp.flags),
                })
                raw = bytes(tcp.payload)
            elif UDP in packet:
                udp = packet[UDP]
                record.update({
                    "protocol": "udp", "src_port": int(udp.sport),
                    "dst_port": int(udp.dport),
                })
                raw = bytes(udp.payload)
            elif ICMP in packet:
                record.update({"protocol": "icmp", "info": f"type={packet[ICMP].type}"})
                raw = b""
            else:
                record["protocol"] = str(proto)
                raw = b""
        elif ARP in packet:
            arp = packet[ARP]
            record.update({
                "src_ip": arp.psrc, "dst_ip": arp.pdst,
                "protocol": "arp", "info": f"op={arp.op}",
            })
            raw = b""
        else:
            return None
        record["service"] = FlowAggregator.service_for(record["dst_port"], record["protocol"])
        record["payload_len"] = float(len(raw))
        record["entropy"] = payload_entropy(raw[:512])
        if not record["info"]:
            record["info"] = f"{record['protocol'].upper()} {record['src_ip']}:{record['src_port']} -> {record['dst_ip']}:{record['dst_port']}"
        return record

    def _run_sniffer(self) -> None:
        """Join the Scapy thread and surface late driver/filter failures safely."""
        sniffer = self._sniffer
        if sniffer is None:
            return
        try:
            sniffer.join()
        except Exception as exc:
            self._error = (
                f"Capture thread stopped: {exc}. On Windows install Npcap and run "
                "the dashboard as administrator; check the interface and BPF filter."
            )
            try:
                sniffer.stop()
            except Exception:
                pass
        finally:
            if self._sniffer is sniffer:
                self._sniffer = None
            if not self._manual_stop and self.aggregator.packets_seen and self.on_finish:
                try:
                    self.flush()
                    self.on_finish(self.status())
                except Exception as exc:
                    self._error = f"Capture finished but analysis failed: {exc}"

    def start(self) -> dict[str, Any]:
        """Start capture in a background thread. Errors are returned, not raised."""
        if self.status()["running"]:
            return self.status()
        self._error = ""
        self._manual_stop = False
        try:
            from scapy.all import AsyncSniffer
        except Exception as exc:
            self._error = f"Scapy unavailable: {exc}"
            return self.status()

        resolved, error = resolve_interface(self.interface)
        if error:
            self._error = error
            return self.status()
        self.interface = resolved

        try:
            self._sniffer = AsyncSniffer(
                iface=resolved,
                filter=self.bpf_filter or None,
                prn=self._handle_packet,
                count=int(self.max_packets) or 0,
                timeout=float(self.duration) or None,
            )
            self._sniffer.start()
            self._thread = threading.Thread(target=self._run_sniffer, daemon=True)
            self._thread.start()
        except Exception as exc:
            self._error = (
                f"Could not start capture: {exc}. On Windows install Npcap and run "
                "the dashboard as administrator; otherwise use a BPF filter such as 'loopback'."
            )
            self._sniffer = None
        return self.status()

    def stop(self) -> dict[str, Any]:
        """Stop capture and flush the final snapshot."""
        self._manual_stop = True
        if self._sniffer:
            try:
                self._sniffer.stop()
            except Exception as exc:
                self._error = f"Stop warning: {exc}"
            self._sniffer = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        self.aggregator.write(self.output)
        return self.status()
