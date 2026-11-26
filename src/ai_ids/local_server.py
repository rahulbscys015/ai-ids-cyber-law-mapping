"""Local dashboard server with analysis, sniffing, blocking and report APIs.

Uses only the Python standard library for HTTP so a local run does not require
FastAPI, uvicorn or Node.js.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import shutil
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .blocking import add_rule, evaluate_flow, firewall_commands, load_rules, remove_rule
from .config import PROJECT_ROOT
from .local_analysis import (
    SOURCE_CONFIG,
    analyze_source,
    build_payload,
    generate_report_bundle,
    sources,
)
from .sniffer import LiveSniffer, interface_choices

DASHBOARD_DIR = PROJECT_ROOT / "dashboard"
REPORTS_DIR = PROJECT_ROOT / "outputs" / "reports"


class LocalApp:
    """Application state shared by all request handlers."""

    def __init__(self) -> None:
        self.active_source = "sample"
        self.lock = threading.RLock()
        self.sniffer = LiveSniffer(on_update=self._on_update, on_finish=self._on_finish)
        self.last_update: dict[str, Any] = {}
        self.last_analysis: dict[str, Any] | None = None
        self._payload_cache: dict[str, tuple[Any, dict[str, Any]]] = {}

    def _on_update(self, status: dict[str, Any]) -> None:
        self.last_update = status

    def _on_finish(self, status: dict[str, Any]) -> None:
        """Analyse a bounded capture automatically when Scapy stops it."""
        with self.lock:
            try:
                self.last_analysis = analyze_source(
                    "live",
                    frame_override=self.sniffer.aggregator.snapshot(),
                )
            except Exception as exc:
                self.sniffer._error = f"Capture finished but analysis failed: {exc}"

    def status(self) -> dict[str, Any]:
        available = {
            name: {
                "label": config["label"],
                "csv": config["csv"].exists(),
                "model": (config["model"] / "ids_model.joblib").exists(),
            }
            for name, config in SOURCE_CONFIG.items()
        }
        latest = PROJECT_ROOT / "outputs" / "latest_report.json"
        report = json.loads(latest.read_text(encoding="utf-8")) if latest.exists() else None
        return {
            "activeSource": self.active_source,
            "sources": available,
            "sniffing": self.sniffer.status(),
            "blockRules": load_rules(),
            "latestReport": report,
            "backend": "Python ThreadingHTTPServer",
            "projectRoot": str(PROJECT_ROOT),
        }

    @staticmethod
    def _source_signature(source: str) -> Any:
        """Fingerprint inputs that affect a generated non-live payload."""
        config = SOURCE_CONFIG[source]
        paths = [config["csv"], *config["alerts"], *config["evaluation"]]
        paths.append(PROJECT_ROOT / "config" / "block_rules.json")
        parts: list[Any] = []
        for path in paths:
            try:
                stat = path.stat()
                parts.append((str(path), stat.st_mtime_ns, stat.st_size))
            except OSError:
                parts.append((str(path), None, None))
        parts.append(json.dumps(load_rules(), sort_keys=True))
        return tuple(parts)

    def payload(self, source: str | None = None) -> dict[str, Any]:
        selected = source or self.active_source
        if selected == "live" and self.sniffer.aggregator.packets_seen:
            return build_payload(
                selected,
                frame_override=self.sniffer.aggregator.snapshot(),
            )
        signature = self._source_signature(selected)
        cached = self._payload_cache.get(selected)
        if cached and cached[0] == signature:
            return cached[1]
        built = build_payload(selected)
        self._payload_cache[selected] = (signature, built)
        return built

    @staticmethod
    def clear_live_outputs() -> None:
        """Remove stale live reports so a new capture starts cleanly."""
        for path in (PROJECT_ROOT / "outputs" / "live_alerts.json",):
            if path.exists():
                path.unlink()
        live_reports = PROJECT_ROOT / "outputs" / "live_reports"
        if live_reports.exists():
            shutil.rmtree(live_reports, ignore_errors=True)


class LocalHandler(BaseHTTPRequestHandler):
    server_version = "AI-IDS-Local/1.0"

    @property
    def app(self) -> LocalApp:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[ai-ids] {self.address_string()} - {format % args}")

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, message: str, status: int = 400) -> None:
        self._json({"error": message}, status)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 2_000_000:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        payload = json.loads(raw or "{}")
        if not isinstance(payload, dict):
            raise ValueError("JSON body must be an object")
        return payload

    def _static(self, path: str) -> None:
        relative = path.lstrip("/") or "index.html"
        candidate = (DASHBOARD_DIR / relative).resolve()
        root = DASHBOARD_DIR.resolve()
        if not str(candidate).startswith(str(root)):
            self._error("forbidden", 403)
            return
        if candidate.is_dir():
            candidate /= "index.html"
        if not candidate.exists():
            self._error("not found", 404)
            return
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or "javascript" in content_type:
            content_type += "; charset=utf-8"
        self._send(200, candidate.read_bytes(), content_type)

    def _download(self, query: dict[str, list[str]]) -> None:
        name = (query.get("name") or [""])[0]
        if not name or "/" in name or "\\" in name or ".." in name:
            self._error("invalid report name", 400)
            return
        target = (REPORTS_DIR / name).resolve()
        if not str(target).startswith(str(REPORTS_DIR.resolve())) or not target.exists():
            self._error("report not found", 404)
            return
        self._send(200, target.read_bytes(), "application/zip")

    def _filtered_traffic(self, query: dict[str, list[str]]) -> dict[str, Any]:
        source = (query.get("source") or [self.app.active_source])[0]
        payload = self.app.payload(source)
        rows = payload["flows"]
        search = (query.get("q") or [""])[0].lower().strip()
        protocol = (query.get("protocol") or [""])[0].lower().strip()
        severity = (query.get("severity") or [""])[0].lower().strip()
        blocked_only = (query.get("blocked") or [""])[0].lower() in ("1", "true", "yes")
        limit = int((query.get("limit") or ["500"])[0] or 500)
        result = []
        for row in rows:
            if protocol and str(row.get("protocol", "")).lower() != protocol:
                continue
            if severity and severity not in str(row.get("severity", "")).lower():
                continue
            if blocked_only and not row.get("blocked"):
                continue
            if search and search not in json.dumps(row).lower():
                continue
            result.append(row)
            if len(result) >= limit:
                break
        return {"source": source, "total": len(rows), "count": len(result), "flows": result}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            if path == "/api/health":
                self._json({"ok": True})
            elif path == "/api/status":
                self._json(self.app.status())
            elif path == "/api/interfaces":
                self._json({"interfaces": interface_choices()})
            elif path == "/api/dashboard":
                source = (query.get("source") or [self.app.active_source])[0]
                self._json(self.app.payload(source))
            elif path == "/api/traffic":
                self._json(self._filtered_traffic(query))
            elif path == "/api/block/rules":
                self._json({"rules": load_rules()})
            elif path == "/api/download":
                self._download(query)
            elif path.startswith("/api/"):
                self._error("unknown API endpoint", 404)
            else:
                self._static(path)
        except Exception as exc:
            self._error(str(exc), 500)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            body = self._read_json()
            if path == "/api/source":
                source = str(body.get("source") or self.app.active_source)
                if source not in sources():
                    self._error(f"unknown source: {source}")
                    return
                with self.app.lock:
                    self.app.active_source = source
                response = {"status": self.app.status()}
                if body.get("analyze"):
                    response["analysis"] = analyze_source(source)
                response["meta"] = self.app.payload(source)["meta"]
                self._json(response)
            elif path == "/api/analyze":
                source = str(body.get("source") or self.app.active_source)
                frame_override = None
                if source == "live" and self.app.sniffer.aggregator.packets_seen:
                    self.app.sniffer.flush()
                    frame_override = self.app.sniffer.aggregator.snapshot()
                self._json(analyze_source(
                    source,
                    max_alerts=int(body.get("maxAlerts") or 200),
                    frame_override=frame_override,
                ))
            elif path == "/api/sniff/start":
                with self.app.lock:
                    self.app.sniffer.reset()
                    self.app.clear_live_outputs()
                    self.app.sniffer.interface = body.get("interface") or None
                    self.app.sniffer.bpf_filter = str(body.get("filter") or "")
                    self.app.sniffer.max_packets = int(body.get("maxPackets") or 0)
                    self.app.sniffer.duration = int(body.get("duration") or 0)
                    self.app.sniffer.rules_path = None
                    self.app.sniffer.aggregator.block_rules_path = None
                    started = self.app.sniffer.start()
                self._json(started)
            elif path == "/api/sniff/stop":
                status = self.app.sniffer.stop()
                result: dict[str, Any] = {"status": status}
                if status["packets_seen"]:
                    result["analysis"] = analyze_source(
                        "live",
                        frame_override=self.app.sniffer.aggregator.snapshot(),
                    )
                self._json(result)
            elif path == "/api/report":
                source = str(body.get("source") or self.app.active_source)
                self._json(generate_report_bundle(source))
            elif path == "/api/block/add":
                stored = add_rule(body)
                self._json({"rule": stored, "rules": load_rules()})
            elif path == "/api/block/remove":
                removed = remove_rule(str(body.get("id") or ""))
                self._json({"removed": removed, "rules": load_rules()})
            elif path == "/api/block/firewall":
                rule = body.get("rule") or body
                platform_name = str(body.get("platform") or "windows")
                self._json({"commands": firewall_commands(rule, platform_name)})
            elif path == "/api/block/test":
                rules = load_rules()
                blocked, matched = evaluate_flow(body.get("flow") or {}, rules)
                self._json({"blocked": blocked, "matched": matched})
            elif path.startswith("/api/"):
                self._error("unknown API endpoint", 404)
            else:
                self._error("not found", 404)
        except Exception as exc:
            self._error(str(exc), 400)


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """Create a configured local server bound to *host* and *port*."""
    server = ThreadingHTTPServer((host, port), LocalHandler)
    server.app = LocalApp()  # type: ignore[attr-defined]
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the AI-IDS local SOC dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="Open the dashboard in a browser")
    args = parser.parse_args(argv)

    server = create_server(args.host, args.port)
    url = f"http://{args.host}:{args.port}/"
    print(f"AI-IDS local dashboard: {url}")
    print("Press Ctrl+C to stop.")
    if args.open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping AI-IDS local dashboard.")
    finally:
        server.app.sniffer.stop()  # type: ignore[attr-defined]
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
