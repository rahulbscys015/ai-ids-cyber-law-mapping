"""Build the static, multi-source dashboard data file.

The generated ``dashboard/data.js`` contains sample, real and live payloads so
the dashboard works on GitHub Pages without a backend. When served by
``ai_ids.local_server`` the same UI additionally calls the local APIs for live
sniffing, blocking and one-click reports.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ai_ids.local_analysis import build_payload, load_flows, sources  # noqa: E402

DASHBOARD = ROOT / "dashboard"


def main() -> None:
    payloads: dict[str, dict] = {}
    for source in sources():
        try:
            if source == "live":
                # Static hosting must never embed packets or alerts captured on
                # a user's machine. Keep the live view empty until a local
                # backend run supplies it through the APIs.
                empty = load_flows("live").iloc[0:0]
                payload = build_payload(
                    source,
                    traffic_limit=2500,
                    frame_override=empty,
                )
                payload["alerts"] = []
                payload["meta"]["generatedAt"] = "—"
                payload["meta"]["totalFlows"] = 0
                payload["meta"]["flaggedFlows"] = 0
                payload["meta"]["anomalyRate"] = 0
                payload["meta"]["threshold"] = 0
                payload["meta"]["alertsReported"] = 0
                payload["meta"]["triageMode"] = ""
                for chart in ("categories", "frameworks", "protocols", "services", "talkers", "ports"):
                    payload["charts"][chart] = {"labels": [], "values": []}
                payload["charts"]["severity"] = {
                    "labels": ["Critical", "High", "Medium"],
                    "values": [0, 0, 0],
                }
                payloads[source] = payload
            else:
                payloads[source] = build_payload(source, traffic_limit=2500)
        except Exception as exc:
            payloads[source] = {
                "meta": {
                    "source": source,
                    "sourceLabel": source.title(),
                    "generatedAt": "—",
                    "totalFlows": 0,
                    "flaggedFlows": 0,
                    "anomalyRate": 0,
                    "threshold": 0,
                    "alertsReported": 0,
                    "disclaimer": f"Data not available: {exc}",
                    "flowsAvailable": 0,
                    "flowsInTable": 0,
                },
                "metrics": {},
                "charts": {
                    "traffic": {"labels": [], "attacks": [], "normal": []},
                    "categories": {"labels": [], "values": [], "raw": {}},
                    "severity": {"labels": ["Critical", "High", "Medium"], "values": [0, 0, 0]},
                    "frameworks": {"labels": [], "values": []},
                    "confusion": {"matrix": [[0, 0], [0, 0]], "labels": ["normal", "anomaly"]},
                    "protocols": {"labels": [], "values": []},
                    "services": {"labels": [], "values": []},
                    "talkers": {"labels": [], "values": []},
                    "ports": {"labels": [], "values": []},
                },
                "alerts": [],
                "flows": [],
            }

    document = {
        "static": True,
        "activeSource": "sample",
        "sources": payloads,
    }
    DASHBOARD.mkdir(parents=True, exist_ok=True)
    target = DASHBOARD / "data.js"
    encoded = json.dumps(document, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    target.write_text(f"window.IDS_DASHBOARD_DATA = {encoded};\n", encoding="utf-8")
    print(f"Wrote {target} ({target.stat().st_size:,} bytes)")
    for source, payload in payloads.items():
        print(f"  {source}: {payload['meta'].get('flowsAvailable', 0)} flows, "
              f"{len(payload.get('alerts', []))} alerts")


if __name__ == "__main__":
    main()
