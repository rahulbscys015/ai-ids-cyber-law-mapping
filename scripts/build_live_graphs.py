"""Render saved live/local traffic graph images.

When a real capture exists (``data/live_traffic.csv``) the graphs describe it.
Before the first capture, clearly labelled preview graphs are generated from
the sample dataset so the repository still contains reproducible local-mode
examples.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ai_ids.local_analysis import build_payload  # noqa: E402

LIVE_CSV = ROOT / "data" / "live_traffic.csv"
SAMPLE_CSV = ROOT / "data" / "sample_traffic.csv"
GRAPHS = ROOT / "docs" / "graphs"

BG = "#070d18"
PANEL = "#111c2e"
TEXT = "#e8f0fb"
MUTED = "#93a5c0"
CYAN = "#35d6f5"
BLUE = "#5b8cff"
RED = "#ff5d73"
AMBER = "#ffb547"
GREEN = "#43e0a1"
VIOLET = "#9b7bff"


def style_axes(ax, title: str) -> None:
    ax.set_facecolor(PANEL)
    ax.set_title(title, color=TEXT, fontsize=14, fontweight="bold", pad=14)
    ax.tick_params(colors=MUTED, labelsize=9)
    for spine in ax.spines.values():
        spine.set_color("#44536b")
    ax.grid(axis="y", color="#253044", linewidth=.8)
    ax.set_axisbelow(True)


def save(fig, name: str) -> Path:
    GRAPHS.mkdir(parents=True, exist_ok=True)
    target = GRAPHS / name
    fig.savefig(target, dpi=150, bbox_inches="tight", facecolor=BG)
    plt.close(fig)
    print(f"Wrote {target}")
    return target


def main() -> None:
    live_exists = LIVE_CSV.exists() and LIVE_CSV.stat().st_size > 100
    source = "live" if live_exists else "sample"
    label = "local capture" if live_exists else "sample preview (no capture yet)"
    payload = build_payload(source, traffic_limit=5000)
    flows = payload["flows"]
    charts = payload["charts"]
    prefix = "live_" if live_exists else "live_preview_"

    protocols = Counter(str(row["protocol"]) for row in flows)
    fig, ax = plt.subplots(figsize=(9, 5), facecolor=BG)
    ax.bar(list(protocols), list(protocols.values()), color=[CYAN, BLUE, VIOLET, GREEN, AMBER][:len(protocols)])
    style_axes(ax, f"Protocol distribution - {label}")
    ax.set_ylabel("Flows", color=MUTED)
    save(fig, f"{prefix}protocols.png")

    severities = charts.get("severity", {}).get("values", [0, 0, 0])
    severity_labels = charts.get("severity", {}).get("labels", ["Critical", "High", "Medium"])
    fig, ax = plt.subplots(figsize=(9, 5), facecolor=BG)
    bars = ax.bar(severity_labels, severities, color=[RED, AMBER, CYAN][:len(severities)])
    style_axes(ax, f"Alert severity - {label}")
    ax.set_ylabel("Alerts", color=MUTED)
    for bar, value in zip(bars, severities):
        ax.text(bar.get_x() + bar.get_width() / 2, value, str(value), color=TEXT,
                ha="center", va="bottom", fontsize=10)
    save(fig, f"{prefix}severity.png")

    traffic = charts.get("traffic", {})
    labels = traffic.get("labels", [])
    normal = traffic.get("normal", [])
    attacks = traffic.get("attacks", [])
    fig, ax = plt.subplots(figsize=(11, 5), facecolor=BG)
    x = range(len(labels))
    ax.bar(x, normal, color=BLUE, label="Normal", width=.85)
    ax.bar(x, attacks, bottom=normal, color=RED, label="Attack", width=.85)
    style_axes(ax, f"Traffic and detections - {label}")
    ax.set_xlabel("Observation windows", color=MUTED)
    ax.set_ylabel("Flows", color=MUTED)
    ax.legend(facecolor=PANEL, edgecolor="#44536b", labelcolor=TEXT)
    save(fig, f"{prefix}traffic.png")

    summary = {
        "source": source,
        "label": label,
        "flows": len(flows),
        "flagged": payload["meta"].get("flaggedFlows", 0),
        "protocols": dict(protocols),
    }
    target = GRAPHS / f"{prefix}summary.json"
    target.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {target}")


if __name__ == "__main__":
    main()
