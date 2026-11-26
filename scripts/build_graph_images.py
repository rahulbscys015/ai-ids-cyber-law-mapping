"""Generate static PNG charts for the AI-IDS repository."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUTPUTS = ROOT / "outputs"
GRAPHS = ROOT / "docs" / "graphs"
BUCKET = 100

BG = "#0b1424"
PANEL = "#111c2e"
TEXT = "#e8f0fb"
MUTED = "#93a5c0"
CYAN = "#35d6f5"
BLUE = "#5b8cff"
VIOLET = "#9b7bff"
RED = "#ff5d73"
AMBER = "#ffb547"
GREEN = "#43e0a1"
GRID = "#22304a"


def style_axes(ax: plt.Axes) -> None:
    ax.set_facecolor(PANEL)
    ax.grid(axis="y", color=GRID, alpha=.55, linewidth=.7)
    ax.set_axisbelow(True)
    ax.tick_params(colors=MUTED, labelsize=8)
    for spine in ax.spines.values():
        spine.set_color(GRID)
        spine.set_alpha(.6)
    ax.yaxis.label.set_color(MUTED)
    ax.xaxis.label.set_color(MUTED)
    ax.title.set_color(TEXT)


def save(fig: plt.Figure, name: str) -> None:
    fig.patch.set_facecolor(BG)
    fig.tight_layout()
    target = GRAPHS / name
    fig.savefig(target, dpi=150, facecolor=BG)
    plt.close(fig)
    print(f"Wrote {target}")


def load(name: str) -> dict:
    with (OUTPUTS / name).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def traffic_series() -> tuple[list[str], list[int], list[int]]:
    labels, attacks, normal = [], [], []
    total = attack = 0
    last = 0
    with (ROOT / "data" / "sample_traffic.csv").open(encoding="utf-8", newline="") as handle:
        for last, row in enumerate(csv.DictReader(handle), start=1):
            total += 1
            attack += row.get("label", "").strip().lower() != "normal"
            if total == BUCKET:
                labels.append(f"{last - BUCKET + 1}-{last}")
                attacks.append(attack)
                normal.append(total - attack)
                total = attack = 0
    if total:
        labels.append(f"{last - total + 1}-{last}")
        attacks.append(attack)
        normal.append(total - attack)
    return labels, normal, attacks


def main() -> None:
    GRAPHS.mkdir(parents=True, exist_ok=True)
    summary = load("alerts.json")["summary"]
    metrics = load("evaluation.json")

    labels, normal, attacks = traffic_series()
    fig, ax = plt.subplots(figsize=(11, 4.2))
    x = np.arange(len(labels))
    ax.bar(x, normal, color=BLUE, alpha=.85, label="Normal flows", width=.9)
    ax.bar(x, attacks, bottom=normal, color=RED, alpha=.9, label="Attack flows", width=.9)
    style_axes(ax)
    ax.set_title("Network traffic and detected attack flows", fontsize=12, weight="bold")
    ax.set_xlabel("Observation window (100 flows each)")
    ax.set_ylabel("Flows")
    ax.set_xticks(x[::3])
    ax.set_xticklabels([labels[i] for i in x[::3]], rotation=45, ha="right")
    ax.legend(facecolor=PANEL, edgecolor=GRID, labelcolor=TEXT, fontsize=8)
    save(fig, "traffic_and_detections.png")

    categories = summary["category_counts"]
    fig, ax = plt.subplots(figsize=(8, 4.4))
    names = [k.replace("_", " ").upper() for k in categories]
    values = list(categories.values())
    colors = [CYAN, BLUE, VIOLET, RED, AMBER, GREEN, MUTED]
    bars = ax.barh(names[::-1], values[::-1], color=colors[:len(values)][::-1], height=.65)
    style_axes(ax)
    ax.grid(axis="x", color=GRID, alpha=.55, linewidth=.7)
    ax.set_title("Flagged flows by attack category", fontsize=12, weight="bold")
    ax.set_xlabel("Flows")
    for bar, value in zip(bars, values[::-1]):
        ax.text(value + 2, bar.get_y() + bar.get_height() / 2, str(value), va="center", color=TEXT, fontsize=8)
    save(fig, "attack_categories.png")

    severity = summary["severity_counts"]
    fig, ax = plt.subplots(figsize=(7, 4.2))
    sev_colors = [RED, AMBER, CYAN]
    bars = ax.bar(list(severity), list(severity.values()), color=sev_colors, width=.55)
    style_axes(ax)
    ax.set_title("Alert severity distribution", fontsize=12, weight="bold")
    ax.set_ylabel("Alerts")
    for bar, value in zip(bars, severity.values()):
        ax.text(bar.get_x() + bar.get_width()/2, value + 5, str(value), ha="center", color=TEXT, fontsize=9, weight="bold")
    save(fig, "severity_distribution.png")

    frameworks = summary["framework_counts"]
    fig, ax = plt.subplots(figsize=(9, 4.6))
    keys = list(frameworks)
    bars = ax.barh(keys[::-1], [frameworks[k] for k in keys][::-1], color=VIOLET, alpha=.85, height=.62)
    style_axes(ax)
    ax.grid(axis="x", color=GRID, alpha=.55, linewidth=.7)
    ax.set_title("Compliance and legal framework coverage", fontsize=12, weight="bold")
    ax.set_xlabel("Mapped alerts")
    for bar, key in zip(bars, keys[::-1]):
        ax.text(frameworks[key] + 10, bar.get_y() + bar.get_height()/2, str(frameworks[key]), va="center", color=TEXT, fontsize=8)
    save(fig, "framework_coverage.png")

    metric_names = ["Precision", "Recall", "F1 score", "Accuracy", "Attack-type accuracy"]
    metric_values = [metrics["precision"], metrics["recall"], metrics["f1"], metrics["accuracy"], metrics["category_accuracy_on_flagged"]]
    fig, ax = plt.subplots(figsize=(9, 4.2))
    bars = ax.bar(metric_names, metric_values, color=[CYAN, GREEN, VIOLET, BLUE, AMBER], width=.58)
    style_axes(ax)
    ax.set_ylim(0, 1.08)
    ax.set_title("Held-out model performance", fontsize=12, weight="bold")
    ax.set_ylabel("Score")
    for bar, value in zip(bars, metric_values):
        ax.text(bar.get_x() + bar.get_width()/2, value + .02, f"{value:.4f}", ha="center", color=TEXT, fontsize=9, weight="bold")
    save(fig, "model_metrics.png")

    matrix = np.array(metrics["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(5.6, 4.4))
    ax.imshow(matrix, cmap="Blues", vmin=0, vmax=matrix.max())
    labels = metrics["confusion_matrix_labels"]
    ax.set_xticks([0, 1], [f"Predicted {labels[0]}", f"Predicted {labels[1]}"])
    ax.set_yticks([0, 1], [f"Actual {labels[0]}", f"Actual {labels[1]}"])
    ax.set_title("Confusion matrix — held-out test set", fontsize=12, weight="bold")
    for (row, col), value in np.ndenumerate(matrix):
        ax.text(col, row, str(value), ha="center", va="center", fontsize=16, weight="bold",
                color=TEXT if (row == col or value < 20) else "#0b1424")
    ax.grid(False)
    ax.tick_params(colors=TEXT, labelsize=9)
    for spine in ax.spines.values():
        spine.set_color(GRID)
    save(fig, "confusion_matrix.png")


if __name__ == "__main__":
    main()
