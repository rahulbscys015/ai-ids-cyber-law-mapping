"""Train and evaluate the AI-IDS on the prepared NSL-KDD sample.

Usage::

    python scripts/train_real.py

The script fits :class:`ai_ids.model.IDSModel` on the real training subset,
writes the bundle to ``models/real``, runs detection over the held-out real
test subset, saves real_* reports and evaluation metrics, and renders static
dark-style PNG charts to ``docs/graphs/real_*.png``.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ai_ids.alerting import save_reports  # noqa: E402
from ai_ids.config import Settings  # noqa: E402
from ai_ids.data import (  # noqa: E402
    ATTACK_COLUMN,
    LABEL_COLUMN,
    load_dataset,
)
from ai_ids.law_mapping import LawMappingEngine  # noqa: E402
from ai_ids.model import IDSModel  # noqa: E402
from ai_ids.pipeline import run_detection  # noqa: E402

RAW_DIR = ROOT / "data" / "raw" / "nsl_kdd"
DEFAULT_TRAIN = RAW_DIR / "prepared_train.csv"
DEFAULT_TEST = RAW_DIR / "prepared_test.csv"
DEFAULT_MODEL_DIR = ROOT / "models" / "real"
DEFAULT_OUTPUTS = ROOT / "outputs"
DEFAULT_GRAPHS = ROOT / "docs" / "graphs"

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


def _style_axes(ax: plt.Axes) -> None:
    ax.set_facecolor(PANEL)
    ax.grid(axis="y", color=GRID, alpha=0.55, linewidth=0.7)
    ax.set_axisbelow(True)
    ax.tick_params(colors=MUTED, labelsize=8)
    for spine in ax.spines.values():
        spine.set_color(GRID)
        spine.set_alpha(0.6)
    ax.yaxis.label.set_color(MUTED)
    ax.xaxis.label.set_color(MUTED)
    ax.title.set_color(TEXT)


def _save_graph(fig: plt.Figure, graphs_dir: Path, name: str) -> Path:
    fig.patch.set_facecolor(BG)
    fig.tight_layout()
    target = graphs_dir / name
    if target.exists():
        raise FileExistsError(f"Refusing to overwrite existing graph: {target}")
    fig.savefig(target, dpi=150, facecolor=BG)
    plt.close(fig)
    return target


def _write_real_reports(
    alerts: list[object], summary: dict[str, object], disclaimer: str, output_dir: Path
) -> dict[str, Path]:
    """Call save_reports() and place its output under outputs/real_* names."""
    sources = {
        "json": "alerts.json",
        "markdown": "alerts.md",
        "html": "ids_report.html",
    }
    destinations = {
        "json": output_dir / "real_alerts.json",
        "markdown": output_dir / "real_alerts.md",
        "html": output_dir / "real_ids_report.html",
    }
    for destination in destinations.values():
        if destination.exists():
            raise FileExistsError(f"Refusing to overwrite {destination}")
    with tempfile.TemporaryDirectory(dir=output_dir, prefix=".real_reports_") as tmp:
        staged = save_reports(alerts, summary, disclaimer, Path(tmp))
        results = {}
        for key, source_name in sources.items():
            results[key] = Path(shutil.move(str(staged[key]), str(destinations[key])))
    return results


def _evaluate(
    test: "object", prediction: object, train_rows: int
) -> dict[str, object]:
    actual = (test[LABEL_COLUMN].astype(str).str.lower() == "anomaly").to_numpy()
    predicted = np.asarray(prediction.is_anomaly, dtype=bool)
    actual_families = test[ATTACK_COLUMN].astype(str).to_numpy()
    predicted_families = np.asarray(prediction.attack_types, dtype=object)

    metrics: dict[str, object] = {
        "dataset": "NSL-KDD KDDTrain+ / KDDTest+ (family-balanced samples)",
        "train_rows": int(train_rows),
        "test_rows": int(len(test)),
        "precision": round(float(precision_score(actual, predicted, zero_division=0)), 4),
        "recall": round(float(recall_score(actual, predicted, zero_division=0)), 4),
        "f1": round(float(f1_score(actual, predicted, zero_division=0)), 4),
        "accuracy": round(float(accuracy_score(actual, predicted)), 4),
        "confusion_matrix": confusion_matrix(actual, predicted).tolist(),
        "confusion_matrix_labels": ["normal", "anomaly"],
    }

    with_category = (
        predicted
        & (predicted_families != "unknown")
        & (actual_families != "normal")
    )
    metrics["flagged_with_category"] = int(with_category.sum())
    metrics["category_accuracy_on_flagged"] = (
        round(
            float(
                accuracy_score(
                    actual_families[with_category], predicted_families[with_category]
                )
            ),
            4,
        )
        if with_category.any()
        else 0.0
    )

    per_family: dict[str, object] = {}
    for family in ("dos", "probe", "r2l", "u2r"):
        is_family = actual_families == family
        per_family[family] = {
            "rows": int(is_family.sum()),
            "detected": int((predicted & is_family).sum()),
            "recall": round(
                float((predicted & is_family).sum() / max(is_family.sum(), 1)), 4
            ),
            "classified_correctly": int(
                (with_category & is_family & (predicted_families == family)).sum()
            ),
        }
    is_normal = actual_families == "normal"
    per_family["normal"] = {
        "rows": int(is_normal.sum()),
        "false_positives": int((predicted & is_normal).sum()),
        "specificity": round(
            float((~predicted & is_normal).sum() / max(is_normal.sum(), 1)), 4
        ),
    }
    metrics["per_family"] = per_family
    return metrics


def _build_graphs(
    graphs_dir: Path,
    summary: dict[str, object],
    metrics: dict[str, object],
    test: "object",
) -> list[Path]:
    graphs_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    # Traffic by attack category: ground truth vs. flagged flows.
    true_categories = test[ATTACK_COLUMN].value_counts().sort_index()
    detected = summary["category_counts"]
    names = [name.replace("_", " ").upper() for name in true_categories.index]
    positions = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(9.5, 4.4))
    ax.bar(
        positions - 0.2, true_categories.to_numpy(), width=0.4,
        color=BLUE, alpha=0.9, label="Actual flows",
    )
    ax.bar(
        positions + 0.2, [detected.get(name, 0) for name in true_categories.index],
        width=0.4, color=RED, alpha=0.9, label="Flagged flows",
    )
    _style_axes(ax)
    ax.set_title("NSL-KDD test traffic by attack category", fontsize=12, weight="bold")
    ax.set_ylabel("Flows")
    ax.set_xticks(positions, names, rotation=20, ha="right")
    ax.legend(facecolor=PANEL, edgecolor=GRID, labelcolor=TEXT, fontsize=8)
    written.append(_save_graph(fig, graphs_dir, "real_attack_categories.png"))

    # Severity distribution of flagged flows.
    severity = summary["severity_counts"]
    colors = {"Critical": RED, "High": AMBER, "Medium": CYAN, "Low": GREEN}
    fig, ax = plt.subplots(figsize=(7, 4.2))
    bars = ax.bar(
        list(severity), list(severity.values()),
        color=[colors.get(key, VIOLET) for key in severity], width=0.55,
    )
    _style_axes(ax)
    ax.set_title("Real-run alert severity distribution", fontsize=12, weight="bold")
    ax.set_ylabel("Alerts")
    for bar, value in zip(bars, severity.values()):
        ax.text(
            bar.get_x() + bar.get_width() / 2, value + 5, str(value),
            ha="center", color=TEXT, fontsize=9, weight="bold",
        )
    written.append(_save_graph(fig, graphs_dir, "real_severity_distribution.png"))

    # Framework coverage across all flagged flows.
    frameworks = summary["framework_counts"]
    keys = list(frameworks)
    fig, ax = plt.subplots(figsize=(9, 4.6))
    bars = ax.barh(
        keys[::-1], [frameworks[key] for key in keys][::-1],
        color=VIOLET, alpha=0.85, height=0.62,
    )
    _style_axes(ax)
    ax.grid(axis="x", color=GRID, alpha=0.55, linewidth=0.7)
    ax.set_title("Real-run compliance and legal framework coverage", fontsize=12, weight="bold")
    ax.set_xlabel("Mapped alerts")
    for bar, key in zip(bars, keys[::-1]):
        ax.text(
            frameworks[key] + 10, bar.get_y() + bar.get_height() / 2,
            str(frameworks[key]), va="center", color=TEXT, fontsize=8,
        )
    written.append(_save_graph(fig, graphs_dir, "real_framework_coverage.png"))

    # Held-out performance metrics.
    metric_names = [
        "Precision", "Recall", "F1 score", "Accuracy", "Attack-type accuracy",
    ]
    metric_values = [
        metrics["precision"], metrics["recall"], metrics["f1"],
        metrics["accuracy"], metrics["category_accuracy_on_flagged"],
    ]
    fig, ax = plt.subplots(figsize=(9, 4.2))
    bars = ax.bar(
        metric_names, metric_values,
        color=[CYAN, GREEN, VIOLET, BLUE, AMBER], width=0.58,
    )
    _style_axes(ax)
    ax.set_ylim(0, 1.1)
    ax.set_title("Real NSL-KDD held-out model performance", fontsize=12, weight="bold")
    ax.set_ylabel("Score")
    for bar, value in zip(bars, metric_values):
        ax.text(
            bar.get_x() + bar.get_width() / 2, value + 0.02, f"{value:.4f}",
            ha="center", color=TEXT, fontsize=9, weight="bold",
        )
    written.append(_save_graph(fig, graphs_dir, "real_model_metrics.png"))

    # Confusion matrix.
    matrix = np.array(metrics["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(5.6, 4.4))
    ax.imshow(matrix, cmap="Blues", vmin=0, vmax=max(int(matrix.max()), 1))
    labels = metrics["confusion_matrix_labels"]
    ax.set_xticks([0, 1], [f"Predicted {labels[0]}", f"Predicted {labels[1]}"])
    ax.set_yticks([0, 1], [f"Actual {labels[0]}", f"Actual {labels[1]}"])
    ax.set_title("Real NSL-KDD confusion matrix - held-out test set", fontsize=12, weight="bold")
    for (row, col), value in np.ndenumerate(matrix):
        ax.text(
            col, row, str(value), ha="center", va="center", fontsize=16,
            weight="bold", color=TEXT if (row == col or value < 20) else BG,
        )
    ax.grid(False)
    ax.tick_params(colors=TEXT, labelsize=9)
    for spine in ax.spines.values():
        spine.set_color(GRID)
    written.append(_save_graph(fig, graphs_dir, "real_confusion_matrix.png"))
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train-csv", type=Path, default=DEFAULT_TRAIN)
    parser.add_argument("--test-csv", type=Path, default=DEFAULT_TEST)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUTS)
    parser.add_argument("--graphs-dir", type=Path, default=DEFAULT_GRAPHS)
    parser.add_argument("--max-alerts", type=int, default=50)
    args = parser.parse_args(argv)

    train = load_dataset(args.train_csv)
    test = load_dataset(args.test_csv)
    settings = Settings.load()

    model = IDSModel(
        quantile=settings.anomaly_threshold_quantile,
        seed=settings.random_seed,
        severity_rules=settings.severity_rules,
        classifier_confidence_threshold=settings.classifier_confidence_threshold,
    ).fit(train)
    model_path = model.save(args.model_dir)

    law_engine = LawMappingEngine()
    normal_train = train[train[LABEL_COLUMN].astype(str).str.lower() == "normal"]
    result = run_detection(
        dataset=test,
        model=model,
        normal_dataset=normal_train,
        settings=settings,
        law_engine=law_engine,
        max_alerts=args.max_alerts,
    )
    reports = _write_real_reports(
        result.alerts, result.summary, law_engine.disclaimer, args.output_dir
    )

    metrics = _evaluate(test, model.predict(test), len(train))
    metrics["model_path"] = str(model_path.relative_to(ROOT))
    metrics["model_threshold"] = round(float(model.threshold), 4)
    metrics["reports"] = {key: str(path.relative_to(ROOT)) for key, path in reports.items()}
    metrics_path = args.output_dir / "real_evaluation.json"
    if metrics_path.exists():
        raise FileExistsError(f"Refusing to overwrite {metrics_path}")
    metrics_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

    graphs = _build_graphs(args.graphs_dir, result.summary, metrics, test)

    print(
        json.dumps(
            {
                "model": str(model_path),
                "reports": {key: str(path) for key, path in reports.items()},
                "evaluation": str(metrics_path),
                "metrics": {
                    key: metrics[key]
                    for key in (
                        "precision", "recall", "f1", "accuracy",
                        "category_accuracy_on_flagged",
                    )
                },
                "graphs": [str(path) for path in graphs],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
