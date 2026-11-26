"""Command-line interface for training, detection, evaluation and demo runs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from .alerting import save_reports
from .config import PROJECT_ROOT, Settings
from .data import (
    ATTACK_COLUMN,
    LABEL_COLUMN,
    generate_dataset,
    load_dataset,
    save_dataset,
)
from .law_mapping import LawMappingEngine
from .model import IDSModel
from .pipeline import run_detection

DEFAULT_DATA = PROJECT_ROOT / "data" / "sample_traffic.csv"
DEFAULT_MODEL_DIR = PROJECT_ROOT / "models"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "outputs"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-ids",
        description=(
            "AI-Based Intrusion Detection System with Cyber Law Mapping: "
            "explainable ML alerts mapped to legal and compliance requirements."
        ),
    )
    from . import __version__
    parser.add_argument("--version", action="version", version=f"ai-ids {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    data_parser = subparsers.add_parser(
        "generate-data", help="Generate a deterministic sample network-flow dataset"
    )
    data_parser.add_argument("--output", type=Path, default=DEFAULT_DATA)
    data_parser.add_argument("--normal", type=int, default=4000)
    data_parser.add_argument("--per-attack", type=int, default=250)
    data_parser.add_argument("--seed", type=int, default=42)
    data_parser.set_defaults(func=cmd_generate_data)

    train_parser = subparsers.add_parser("train", help="Fit and save the IDS model")
    train_parser.add_argument("--input", type=Path, default=DEFAULT_DATA)
    train_parser.add_argument("--output", type=Path, default=DEFAULT_MODEL_DIR)
    train_parser.add_argument("--quantile", type=float, default=None)
    train_parser.add_argument("--seed", type=int, default=None)
    train_parser.set_defaults(func=cmd_train)

    detect_parser = subparsers.add_parser(
        "detect", help="Detect anomalies and write JSON, Markdown and HTML reports"
    )
    detect_parser.add_argument("--input", type=Path, default=DEFAULT_DATA)
    detect_parser.add_argument("--model", type=Path, default=DEFAULT_MODEL_DIR)
    detect_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_DIR)
    detect_parser.add_argument("--limit", type=int, default=None)
    detect_parser.add_argument("--max-alerts", type=int, default=None)
    detect_parser.set_defaults(func=cmd_detect)

    evaluate_parser = subparsers.add_parser(
        "evaluate", help="Evaluate the detector on a held-out labelled dataset"
    )
    evaluate_parser.add_argument("--input", type=Path, default=DEFAULT_DATA)
    evaluate_parser.add_argument("--output", type=Path, default=None)
    evaluate_parser.add_argument("--test-size", type=float, default=0.30)
    evaluate_parser.add_argument("--quantile", type=float, default=None)
    evaluate_parser.add_argument("--seed", type=int, default=None)
    evaluate_parser.set_defaults(func=cmd_evaluate)

    demo_parser = subparsers.add_parser(
        "demo", help="Generate data, train, detect and write reports in one step"
    )
    demo_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_DIR)
    demo_parser.add_argument("--max-alerts", type=int, default=50)
    demo_parser.set_defaults(func=cmd_demo)

    local_parser = subparsers.add_parser(
        "local", help="Start the interactive local dashboard and API server"
    )
    local_parser.add_argument("--host", default="127.0.0.1")
    local_parser.add_argument("--port", type=int, default=8765)
    local_parser.add_argument("--open", action="store_true")
    local_parser.set_defaults(func=cmd_local)

    analyze_parser = subparsers.add_parser(
        "analyze", help="Analyse sample, real or live traffic with a saved model"
    )
    analyze_parser.add_argument(
        "--source", choices=["sample", "real", "live"], default="sample"
    )
    analyze_parser.add_argument("--max-alerts", type=int, default=200)
    analyze_parser.set_defaults(func=cmd_analyze)

    report_parser = subparsers.add_parser(
        "report", help="Generate a one-click report bundle for a source"
    )
    report_parser.add_argument(
        "--source", choices=["sample", "real", "live"], default="sample"
    )
    report_parser.set_defaults(func=cmd_report)

    sniff_parser = subparsers.add_parser(
        "sniff", help="Capture local traffic to data/live_traffic.csv until Ctrl+C"
    )
    sniff_parser.add_argument("--interface", default=None)
    sniff_parser.add_argument("--filter", default="")
    sniff_parser.add_argument("--max-packets", type=int, default=0)
    sniff_parser.add_argument("--duration", type=int, default=0, help="Stop after this many seconds (0 = unlimited)")
    sniff_parser.add_argument("--list-interfaces", action="store_true")
    sniff_parser.set_defaults(func=cmd_sniff)

    return parser


def cmd_generate_data(args: argparse.Namespace) -> None:
    dataset = generate_dataset(
        n_normal=args.normal,
        n_per_attack=args.per_attack,
        seed=args.seed,
    )
    destination = save_dataset(dataset, args.output)
    print(
        json.dumps(
            {
                "dataset": str(destination),
                "rows": len(dataset),
                "columns": len(dataset.columns),
                "attack_types": sorted(dataset[ATTACK_COLUMN].unique().tolist()),
            },
            indent=2,
        )
    )


def cmd_train(args: argparse.Namespace) -> None:
    settings = Settings.load()
    dataset = load_dataset(args.input)
    model = IDSModel(
        quantile=args.quantile if args.quantile is not None else settings.anomaly_threshold_quantile,
        seed=args.seed if args.seed is not None else settings.random_seed,
        severity_rules=settings.severity_rules,
        classifier_confidence_threshold=settings.classifier_confidence_threshold,
    ).fit(dataset)
    destination = model.save(args.output)
    print(
        json.dumps(
            {
                "model": str(destination),
                "threshold": round(model.threshold, 4),
                **model.metadata,
            },
            indent=2,
        )
    )


def cmd_detect(args: argparse.Namespace) -> None:
    settings = Settings.load()
    dataset = load_dataset(args.input)
    if args.limit:
        dataset = dataset.head(args.limit).copy()
    model = IDSModel.load(args.model)
    law_engine = LawMappingEngine()

    if LABEL_COLUMN in dataset.columns:
        normal = dataset[dataset[LABEL_COLUMN].astype(str).str.lower() == "normal"]
    else:
        normal = dataset
    result = run_detection(
        dataset=dataset,
        model=model,
        normal_dataset=normal,
        settings=settings,
        law_engine=law_engine,
        max_alerts=args.max_alerts,
    )
    paths = save_reports(
        result.alerts,
        result.summary,
        law_engine.disclaimer,
        args.output,
    )
    print(
        json.dumps(
            {
                "summary": result.summary,
                "reports": {key: str(value) for key, value in paths.items()},
            },
            indent=2,
        )
    )


def cmd_evaluate(args: argparse.Namespace) -> None:
    settings = Settings.load()
    dataset = load_dataset(args.input)
    if ATTACK_COLUMN not in dataset.columns or LABEL_COLUMN not in dataset.columns:
        raise SystemExit("Evaluation requires 'label' and 'attack_type' columns")

    seed = args.seed if args.seed is not None else settings.random_seed
    train, test = train_test_split(
        dataset,
        test_size=args.test_size,
        random_state=seed,
        stratify=dataset[ATTACK_COLUMN],
    )
    model = IDSModel(
        quantile=args.quantile if args.quantile is not None else settings.anomaly_threshold_quantile,
        seed=seed,
        severity_rules=settings.severity_rules,
        classifier_confidence_threshold=settings.classifier_confidence_threshold,
    ).fit(train)
    prediction = model.predict(test)

    actual = (test[LABEL_COLUMN].astype(str).str.lower() == "anomaly").to_numpy()
    predicted = prediction.is_anomaly
    metrics: dict[str, object] = {
        "train_rows": len(train),
        "test_rows": len(test),
        "precision": round(float(precision_score(actual, predicted, zero_division=0)), 4),
        "recall": round(float(recall_score(actual, predicted, zero_division=0)), 4),
        "f1": round(float(f1_score(actual, predicted, zero_division=0)), 4),
        "accuracy": round(float(accuracy_score(actual, predicted)), 4),
        "confusion_matrix": confusion_matrix(actual, predicted).tolist(),
        "confusion_matrix_labels": ["normal", "anomaly"],
    }

    true_categories = test[ATTACK_COLUMN].to_numpy()
    classified = (
        predicted
        & (prediction.attack_types != "unknown")
        & (true_categories != "normal")
    )
    metrics["flagged_with_category"] = int(classified.sum())
    if classified.any():
        metrics["category_accuracy_on_flagged"] = round(
            float(
                accuracy_score(
                    true_categories[classified],
                    prediction.attack_types[classified],
                )
            ),
            4,
        )

    destination = args.output or DEFAULT_OUTPUT_DIR / "evaluation.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"metrics": metrics, "saved_to": str(destination)}, indent=2))


def cmd_demo(args: argparse.Namespace) -> None:
    settings = Settings.load()
    dataset_path = DEFAULT_DATA
    if not dataset_path.exists():
        dataset_path = save_dataset(
            generate_dataset(n_normal=2000, n_per_attack=150, seed=settings.random_seed),
            dataset_path,
        )

    dataset = load_dataset(dataset_path)
    model = IDSModel(
        quantile=settings.anomaly_threshold_quantile,
        seed=settings.random_seed,
        severity_rules=settings.severity_rules,
        classifier_confidence_threshold=settings.classifier_confidence_threshold,
    ).fit(dataset)
    model.save(DEFAULT_MODEL_DIR)

    law_engine = LawMappingEngine()
    normal = dataset[dataset[LABEL_COLUMN].astype(str).str.lower() == "normal"]
    result = run_detection(
        dataset=dataset,
        model=model,
        normal_dataset=normal,
        settings=settings,
        law_engine=law_engine,
        max_alerts=args.max_alerts,
    )
    paths = save_reports(
        result.alerts,
        result.summary,
        law_engine.disclaimer,
        args.output,
    )
    print(
        json.dumps(
            {
                "summary": result.summary,
                "reports": {key: str(value) for key, value in paths.items()},
            },
            indent=2,
        )
    )


def cmd_local(args: argparse.Namespace) -> None:
    from .local_server import main as local_main
    local_main(["--host", args.host, "--port", str(args.port)] + (["--open"] if args.open else []))


def cmd_analyze(args: argparse.Namespace) -> None:
    from .local_analysis import analyze_source
    print(json.dumps(analyze_source(args.source, max_alerts=args.max_alerts), indent=2))


def cmd_report(args: argparse.Namespace) -> None:
    from .local_analysis import generate_report_bundle
    print(json.dumps(generate_report_bundle(args.source), indent=2))


def cmd_sniff(args: argparse.Namespace) -> None:
    import time
    from .sniffer import LiveSniffer, interface_choices

    if args.list_interfaces:
        print(json.dumps(interface_choices(), indent=2))
        return

    sniffer = LiveSniffer(
        interface=args.interface,
        bpf_filter=args.filter,
        max_packets=args.max_packets,
        duration=args.duration,
    )
    status = sniffer.start()
    print(json.dumps(status, indent=2))
    if not status["running"]:
        raise SystemExit(1)
    try:
        while sniffer.status()["running"]:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        print(json.dumps(sniffer.stop(), indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    args.func(args)
    return 0
