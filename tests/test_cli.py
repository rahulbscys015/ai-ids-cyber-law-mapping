"""Smoke tests for the command-line interface."""

from __future__ import annotations

from ai_ids.cli import main


def test_generate_data_command(tmp_path, capsys) -> None:
    destination = tmp_path / "flows.csv"
    assert main(
        [
            "generate-data",
            "--output",
            str(destination),
            "--normal",
            "60",
            "--per-attack",
            "6",
        ]
    ) == 0
    assert destination.exists()
    assert "rows" in capsys.readouterr().out


def test_train_detect_evaluate_commands(tmp_path, capsys) -> None:
    data = tmp_path / "flows.csv"
    assert main(
        [
            "generate-data",
            "--output",
            str(data),
            "--normal",
            "300",
            "--per-attack",
            "30",
            "--seed",
            "19",
        ]
    ) == 0
    capsys.readouterr()

    model_dir = tmp_path / "model"
    assert main(["train", "--input", str(data), "--output", str(model_dir)]) == 0
    capsys.readouterr()

    output_dir = tmp_path / "reports"
    assert main(
        [
            "detect",
            "--input",
            str(data),
            "--model",
            str(model_dir),
            "--output",
            str(output_dir),
            "--max-alerts",
            "4",
        ]
    ) == 0
    assert (output_dir / "alerts.json").exists()
    assert (output_dir / "ids_report.html").exists()
    capsys.readouterr()

    assert main(
        ["evaluate", "--input", str(data), "--output", str(tmp_path / "metrics.json")]
    ) == 0
    assert (tmp_path / "metrics.json").exists()
