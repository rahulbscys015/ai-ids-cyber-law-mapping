"""Structured JSON, Markdown and self-contained HTML alert reports."""

from __future__ import annotations

import html
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence


@dataclass
class Alert:
    """One explainable, compliance-enriched intrusion alert."""

    alert_id: str
    timestamp: str
    row_index: int
    anomaly_score: float
    threshold: float
    severity: str
    detection_source: str
    attack_type: str
    attack_description: str
    classifier_confidence: float
    features: dict[str, Any]
    explanations: list[dict[str, Any]]
    explanation_text: str
    mitre_techniques: list[str]
    compliance_mappings: list[dict[str, str]]
    response_actions: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def write_json(
    alerts: Sequence[Alert],
    summary: Mapping[str, Any],
    disclaimer: str,
    destination: Path | str,
) -> Path:
    """Write machine-readable alerts and summary to JSON."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "disclaimer": disclaimer,
        "summary": dict(summary),
        "alerts": [alert.to_dict() for alert in alerts],
    }
    target.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return target


def render_markdown(
    alerts: Sequence[Alert],
    summary: Mapping[str, Any],
    disclaimer: str,
) -> str:
    """Render an analyst-readable Markdown report."""
    lines: list[str] = [
        "# AI-Based Intrusion Detection - Alert Report",
        "",
        f"**Generated:** {summary.get('generated_at', 'unknown')}  ",
        f"**Disclaimer:** {disclaimer}",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total flows analysed | {summary.get('total_flows', 0):,} |",
        f"| Flagged anomalies | {summary.get('flagged_flows', 0):,} |",
        f"| Anomaly rate | {float(summary.get('anomaly_rate', 0.0)):.2%} |",
        f"| Decision threshold | {float(summary.get('threshold', 0.0)):.4f} |",
        "",
        "### Severity breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity, count in sorted(summary.get("severity_counts", {}).items()):
        lines.append(f"| {severity} | {count} |")

    lines.extend(["", "### Detected categories", "", "| Category | Count |", "| --- | ---: |"])
    for category, count in sorted(summary.get("category_counts", {}).items()):
        lines.append(f"| {category} | {count} |")

    lines.extend(
        ["", "### Compliance framework coverage", "", "| Framework | Mappings |", "| --- | ---: |"]
    )
    for framework, count in sorted(summary.get("framework_counts", {}).items()):
        lines.append(f"| {framework} | {count} |")

    lines.extend(
        [
            "",
            "## Alert overview",
            "",
            "| Alert | Flow row | Severity | Source | Category | Score | MITRE |",
            "| --- | ---: | --- | --- | --- | ---: | --- |",
        ]
    )
    for alert in alerts[:25]:
        techniques = ", ".join(alert.mitre_techniques[:2]) or "unclassified"
        lines.append(
            f"| {alert.alert_id} | {alert.row_index} | {alert.severity} | "
            f"{alert.detection_source} | {alert.attack_type} | "
            f"{alert.anomaly_score:.4f} | {techniques} |"
        )
    if len(alerts) > 25:
        lines.append(f"| ... | | | | | {len(alerts) - 25} more alerts in JSON |")

    lines.extend(["", "## Detailed alerts", ""])
    for alert in alerts[:10]:
        lines.extend(
            [
                f"### {alert.alert_id} - {alert.severity} - {alert.attack_type}",
                "",
                f"{alert.attack_description}. Anomaly score **{alert.anomaly_score:.4f}** "
                f"(threshold {alert.threshold:.4f}); classifier confidence "
                f"{alert.classifier_confidence:.0%}; fired by "
                f"**{alert.detection_source}**.",
                "",
                f"**Explanation:** {alert.explanation_text}",
                "",
                "| Feature | Observed | Normal | Contribution | Why it matters |",
                "| --- | --- | --- | ---: | --- |",
            ]
        )
        for item in alert.explanations:
            lines.append(
                f"| {item['feature']} | {item['value']} | {item['normal_baseline']} | "
                f"{float(item['contribution']):+.4f} | {item['reason']} |"
            )

        lines.extend(["", "**Law and compliance mapping**", "", "| Framework | Reference | Requirement |", "| --- | --- | --- |"])
        for mapping in alert.compliance_mappings:
            lines.append(
                f"| {mapping['framework']} | {mapping['reference']} | {mapping['title']} |"
            )

        lines.extend(["", "**Recommended response**", ""])
        lines.extend(f"- {action}" for action in alert.response_actions)
        lines.append("")

    if len(alerts) > 10:
        lines.append(f"Detailed sections are limited to 10 alerts; see `alerts.json` for all {len(alerts)}.")

    return "\n".join(lines) + "\n"


_STYLE = """
:root { color-scheme: light; font-family: Segoe UI, Arial, sans-serif; }
body { margin: 0; background: #f4f6f9; color: #1c2733; }
.wrap { max-width: 1180px; margin: 0 auto; padding: 32px 24px 64px; }
h1 { color: #12395c; font-size: 28px; margin-bottom: 4px; }
h2 { color: #12395c; font-size: 21px; border-bottom: 2px solid #d8e2ec; padding-bottom: 6px; margin-top: 34px; }
h3 { color: #1b4f7a; font-size: 17px; margin-bottom: 6px; }
.sub { color: #5b6b7b; font-size: 14px; }
.note { background: #fff8e6; border-left: 4px solid #d99b16; padding: 10px 14px; font-size: 13px; margin: 16px 0; }
table { border-collapse: collapse; width: 100%; background: #fff; margin: 12px 0 20px; font-size: 13px; }
th, td { border: 1px solid #d8e2ec; padding: 8px 10px; text-align: left; vertical-align: top; }
th { background: #eaf1f7; color: #12395c; }
tr:nth-child(even) td { background: #fafcfd; }
.alert { background: #fff; border: 1px solid #d8e2ec; border-left: 5px solid #2f6fa8; padding: 16px 18px; margin: 16px 0; }
.alert.Critical { border-left-color: #c0392b; }
.alert.High { border-left-color: #e07b39; }
.alert.Medium { border-left-color: #d4a72c; }
.tag { display: inline-block; background: #eaf1f7; color: #12395c; border-radius: 3px; padding: 2px 8px; font-size: 12px; margin-right: 6px; }
ul { margin: 6px 0 0 18px; padding: 0; font-size: 13px; }
"""


def render_html(
    alerts: Sequence[Alert],
    summary: Mapping[str, Any],
    disclaimer: str,
) -> str:
    """Render a styled, offline HTML report with escaped dynamic content."""
    parts: list[str] = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<title>AI IDS Alert Report</title><style>",
        _STYLE,
        "</style></head><body><div class='wrap'>",
        "<h1>AI-Based Intrusion Detection System</h1>",
        "<p class='sub'>Explainable anomaly detection with cyber law mapping</p>",
        f"<p class='sub'>Generated: {_escape(summary.get('generated_at', 'unknown'))}</p>",
        f"<div class='note'><strong>Disclaimer:</strong> {_escape(disclaimer)}</div>",
        "<h2>Executive summary</h2>",
        "<table><tr><th>Metric</th><th>Value</th></tr>",
        f"<tr><td>Total flows analysed</td><td>{int(summary.get('total_flows', 0)):,}</td></tr>",
        f"<tr><td>Flagged anomalies</td><td>{int(summary.get('flagged_flows', 0)):,}</td></tr>",
        f"<tr><td>Anomaly rate</td><td>{float(summary.get('anomaly_rate', 0.0)):.2%}</td></tr>",
        f"<tr><td>Decision threshold</td><td>{float(summary.get('threshold', 0.0)):.4f}</td></tr>",
        "</table>",
        "<h2>Severity and category distribution</h2><table>",
        "<tr><th>Severity</th><th>Count</th><th>Category</th><th>Count</th></tr>",
    ]
    severities = sorted(summary.get("severity_counts", {}).items())
    categories = sorted(summary.get("category_counts", {}).items())
    for index in range(max(len(severities), len(categories))):
        sev = severities[index] if index < len(severities) else ("", "")
        cat = categories[index] if index < len(categories) else ("", "")
        parts.append(
            f"<tr><td>{_escape(sev[0])}</td><td>{sev[1]}</td>"
            f"<td>{_escape(cat[0])}</td><td>{cat[1]}</td></tr>"
        )
    parts.append("</table><h2>Compliance framework coverage</h2><table>")
    parts.append("<tr><th>Framework</th><th>Mappings</th></tr>")
    for framework, count in sorted(summary.get("framework_counts", {}).items()):
        parts.append(f"<tr><td>{_escape(framework)}</td><td>{count}</td></tr>")
    parts.append("</table><h2>Alert overview</h2><table>")
    parts.append(
        "<tr><th>Alert</th><th>Row</th><th>Severity</th><th>Source</th>"
        "<th>Category</th><th>Score</th><th>MITRE</th></tr>"
    )
    for alert in alerts[:25]:
        techniques = ", ".join(alert.mitre_techniques[:2]) or "unclassified"
        parts.append(
            f"<tr><td>{_escape(alert.alert_id)}</td><td>{alert.row_index}</td>"
            f"<td>{_escape(alert.severity)}</td>"
            f"<td>{_escape(alert.detection_source)}</td>"
            f"<td>{_escape(alert.attack_type)}</td>"
            f"<td>{alert.anomaly_score:.4f}</td><td>{_escape(techniques)}</td></tr>"
        )
    parts.append("</table><h2>Detailed alerts</h2>")

    for alert in alerts[:10]:
        parts.append(
            f"<div class='alert {_escape(alert.severity)}'>"
            f"<h3>{_escape(alert.alert_id)} - {_escape(alert.severity)} - "
            f"{_escape(alert.attack_type)}</h3>"
            f"<p>{_escape(alert.attack_description)}. Anomaly score "
            f"<strong>{alert.anomaly_score:.4f}</strong> (threshold "
            f"{alert.threshold:.4f}); classifier confidence "
            f"{alert.classifier_confidence:.0%}; fired by "
            f"{_escape(alert.detection_source)}.</p>"
            f"<p><strong>Explanation:</strong> {_escape(alert.explanation_text)}</p>"
            "<table><tr><th>Feature</th><th>Observed</th><th>Normal</th>"
            "<th>Contribution</th><th>Why it matters</th></tr>"
        )
        for item in alert.explanations:
            parts.append(
                f"<tr><td>{_escape(item['feature'])}</td><td>{_escape(item['value'])}</td>"
                f"<td>{_escape(item['normal_baseline'])}</td>"
                f"<td>{float(item['contribution']):+.4f}</td>"
                f"<td>{_escape(item['reason'])}</td></tr>"
            )
        parts.append("</table><p><strong>Law and compliance mapping</strong></p><table>")
        parts.append("<tr><th>Framework</th><th>Reference</th><th>Requirement</th></tr>")
        for mapping in alert.compliance_mappings:
            parts.append(
                f"<tr><td>{_escape(mapping['framework'])}</td>"
                f"<td>{_escape(mapping['reference'])}</td>"
                f"<td>{_escape(mapping['title'])}</td></tr>"
            )
        parts.append("</table><p><strong>Recommended response</strong></p><ul>")
        for action in alert.response_actions:
            parts.append(f"<li>{_escape(action)}</li>")
        parts.append("</ul></div>")

    if len(alerts) > 10:
        parts.append(
            f"<p class='sub'>Detailed sections are limited to 10 alerts; "
            f"see alerts.json for all {len(alerts)}.</p>"
        )
    parts.append("</div></body></html>")
    return "\n".join(parts)


def save_reports(
    alerts: Sequence[Alert],
    summary: Mapping[str, Any],
    disclaimer: str,
    output_dir: Path | str,
) -> dict[str, Path]:
    """Write all three report formats and return their paths."""
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": write_json(alerts, summary, disclaimer, directory / "alerts.json"),
        "markdown": directory / "alerts.md",
        "html": directory / "ids_report.html",
    }
    paths["markdown"].write_text(
        render_markdown(alerts, summary, disclaimer), encoding="utf-8"
    )
    paths["html"].write_text(render_html(alerts, summary, disclaimer), encoding="utf-8")
    return paths
