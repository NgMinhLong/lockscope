"""Output formatters: terminal text, GitHub PR Markdown, JSON, SARIF 2.1.0, GitHub annotations."""

from __future__ import annotations

import json
import sys
from typing import Any

from lockscope import __version__
from lockscope.models import AuditReport, Severity
from lockscope.rules import RULES


def _ansi(code: str, text: str, use_color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if use_color else text


def format_text(report: AuditReport, use_color: bool | None = None) -> str:
    """Format a human-readable terminal report."""
    if use_color is None:
        use_color = sys.stdout.isatty()

    lines: list[str] = []
    header = f"lockscope v{__version__} ({report.mode})"
    lines.append(_ansi("1", header, use_color))
    lines.append(f"Targets: {', '.join(report.targets) if report.targets else '(none)'}")
    lines.append(f"Packages scanned: {report.packages_scanned}")

    if report.diffs:
        added = sum(1 for d in report.diffs if d.change_type == "added")
        upgraded = sum(1 for d in report.diffs if d.change_type == "upgraded")
        downgraded = sum(1 for d in report.diffs if d.change_type == "downgraded")
        removed = sum(1 for d in report.diffs if d.change_type == "removed")
        changed = sum(1 for d in report.diffs if d.change_type == "changed")
        lines.append(
            f"Diff summary: +{added} added, ^{upgraded} upgraded, "
            f"v{downgraded} downgraded, -{removed} removed, ~{changed} changed"
        )

    lines.append("")
    if not report.findings:
        lines.append(_ansi("32", "No supply-chain findings detected.", use_color))
        return "\n".join(lines)

    color_map = {
        Severity.HIGH: "31;1",
        Severity.MEDIUM: "33;1",
        Severity.LOW: "36",
    }
    for finding in report.findings:
        sev_label = _ansi(color_map[finding.severity], f"[{finding.severity.value.upper()}]", use_color)
        lines.append(
            f"{sev_label} {finding.rule_id} {finding.file_path}:{finding.line} — {finding.message}"
        )
        if finding.remediation:
            lines.append(f"    Fix: {finding.remediation}")

    counts = report.counts_by_severity()
    lines.append("")
    lines.append(
        f"Summary: {len(report.findings)} finding(s) "
        f"(high={counts['high']}, medium={counts['medium']}, low={counts['low']})"
    )
    return "\n".join(lines)


def format_markdown(report: AuditReport) -> str:
    """Format a compact Markdown report suitable for GitHub Pull Request comments."""
    counts = report.counts_by_severity()
    lines: list[str] = ["## lockscope Supply-Chain Audit", ""]

    if not report.targets:
        lines.append("No supported lockfiles were found or modified.")
        return "\n".join(lines)

    lines.append(
        f"- **Mode:** `{report.mode}` | **Files:** {len(report.targets)} | "
        f"**Packages scanned:** {report.packages_scanned}"
    )
    lines.append(
        f"- **Findings:** **{len(report.findings)}** "
        f"(High: `{counts['high']}`, Medium: `{counts['medium']}`, Low: `{counts['low']}`)"
    )
    lines.append("")

    if report.findings:
        lines.append("### Findings")
        lines.append("")
        lines.append("| Severity | Rule | Package | Location | Details |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in report.findings:
            badge = f.severity.value.upper()
            loc = f"`{f.file_path}:{f.line}`"
            msg = f.message.replace("|", "\\|")
            lines.append(f"| **{badge}** | `{f.rule_id}` | `{f.package}` | {loc} | {msg} |")
        lines.append("")
    else:
        lines.append("No supply-chain risks detected.")
        lines.append("")

    if report.diffs:
        lines.append(f"<details><summary>Dependency changes ({len(report.diffs)})</summary>")
        lines.append("")
        lines.append("| Change | Ecosystem | Package | Base | Head |")
        lines.append("| --- | --- | --- | --- | --- |")
        for d in report.diffs:
            old_v = f"`{d.old_version}`" if d.old_version else "—"
            new_v = f"`{d.new_version}`" if d.new_version else "—"
            lines.append(f"| `{d.change_type}` | `{d.ecosystem}` | `{d.name}` | {old_v} | {new_v} |")
        lines.append("")
        lines.append("</details>")

    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    """Format report as indented JSON."""
    payload = {"tool": "lockscope", "version": __version__, **report.to_dict()}
    return json.dumps(payload, indent=2)


def format_sarif(report: AuditReport) -> str:
    """Format report as SARIF 2.1.0 for GitHub Code Scanning."""
    rules_payload: list[dict[str, Any]] = []
    for rule_id, spec in sorted(RULES.items()):
        rules_payload.append(
            {
                "id": rule_id,
                "name": spec.title,
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": spec.description},
                "help": {"text": spec.remediation},
                "defaultConfiguration": {"level": spec.severity.sarif_level},
                "properties": {"tags": ["security", "supply-chain", "dependencies"]},
            }
        )

    results_payload: list[dict[str, Any]] = []
    for f in report.findings:
        uri = f.file_path.replace("\\", "/")
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "package": f.package,
                    "ecosystem": f.ecosystem,
                    "severity": f.severity.value,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lockscope",
                        "version": __version__,
                        "informationUri": "https://github.com/NgMinhLong/lockscope",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_github_annotations(report: AuditReport) -> str:
    """Format GitHub Actions workflow commands (`::error`, `::warning`, `::notice`)."""
    lines: list[str] = []
    for f in report.findings:
        cmd = f.severity.github_command
        path = f.file_path.replace("\\", "/")
        msg = f.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        lines.append(f"::{cmd} file={path},line={f.line},title={f.rule_id} {f.title}::{msg}")
    return "\n".join(lines)


def render_report(report: AuditReport, fmt: str, use_color: bool | None = None) -> str:
    """Dispatch report rendering by output format name."""
    if fmt == "text":
        return format_text(report, use_color=use_color)
    if fmt == "markdown":
        return format_markdown(report)
    if fmt == "json":
        return format_json(report)
    if fmt == "sarif":
        return format_sarif(report)
    if fmt == "github":
        return format_github_annotations(report)
    raise ValueError(f"Unsupported output format: {fmt}")
