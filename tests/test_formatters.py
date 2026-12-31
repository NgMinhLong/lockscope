"""Unit tests for report formatters (text, markdown, json, sarif, github)."""

from __future__ import annotations

import json
import unittest

from lockscope.formatters import render_report
from lockscope.models import AuditReport, DiffEntry, Finding, Severity


class TestFormatters(unittest.TestCase):
    def setUp(self) -> None:
        self.report = AuditReport(
            mode="diff",
            targets=["package-lock.json"],
            packages_scanned=10,
            diffs=[
                DiffEntry(
                    change_type="downgraded",
                    name="axios",
                    ecosystem="npm",
                    old_version="1.7.2",
                    new_version="1.6.0",
                )
            ],
            findings=[
                Finding(
                    rule_id="LS006",
                    title="Silent dependency version downgrade",
                    severity=Severity.MEDIUM,
                    message="Package `axios` was downgraded from `1.7.2` to `1.6.0`.",
                    file_path="package-lock.json",
                    package="axios",
                    ecosystem="npm",
                    line=14,
                    remediation="Confirm the downgrade is intentional.",
                )
            ],
        )

    def test_text_formatter(self) -> None:
        out = render_report(self.report, "text", use_color=False)
        self.assertIn("[MEDIUM] LS006", out)
        self.assertIn("package-lock.json:14", out)

    def test_markdown_formatter(self) -> None:
        out = render_report(self.report, "markdown")
        self.assertIn("## lockscope Supply-Chain Audit", out)
        self.assertIn("| **MEDIUM** | `LS006` | `axios` |", out)
        self.assertIn("<details><summary>Dependency changes (1)</summary>", out)

    def test_json_formatter(self) -> None:
        data = json.loads(render_report(self.report, "json"))
        self.assertEqual(data["tool"], "lockscope")
        self.assertEqual(data["summary"]["total_findings"], 1)
        self.assertEqual(data["findings"][0]["rule_id"], "LS006")

    def test_sarif_formatter(self) -> None:
        sarif = json.loads(render_report(self.report, "sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "lockscope")
        self.assertEqual(run["results"][0]["ruleId"], "LS006")
        self.assertEqual(run["results"][0]["level"], "warning")

    def test_github_annotations_formatter(self) -> None:
        out = render_report(self.report, "github")
        self.assertTrue(out.startswith("::warning file=package-lock.json,line=14,"))


if __name__ == "__main__":
    unittest.main()
