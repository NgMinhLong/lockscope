"""End-to-end CLI tests for lockscope."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from lockscope.cli import main


class TestCLI(unittest.TestCase):
    def test_rules_subcommand(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("LS001", buf.getvalue())
        self.assertIn("LS008", buf.getvalue())

    def test_audit_and_diff_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean_lock = root / "package-lock.json"
            clean_lock.write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "node_modules/lodash": {
                                "version": "4.17.21",
                                "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                                "integrity": "sha512-clean",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["audit", str(clean_lock), "--no-color"])
            self.assertEqual(code, 0)
            self.assertIn("No supply-chain findings detected.", buf.getvalue())

            risky_lock = root / "new-package-lock.json"
            risky_lock.write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "node_modules/lodahs": {
                                "version": "4.17.21",
                                "resolved": "http://evil.example/lodahs.tgz",
                                "integrity": "sha512-bad",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            # Rename to a supported filename in a subdir for diff test
            sub = root / "head"
            sub.mkdir()
            head_lock = sub / "package-lock.json"
            head_lock.write_text(risky_lock.read_text(encoding="utf-8"), encoding="utf-8")

            sarif_out = root / "out.sarif"
            code = main(
                [
                    "diff",
                    str(clean_lock),
                    str(head_lock),
                    "--format",
                    "sarif",
                    "--output",
                    str(sarif_out),
                    "--fail-on",
                    "high",
                ]
            )
            self.assertEqual(code, 1)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("LS001", rule_ids)
            self.assertIn("LS002", rule_ids)
            self.assertIn("LS005", rule_ids)


if __name__ == "__main__":
    unittest.main()
