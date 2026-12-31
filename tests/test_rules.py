"""Unit tests for supply-chain rules and diff engine."""

from __future__ import annotations

import json
import unittest

from lockscope.engine import diff_lockfile_texts
from lockscope.models import PackageEntry
from lockscope.rules import damerau_levenshtein, evaluate_entry
from lockscope.semver import compare_versions, is_major_jump


class TestRulesAndEngine(unittest.TestCase):
    def test_damerau_levenshtein(self) -> None:
        self.assertEqual(damerau_levenshtein("requests", "requests"), 0)
        self.assertEqual(damerau_levenshtein("reqeusts", "requests"), 1)
        self.assertEqual(damerau_levenshtein("requestss", "requests"), 1)

    def test_semver_comparisons(self) -> None:
        self.assertEqual(compare_versions("1.2.0", "1.3.0"), -1)
        self.assertEqual(compare_versions("2.0.0", "1.9.9"), 1)
        self.assertEqual(compare_versions("1.0.0-rc.1", "1.0.0"), -1)
        self.assertTrue(is_major_jump("1.8.0", "2.0.0"))
        self.assertFalse(is_major_jump("0.8.0", "0.9.0"))

    def test_detects_typosquat_and_http_and_untrusted_host(self) -> None:
        entry = PackageEntry(
            name="reqeusts",
            version="2.31.0",
            ecosystem="pypi",
            source_url="http://evil-mirror.example/reqeusts-2.31.0.whl",
            integrity="md5:123456",
            source_type="registry",
            line=12,
        )
        findings = evaluate_entry(
            entry,
            file_path="uv.lock",
            allow_hosts=set(),
            ignored_rules=set(),
            require_hashes=True,
        )
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("LS001", rule_ids)
        self.assertIn("LS002", rule_ids)
        self.assertIn("LS004", rule_ids)
        self.assertIn("LS005", rule_ids)

    def test_allow_host_suppresses_ls001(self) -> None:
        entry = PackageEntry(
            name="internal-sdk",
            version="1.2.3",
            ecosystem="npm",
            source_url="https://npm.corp.internal/internal-sdk/-/internal-sdk-1.2.3.tgz",
            integrity="sha512-validhash",
            source_type="registry",
        )
        findings = evaluate_entry(
            entry,
            file_path="package-lock.json",
            allow_hosts={"npm.corp.internal"},
            ignored_rules=set(),
        )
        self.assertEqual(findings, [])

    def test_clean_legitimate_sibling_not_flagged_as_typosquat(self) -> None:
        entry = PackageEntry(
            name="httpcore",
            version="1.0.5",
            ecosystem="pypi",
            source_url="https://files.pythonhosted.org/packages/httpcore-1.0.5.whl",
            integrity="sha256:abcdef",
            source_type="registry",
        )
        findings = evaluate_entry(entry, file_path="uv.lock", allow_hosts=set(), ignored_rules=set())
        self.assertEqual(findings, [])

    def test_diff_detects_downgrade_major_jump_host_change_and_prerelease(self) -> None:
        old_lock = json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/axios": {
                        "version": "1.7.2",
                        "resolved": "https://registry.npmjs.org/axios/-/axios-1.7.2.tgz",
                        "integrity": "sha512-old",
                    },
                    "node_modules/chalk": {
                        "version": "4.1.2",
                        "resolved": "https://registry.npmjs.org/chalk/-/chalk-4.1.2.tgz",
                        "integrity": "sha512-chalkold",
                    },
                },
            }
        )
        new_lock = json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/axios": {
                        "version": "1.6.0",
                        "resolved": "https://rogue-registry.example/axios/-/axios-1.6.0.tgz",
                        "integrity": "",
                    },
                    "node_modules/chalk": {
                        "version": "5.3.0",
                        "resolved": "https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz",
                        "integrity": "sha512-chalknew",
                    },
                    "node_modules/fresh-helper": {
                        "version": "0.0.1-alpha.1",
                        "resolved": "https://registry.npmjs.org/fresh-helper/-/fresh-helper-0.0.1-alpha.1.tgz",
                        "integrity": "sha512-fresh",
                    },
                },
            }
        )
        report = diff_lockfile_texts(old_lock, new_lock, filename="package-lock.json")
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("LS001", rule_ids)  # rogue host
        self.assertIn("LS004", rule_ids)  # stripped hash
        self.assertIn("LS006", rule_ids)  # axios downgrade
        self.assertIn("LS007", rule_ids)  # chalk 4 -> 5 major jump
        self.assertIn("LS008", rule_ids)  # fresh-helper prerelease


if __name__ == "__main__":
    unittest.main()
