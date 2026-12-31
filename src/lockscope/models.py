"""Core data models for lockscope."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from lowest to highest impact."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3}[self]

    @property
    def sarif_level(self) -> str:
        return {
            Severity.LOW: "note",
            Severity.MEDIUM: "warning",
            Severity.HIGH: "error",
        }[self]

    @property
    def github_command(self) -> str:
        return {
            Severity.LOW: "notice",
            Severity.MEDIUM: "warning",
            Severity.HIGH: "error",
        }[self]


@dataclass(frozen=True)
class PackageEntry:
    """Normalized representation of a single dependency entry in a lockfile."""

    name: str
    version: str
    ecosystem: str
    source_url: str = ""
    integrity: str = ""
    source_type: str = "registry"  # registry | vcs | url | path | unknown
    line: int = 1
    dev: bool = False

    @property
    def normalized_name(self) -> str:
        if self.ecosystem in ("pypi", "cargo"):
            return self.name.lower().replace("_", "-")
        return self.name.lower()


@dataclass(frozen=True)
class DiffEntry:
    """Represents a dependency change between base and head lockfiles."""

    change_type: str  # added | removed | upgraded | downgraded | changed
    name: str
    ecosystem: str
    old_version: str = ""
    new_version: str = ""
    old_entry: PackageEntry | None = None
    new_entry: PackageEntry | None = None


@dataclass(frozen=True)
class Finding:
    """A single security or supply-chain hygiene finding."""

    rule_id: str
    title: str
    severity: Severity
    message: str
    file_path: str
    package: str
    ecosystem: str
    line: int = 1
    remediation: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "message": self.message,
            "file_path": self.file_path,
            "package": self.package,
            "ecosystem": self.ecosystem,
            "line": self.line,
            "remediation": self.remediation,
            "metadata": self.metadata,
        }


@dataclass
class AuditReport:
    """Aggregated audit/diff result for one or more lockfiles."""

    mode: str  # audit | diff | git-diff
    targets: list[str] = field(default_factory=list)
    packages_scanned: int = 0
    diffs: list[DiffEntry] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {"high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def should_fail(self, fail_on: str) -> bool:
        if fail_on == "none" or not self.findings:
            return False
        threshold = Severity(fail_on)
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "targets": self.targets,
            "packages_scanned": self.packages_scanned,
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self.counts_by_severity(),
                "diff_counts": {
                    "added": sum(1 for d in self.diffs if d.change_type == "added"),
                    "removed": sum(1 for d in self.diffs if d.change_type == "removed"),
                    "upgraded": sum(1 for d in self.diffs if d.change_type == "upgraded"),
                    "downgraded": sum(1 for d in self.diffs if d.change_type == "downgraded"),
                    "changed": sum(1 for d in self.diffs if d.change_type == "changed"),
                },
            },
            "diffs": [
                {
                    "change_type": d.change_type,
                    "name": d.name,
                    "ecosystem": d.ecosystem,
                    "old_version": d.old_version,
                    "new_version": d.new_version,
                }
                for d in self.diffs
            ],
            "findings": [f.to_dict() for f in self.findings],
        }
