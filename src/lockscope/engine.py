"""Core orchestration engine for auditing and diffing lockfiles."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from lockscope.models import AuditReport, DiffEntry, PackageEntry
from lockscope.parsers import detect_lockfile_kind, parse_lockfile, parse_lockfile_text
from lockscope.rules import evaluate_diff_entry, evaluate_entry
from lockscope.semver import compare_versions

_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
}


def discover_lockfiles(target: str | Path) -> list[Path]:
    """Find supported lockfiles at a file path or recursively in a directory."""
    path = Path(target)
    if path.is_file():
        if detect_lockfile_kind(path) is None:
            raise ValueError(f"Unsupported lockfile: {path}")
        return [path]
    if not path.exists():
        raise FileNotFoundError(f"Path does not exist: {path}")

    found: list[Path] = []
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for fname in sorted(files):
            full = Path(root) / fname
            if detect_lockfile_kind(full) is not None:
                found.append(full)
    return found


def _requires_hashes_by_default(path: str | Path) -> bool:
    """Plain requirements.txt commonly omits --hash; lockfiles should include hashes."""
    return detect_lockfile_kind(path) != "requirements"


def audit_path(
    target: str | Path,
    allow_hosts: set[str] | None = None,
    ignored_rules: set[str] | None = None,
    strict_hashes: bool = False,
) -> AuditReport:
    """Audit a single lockfile or all lockfiles inside a directory."""
    hosts = {h.lower() for h in (allow_hosts or set())}
    ignored = {r.upper() for r in (ignored_rules or set())}
    lockfiles = discover_lockfiles(target)

    report = AuditReport(mode="audit")
    for lf in lockfiles:
        rel = str(lf)
        report.targets.append(rel)
        entries = parse_lockfile(lf)
        report.packages_scanned += len(entries)
        req_hash = True if strict_hashes else _requires_hashes_by_default(lf)
        for entry in entries:
            report.findings.extend(
                evaluate_entry(
                    entry,
                    file_path=rel,
                    allow_hosts=hosts,
                    ignored_rules=ignored,
                    require_hashes=req_hash,
                    check_prerelease=False,
                )
            )
    report.findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    return report


def _index_entries(entries: list[PackageEntry]) -> dict[str, PackageEntry]:
    """Index entries by normalized package name (last entry wins on multi-version trees)."""
    indexed: dict[str, PackageEntry] = {}
    for entry in entries:
        indexed[entry.normalized_name] = entry
    return indexed


def compute_diff(old_entries: list[PackageEntry], new_entries: list[PackageEntry]) -> list[DiffEntry]:
    """Compute dependency additions, removals, upgrades, downgrades, and metadata changes."""
    old_map = _index_entries(old_entries)
    new_map = _index_entries(new_entries)
    diffs: list[DiffEntry] = []

    for key in sorted(set(old_map) | set(new_map)):
        old_e = old_map.get(key)
        new_e = new_map.get(key)
        if old_e is None and new_e is not None:
            diffs.append(
                DiffEntry(
                    change_type="added",
                    name=new_e.name,
                    ecosystem=new_e.ecosystem,
                    new_version=new_e.version,
                    new_entry=new_e,
                )
            )
        elif old_e is not None and new_e is None:
            diffs.append(
                DiffEntry(
                    change_type="removed",
                    name=old_e.name,
                    ecosystem=old_e.ecosystem,
                    old_version=old_e.version,
                    old_entry=old_e,
                )
            )
        elif old_e is not None and new_e is not None:
            cmp = compare_versions(old_e.version, new_e.version)
            meta_changed = (
                old_e.source_url != new_e.source_url
                or old_e.integrity != new_e.integrity
                or old_e.source_type != new_e.source_type
            )
            if cmp == -1:
                change_type = "upgraded"
            elif cmp == 1:
                change_type = "downgraded"
            elif old_e.version != new_e.version or meta_changed:
                change_type = "changed"
            else:
                continue
            diffs.append(
                DiffEntry(
                    change_type=change_type,
                    name=new_e.name,
                    ecosystem=new_e.ecosystem,
                    old_version=old_e.version,
                    new_version=new_e.version,
                    old_entry=old_e,
                    new_entry=new_e,
                )
            )
    return diffs


def diff_lockfile_texts(
    old_text: str,
    new_text: str,
    filename: str | Path,
    allow_hosts: set[str] | None = None,
    ignored_rules: set[str] | None = None,
    strict_hashes: bool = False,
) -> AuditReport:
    """Compare two lockfile contents and audit all changed/added dependencies."""
    hosts = {h.lower() for h in (allow_hosts or set())}
    ignored = {r.upper() for r in (ignored_rules or set())}

    old_entries = parse_lockfile_text(old_text, filename) if old_text.strip() else []
    new_entries = parse_lockfile_text(new_text, filename) if new_text.strip() else []
    diffs = compute_diff(old_entries, new_entries)

    report = AuditReport(
        mode="diff",
        targets=[str(filename)],
        packages_scanned=len(new_entries),
        diffs=diffs,
    )
    req_hash = True if strict_hashes else _requires_hashes_by_default(filename)
    for diff in diffs:
        report.findings.extend(
            evaluate_diff_entry(
                diff,
                file_path=str(filename),
                allow_hosts=hosts,
                ignored_rules=ignored,
                require_hashes=req_hash,
            )
        )
    report.findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    return report


def diff_lockfiles(
    old_path: str | Path,
    new_path: str | Path,
    allow_hosts: set[str] | None = None,
    ignored_rules: set[str] | None = None,
    strict_hashes: bool = False,
) -> AuditReport:
    """Compare two lockfile files on disk."""
    old_p = Path(old_path)
    new_p = Path(new_path)
    return diff_lockfile_texts(
        old_p.read_text(encoding="utf-8"),
        new_p.read_text(encoding="utf-8"),
        filename=new_p,
        allow_hosts=allow_hosts,
        ignored_rules=ignored_rules,
        strict_hashes=strict_hashes,
    )


def _run_git(args: list[str], cwd: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _git_show(ref: str, rel_path: str, cwd: str | Path) -> str:
    res = _run_git(["show", f"{ref}:{rel_path}"], cwd=cwd)
    return res.stdout if res.returncode == 0 else ""


def git_diff_lockfiles(
    repo_dir: str | Path = ".",
    base: str = "HEAD~1",
    head: str = "HEAD",
    allow_hosts: set[str] | None = None,
    ignored_rules: set[str] | None = None,
    strict_hashes: bool = False,
) -> AuditReport:
    """Audit all lockfiles modified between two Git refs."""
    res = _run_git(["diff", "--name-only", f"{base}..{head}"], cwd=repo_dir)
    if res.returncode != 0:
        raise RuntimeError(f"git diff failed: {res.stderr.strip() or res.stdout.strip()}")

    changed_files = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    lockfiles = [f for f in changed_files if detect_lockfile_kind(f) is not None]

    report = AuditReport(mode="git-diff")
    for rel_path in lockfiles:
        old_text = _git_show(base, rel_path, cwd=repo_dir)
        new_text = _git_show(head, rel_path, cwd=repo_dir)
        sub = diff_lockfile_texts(
            old_text,
            new_text,
            filename=rel_path,
            allow_hosts=allow_hosts,
            ignored_rules=ignored_rules,
            strict_hashes=strict_hashes,
        )
        report.targets.extend(sub.targets)
        report.packages_scanned += sub.packages_scanned
        report.diffs.extend(sub.diffs)
        report.findings.extend(sub.findings)

    report.findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    return report
