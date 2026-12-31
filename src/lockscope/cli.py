"""Command-line interface for lockscope."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from lockscope import __version__
from lockscope.engine import audit_path, diff_lockfiles, git_diff_lockfiles
from lockscope.formatters import render_report
from lockscope.rules import RULES


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-f",
        "--format",
        choices=("text", "markdown", "json", "sarif", "github"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="Allowlist a private registry hostname (repeatable).",
    )
    parser.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Suppress a rule by ID, e.g. LS007 (repeatable).",
    )
    parser.add_argument(
        "--strict-hashes",
        action="store_true",
        help="Require integrity hashes even in requirements.txt files.",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Write rendered output to FILE instead of stdout.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockscope",
        description="Zero-dependency lockfile supply-chain diff & security auditor.",
    )
    parser.add_argument("--version", action="version", version=f"lockscope {__version__}")

    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit a lockfile or all lockfiles in a directory.")
    p_audit.add_argument("path", nargs="?", default=".", help="Lockfile or directory path (default: .)")
    _add_common_flags(p_audit)

    p_diff = sub.add_parser("diff", help="Diff and audit two lockfiles.")
    p_diff.add_argument("old", help="Base lockfile path.")
    p_diff.add_argument("new", help="Head lockfile path.")
    _add_common_flags(p_diff)

    p_git = sub.add_parser("git-diff", help="Audit all lockfiles changed between two Git refs.")
    p_git.add_argument("--repo", default=".", help="Git repository path (default: .)")
    p_git.add_argument("--base", default="HEAD~1", help="Base git ref (default: HEAD~1)")
    p_git.add_argument("--head", default="HEAD", help="Head git ref (default: HEAD)")
    _add_common_flags(p_git)

    sub.add_parser("rules", help="List all built-in supply-chain rules.")
    return parser


def _print_rules() -> str:
    lines = ["Built-in lockscope rules:", ""]
    for rule_id, spec in sorted(RULES.items()):
        lines.append(f"  {rule_id} [{spec.severity.value.upper():6s}]  {spec.title}")
        lines.append(f"         {spec.description}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "rules":
        print(_print_rules())
        return 0

    allow_hosts = set(args.allow_host)
    ignored_rules = set(args.ignore_rule)

    try:
        if args.command == "audit":
            report = audit_path(
                args.path,
                allow_hosts=allow_hosts,
                ignored_rules=ignored_rules,
                strict_hashes=args.strict_hashes,
            )
        elif args.command == "diff":
            report = diff_lockfiles(
                args.old,
                args.new,
                allow_hosts=allow_hosts,
                ignored_rules=ignored_rules,
                strict_hashes=args.strict_hashes,
            )
        elif args.command == "git-diff":
            report = git_diff_lockfiles(
                repo_dir=args.repo,
                base=args.base,
                head=args.head,
                allow_hosts=allow_hosts,
                ignored_rules=ignored_rules,
                strict_hashes=args.strict_hashes,
            )
        else:
            parser.print_help()
            return 2
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"lockscope error: {exc}", file=sys.stderr)
        return 2

    use_color = False if args.no_color else None
    rendered = render_report(report, fmt=args.format, use_color=use_color)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    elif rendered:
        print(rendered)

    return 1 if report.should_fail(args.fail_on) else 0
