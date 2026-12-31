"""Supply-chain security and dependency hygiene rules (LS001 - LS008)."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from lockscope.models import DiffEntry, Finding, PackageEntry, Severity
from lockscope.semver import is_major_jump, parse_version


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: Severity
    description: str
    remediation: str


RULES: dict[str, RuleSpec] = {
    "LS001": RuleSpec(
        rule_id="LS001",
        title="Unrecognized or changed package registry host",
        severity=Severity.HIGH,
        description=(
            "Flags dependencies resolved from an untrusted or newly changed registry host, "
            "which can indicate dependency confusion or registry hijacking."
        ),
        remediation=(
            "Verify the registry host is legitimate. If using a private registry, "
            "explicitly allowlist it via `--allow-host`."
        ),
    ),
    "LS002": RuleSpec(
        rule_id="LS002",
        title="Insecure HTTP package transport",
        severity=Severity.HIGH,
        description="Flags package URLs fetched over unencrypted http:// instead of https://.",
        remediation="Switch the registry or dependency source URL to HTTPS.",
    ),
    "LS003": RuleSpec(
        rule_id="LS003",
        title="Unpinned VCS, direct URL, or local path dependency",
        severity=Severity.MEDIUM,
        description=(
            "Flags dependencies pulled directly from git repositories, arbitrary archive URLs, "
            "or local filesystem paths rather than an immutable package registry."
        ),
        remediation=(
            "Prefer an immutable registry release, or pin VCS dependencies to a full 40-character commit SHA."
        ),
    ),
    "LS004": RuleSpec(
        rule_id="LS004",
        title="Missing or weak integrity hash",
        severity=Severity.MEDIUM,
        description=(
            "Flags lockfile entries lacking a cryptographic hash (SHA-256/SHA-512), "
            "using weak hashes (MD5/SHA-1), or stripping an existing hash in a diff."
        ),
        remediation="Regenerate the lockfile with integrity hashes enabled (SHA-256 or SHA-512).",
    ),
    "LS005": RuleSpec(
        rule_id="LS005",
        title="Potential typosquatting package name",
        severity=Severity.HIGH,
        description=(
            "Flags package names that are suspiciously close (edit distance 1-2) to widely used "
            "packages in the same ecosystem."
        ),
        remediation="Double-check the exact package spelling and publisher on the official registry.",
    ),
    "LS006": RuleSpec(
        rule_id="LS006",
        title="Silent dependency version downgrade",
        severity=Severity.MEDIUM,
        description="Flags dependencies whose version moved backward in a lockfile diff.",
        remediation="Confirm the downgrade is intentional and does not reintroduce known CVEs.",
    ),
    "LS007": RuleSpec(
        rule_id="LS007",
        title="Major version upgrade",
        severity=Severity.LOW,
        description="Highlights major version jumps (e.g., 1.x -> 2.x) for reviewer attention.",
        remediation="Review the upstream changelog and breaking-change migration notes.",
    ),
    "LS008": RuleSpec(
        rule_id="LS008",
        title="Pre-release or 0.0.x dependency introduced",
        severity=Severity.LOW,
        description="Flags newly added pre-release (alpha/beta/rc/dev) or 0.0.x packages.",
        remediation="Verify stability and maintenance status before shipping to production.",
    ),
}

DEFAULT_TRUSTED_HOSTS: dict[str, frozenset[str]] = {
    "npm": frozenset({"registry.npmjs.org", "registry.yarnpkg.com"}),
    "pypi": frozenset({"pypi.org", "files.pythonhosted.org"}),
    "cargo": frozenset({"github.com", "crates.io", "static.crates.io", "index.crates.io"}),
    "go": frozenset({"proxy.golang.org", "sum.golang.org"}),
}

# Curated set of high-target packages frequently targeted by typosquatting campaigns.
POPULAR_PACKAGES: dict[str, frozenset[str]] = {
    "pypi": frozenset(
        {
            "requests",
            "urllib3",
            "boto3",
            "botocore",
            "numpy",
            "pandas",
            "scipy",
            "pydantic",
            "fastapi",
            "flask",
            "django",
            "sqlalchemy",
            "pytest",
            "setuptools",
            "cryptography",
            "pyyaml",
            "pillow",
            "httpx",
            "aiohttp",
            "click",
            "typer",
            "rich",
            "openai",
            "anthropic",
            "torch",
            "transformers",
            "celery",
            "redis",
            "psycopg2",
            "jinja2",
            "beautifulsoup4",
            "selenium",
            "playwright",
            "scikit-learn",
            "matplotlib",
            "uvicorn",
            "gunicorn",
            "paramiko",
            "colorama",
            "certifi",
            "charset-normalizer",
            "idna",
            "packaging",
            "typing-extensions",
        }
    ),
    "npm": frozenset(
        {
            "react",
            "react-dom",
            "next",
            "express",
            "lodash",
            "axios",
            "typescript",
            "eslint",
            "prettier",
            "webpack",
            "vite",
            "vitest",
            "jest",
            "chalk",
            "commander",
            "yargs",
            "dotenv",
            "zod",
            "prisma",
            "mongoose",
            "sequelize",
            "tailwindcss",
            "postcss",
            "autoprefixer",
            "moment",
            "dayjs",
            "date-fns",
            "uuid",
            "semver",
            "glob",
            "minimist",
            "cross-env",
            "nodemon",
            "socket.io",
            "ws",
            "graphql",
            "openai",
            "esbuild",
            "rollup",
            "svelte",
            "vue",
            "angular",
            "jsonwebtoken",
            "bcrypt",
        }
    ),
    "cargo": frozenset(
        {
            "serde",
            "serde-json",
            "tokio",
            "clap",
            "reqwest",
            "rand",
            "regex",
            "anyhow",
            "thiserror",
            "tracing",
            "hyper",
            "axum",
            "actix-web",
            "chrono",
            "uuid",
            "log",
            "env-logger",
            "rayon",
            "futures",
            "sqlx",
            "diesel",
            "openssl",
            "rustls",
        }
    ),
}

# Legitimate sibling packages that sit within edit distance 1-2 of a popular package.
KNOWN_LEGITIMATE_SIBLINGS: dict[str, frozenset[str]] = {
    "pypi": frozenset(
        {
            "pytest-cov",
            "pytest-mock",
            "pytest-xdist",
            "psycopg",
            "psycopg2-binary",
            "psycopg3",
            "pyyaml-env-tag",
            "flask-cors",
            "flask-login",
            "fastapi-cli",
            "pydantic-core",
            "pydantic-settings",
            "botocore-stubs",
            "boto3-stubs",
            "urllib",
            "httptools",
            "httpcore",
            "colorlog",
            "types-requests",
            "types-pyyaml",
        }
    ),
    "npm": frozenset(
        {
            "react-is",
            "nextjs",
            "vite-node",
            "vitest",
            "esbuild-wasm",
            "eslint-scope",
            "chalk-template",
            "yargs-parser",
            "uuidv4",
            "lodash-es",
            "dotenv-expand",
            "bcryptjs",
            "ws-heartbeat",
            "sveltekit",
            "vuejs",
        }
    ),
    "cargo": frozenset(
        {
            "serde-derive",
            "serde-yaml",
            "tokio-util",
            "tokio-stream",
            "clap-derive",
            "rand-core",
            "rand-chacha",
            "regex-syntax",
            "regex-automata",
            "tracing-core",
            "hyper-util",
            "futures-core",
            "futures-util",
            "futures-io",
            "sqlx-core",
        }
    ),
}


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (Damerau-Levenshtein) distance."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return abs(la - lb)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def _extract_host(url: str) -> str:
    if not url:
        return ""
    cleaned = url
    if cleaned.startswith("git+"):
        cleaned = cleaned[4:]
    parsed = urlparse(cleaned)
    return (parsed.hostname or "").lower()


def _is_weak_hash(integrity: str) -> bool:
    lower = integrity.lower().strip()
    return lower.startswith(("md5:", "md5-", "sha1:", "sha1-"))


def _check_typosquat(entry: PackageEntry) -> str | None:
    """Return the closely matched popular package name if suspicious, else None."""
    popular = POPULAR_PACKAGES.get(entry.ecosystem)
    if not popular:
        return None
    name = entry.normalized_name
    # Skip scoped npm packages (@org/pkg) to avoid noise on org-scoped forks
    if entry.ecosystem == "npm" and name.startswith("@"):
        return None
    if name in popular or name in KNOWN_LEGITIMATE_SIBLINGS.get(entry.ecosystem, frozenset()):
        return None
    if len(name) < 4:
        return None

    for target in popular:
        if abs(len(name) - len(target)) > 1:
            continue
        dist = damerau_levenshtein(name, target)
        # Distance 1 for >=4 chars (very high signal), or distance 2 only for longer names (>=8 chars)
        if dist == 1 or (dist == 2 and len(target) >= 8 and len(name) >= 8 and name[0] == target[0]):
            return target
    return None


def evaluate_entry(
    entry: PackageEntry,
    file_path: str,
    allow_hosts: set[str],
    ignored_rules: set[str],
    require_hashes: bool = True,
    check_prerelease: bool = False,
) -> list[Finding]:
    """Run static supply-chain rules against a single lockfile package entry."""
    findings: list[Finding] = []
    trusted = DEFAULT_TRUSTED_HOSTS.get(entry.ecosystem, frozenset()) | allow_hosts

    # LS002: Insecure HTTP transport
    if "LS002" not in ignored_rules and entry.source_url.lower().startswith("http://"):
        spec = RULES["LS002"]
        findings.append(
            Finding(
                rule_id=spec.rule_id,
                title=spec.title,
                severity=spec.severity,
                message=f"Package `{entry.name}@{entry.version}` uses insecure HTTP URL `{entry.source_url}`.",
                file_path=file_path,
                package=entry.name,
                ecosystem=entry.ecosystem,
                line=entry.line,
                remediation=spec.remediation,
                metadata={"source_url": entry.source_url},
            )
        )

    # LS001: Untrusted registry host
    host = _extract_host(entry.source_url)
    if (
        "LS001" not in ignored_rules
        and entry.source_type == "registry"
        and host
        and host not in trusted
    ):
        spec = RULES["LS001"]
        findings.append(
            Finding(
                rule_id=spec.rule_id,
                title=spec.title,
                severity=spec.severity,
                message=(
                    f"Package `{entry.name}@{entry.version}` resolves from unrecognized host `{host}` "
                    f"(expected one of {', '.join(sorted(DEFAULT_TRUSTED_HOSTS.get(entry.ecosystem, ())))})."
                ),
                file_path=file_path,
                package=entry.name,
                ecosystem=entry.ecosystem,
                line=entry.line,
                remediation=spec.remediation,
                metadata={"host": host, "source_url": entry.source_url},
            )
        )

    # LS003: VCS / Direct URL / Local Path dependency
    if "LS003" not in ignored_rules and entry.source_type in ("vcs", "url", "path"):
        spec = RULES["LS003"]
        findings.append(
            Finding(
                rule_id=spec.rule_id,
                title=spec.title,
                severity=spec.severity,
                message=(
                    f"Package `{entry.name}` uses a {entry.source_type} source "
                    f"(`{entry.source_url or entry.version}`) instead of an immutable registry release."
                ),
                file_path=file_path,
                package=entry.name,
                ecosystem=entry.ecosystem,
                line=entry.line,
                remediation=spec.remediation,
                metadata={"source_type": entry.source_type, "source_url": entry.source_url},
            )
        )

    # LS004: Missing or weak integrity hash
    if "LS004" not in ignored_rules and require_hashes:
        spec = RULES["LS004"]
        if not entry.integrity and entry.source_type == "registry":
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    message=f"Package `{entry.name}@{entry.version}` has no cryptographic integrity hash.",
                    file_path=file_path,
                    package=entry.name,
                    ecosystem=entry.ecosystem,
                    line=entry.line,
                    remediation=spec.remediation,
                )
            )
        elif entry.integrity and _is_weak_hash(entry.integrity):
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    message=(
                        f"Package `{entry.name}@{entry.version}` uses a weak integrity digest "
                        f"(`{entry.integrity[:24]}...`)."
                    ),
                    file_path=file_path,
                    package=entry.name,
                    ecosystem=entry.ecosystem,
                    line=entry.line,
                    remediation=spec.remediation,
                    metadata={"integrity": entry.integrity},
                )
            )

    # LS005: Potential typosquatting
    if "LS005" not in ignored_rules:
        candidate = _check_typosquat(entry)
        if candidate:
            spec = RULES["LS005"]
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    message=(
                        f"Package `{entry.name}` closely resembles popular {entry.ecosystem} "
                        f"package `{candidate}` (potential typosquatting)."
                    ),
                    file_path=file_path,
                    package=entry.name,
                    ecosystem=entry.ecosystem,
                    line=entry.line,
                    remediation=spec.remediation,
                    metadata={"similar_to": candidate},
                )
            )

    # LS008: Pre-release or 0.0.x version
    if "LS008" not in ignored_rules and check_prerelease:
        parsed = parse_version(entry.version)
        if parsed and (parsed.is_prerelease or parsed.is_zero_zero):
            spec = RULES["LS008"]
            kind = "pre-release" if parsed.is_prerelease else "0.0.x"
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    message=f"Newly added package `{entry.name}@{entry.version}` is a {kind} version.",
                    file_path=file_path,
                    package=entry.name,
                    ecosystem=entry.ecosystem,
                    line=entry.line,
                    remediation=spec.remediation,
                )
            )

    return findings


def evaluate_diff_entry(
    diff: DiffEntry,
    file_path: str,
    allow_hosts: set[str],
    ignored_rules: set[str],
    require_hashes: bool = True,
) -> list[Finding]:
    """Run diff-specific and entry-level supply-chain rules against a single DiffEntry."""
    findings: list[Finding] = []
    new_entry = diff.new_entry
    old_entry = diff.old_entry

    if new_entry is not None:
        findings.extend(
            evaluate_entry(
                new_entry,
                file_path=file_path,
                allow_hosts=allow_hosts,
                ignored_rules=ignored_rules,
                require_hashes=require_hashes,
                check_prerelease=(diff.change_type == "added"),
            )
        )

    if old_entry is not None and new_entry is not None:
        # LS001: Registry host changed between base and head
        old_host = _extract_host(old_entry.source_url)
        new_host = _extract_host(new_entry.source_url)
        if (
            "LS001" not in ignored_rules
            and old_host
            and new_host
            and old_host != new_host
            and new_host not in allow_hosts
        ):
            spec = RULES["LS001"]
            if not any(f.rule_id == "LS001" and f.package == new_entry.name for f in findings):
                findings.append(
                    Finding(
                        rule_id=spec.rule_id,
                        title=spec.title,
                        severity=spec.severity,
                        message=(
                            f"Package `{new_entry.name}` changed registry host from `{old_host}` "
                            f"to `{new_host}`."
                        ),
                        file_path=file_path,
                        package=new_entry.name,
                        ecosystem=new_entry.ecosystem,
                        line=new_entry.line,
                        remediation=spec.remediation,
                        metadata={"old_host": old_host, "new_host": new_host},
                    )
                )

        # LS004: Integrity hash stripped in diff (even when require_hashes=False)
        if (
            "LS004" not in ignored_rules
            and old_entry.integrity
            and not new_entry.integrity
            and not any(f.rule_id == "LS004" and f.package == new_entry.name for f in findings)
        ):
            spec = RULES["LS004"]
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    message=f"Integrity hash was removed for `{new_entry.name}@{new_entry.version}`.",
                    file_path=file_path,
                    package=new_entry.name,
                    ecosystem=new_entry.ecosystem,
                    line=new_entry.line,
                    remediation=spec.remediation,
                )
            )

        # LS006: Version downgrade
        if "LS006" not in ignored_rules and diff.change_type == "downgraded":
            spec = RULES["LS006"]
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    message=(
                        f"Package `{new_entry.name}` was downgraded from `{diff.old_version}` "
                        f"to `{diff.new_version}`."
                    ),
                    file_path=file_path,
                    package=new_entry.name,
                    ecosystem=new_entry.ecosystem,
                    line=new_entry.line,
                    remediation=spec.remediation,
                    metadata={"old_version": diff.old_version, "new_version": diff.new_version},
                )
            )

        # LS007: Major version jump
        if (
            "LS007" not in ignored_rules
            and diff.change_type == "upgraded"
            and is_major_jump(diff.old_version, diff.new_version)
        ):
            spec = RULES["LS007"]
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    message=(
                        f"Package `{new_entry.name}` jumped major version from "
                        f"`{diff.old_version}` to `{diff.new_version}`."
                    ),
                    file_path=file_path,
                    package=new_entry.name,
                    ecosystem=new_entry.ecosystem,
                    line=new_entry.line,
                    remediation=spec.remediation,
                    metadata={"old_version": diff.old_version, "new_version": diff.new_version},
                )
            )

    return findings
