# lockscope

[![CI](https://github.com/NgMinhLong/lockscope/actions/workflows/ci.yml/badge.svg)](https://github.com/NgMinhLong/lockscope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)

**Zero-dependency lockfile supply-chain diff & security auditor for pull requests and CI.**

Pull requests that touch `package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `Cargo.lock`, `go.sum`, or `requirements.txt` often contain thousands of unreadable lines. `lockscope` turns lockfile diffs into concise, reviewer-friendly reports and flags supply-chain anomalies before they merge.

## Features

- **Zero runtime dependencies** — pure Python 3.9+ standard library; fast, offline, and easy to audit.
- **Multi-ecosystem support** — parses `package-lock.json` (v1/v2/v3), `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `requirements*.txt`, `Cargo.lock`, and `go.sum`.
- **Supply-chain security rules (`LS001`–`LS008`)** — detects unrecognized or switched registries, insecure `http://` sources, VCS/tarball/path injections, missing or weak integrity hashes, potential typosquatting, silent downgrades, major version jumps, and newly added pre-release/`0.0.x` packages.
- **CI-native outputs** — Terminal (`text`), GitHub PR Markdown (`markdown`), machine-readable `json`, **SARIF 2.1.0** (`sarif`) for GitHub Code Scanning, and native GitHub Actions annotations (`github`).
- **Drop-in GitHub Action & pre-commit hook** — works out of the box in PR workflows.

## Installation

```bash
pip install git+https://github.com/NgMinhLong/lockscope.git
```

Or run directly from a cloned checkout with no installation:

```bash
PYTHONPATH=src python -m lockscope --help
```

## Quick Start

### Audit all lockfiles in a repository

```bash
lockscope audit .
```

### Diff and audit two lockfiles

```bash
lockscope diff old/package-lock.json new/package-lock.json --format markdown
```

### Audit lockfiles changed in a Git branch / PR

```bash
lockscope git-diff --base origin/main --head HEAD --format markdown
```

### Export SARIF 2.1.0 for GitHub Code Scanning

```bash
lockscope audit . --format sarif --output lockscope.sarif
```

### List all built-in rules

```bash
lockscope rules
```

## Built-in Rules

| Rule | Severity | What it detects |
| --- | --- | --- |
| `LS001` | **HIGH** | Unrecognized or changed package registry host (dependency confusion / hijacking) |
| `LS002` | **HIGH** | Plaintext `http://` package transport URL |
| `LS003` | **MEDIUM** | Unpinned VCS (`git+`), direct archive URL, or local path dependency |
| `LS004` | **MEDIUM** | Missing integrity hash, weak hash (`md5`/`sha1`), or hash stripped in a diff |
| `LS005` | **HIGH** | Package name suspiciously close to a popular ecosystem package (typosquatting) |
| `LS006` | **MEDIUM** | Silent dependency version downgrade in a lockfile diff |
| `LS007` | **LOW** | Major version upgrade (`1.x -> 2.x`) for reviewer visibility |
| `LS008` | **LOW** | Newly introduced pre-release (`alpha`/`beta`/`rc`/`dev`) or `0.0.x` package |

## GitHub Actions Integration

Add `.github/workflows/lockscope.yml` to audit pull requests automatically:

```yaml
name: Lockfile Supply-Chain Audit

on:
  pull_request:
    paths:
      - "**/package-lock.json"
      - "**/pnpm-lock.yaml"
      - "**/uv.lock"
      - "**/poetry.lock"
      - "**/Cargo.lock"
      - "**/go.sum"
      - "**/requirements*.txt"

permissions:
  contents: read
  security-events: write

jobs:
  lockscope:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: NgMinhLong/lockscope@v0.1.0
        with:
          mode: git-diff
          base: ${{ github.event.pull_request.base.sha }}
          head: ${{ github.event.pull_request.head.sha }}
          format: sarif
          output-file: lockscope.sarif
          fail-on: high

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: lockscope.sarif
```

### Private registries & rule tuning

```bash
lockscope audit . \
  --allow-host npm.corp.internal \
  --allow-host pypi.corp.internal \
  --ignore-rule LS007 \
  --fail-on medium
```

## Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/NgMinhLong/lockscope
    rev: v0.1.0
    hooks:
      - id: lockscope-audit
```

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Contributing & Security

- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md).
- To report a security issue, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
