# Changelog

All notable changes to `lockscope` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-31

### Added
- Zero-dependency lockfile parsers for `package-lock.json` (v1/v2/v3), `pnpm-lock.yaml`, `uv.lock`, `poetry.lock`, `requirements*.txt`, `Cargo.lock`, and `go.sum`.
- Supply-chain audit and diff rules `LS001` through `LS008` (registry host verification, HTTP transport detection, VCS/URL/path source checks, integrity hash enforcement, Damerau-Levenshtein typosquatting detection, downgrade detection, major version jumps, and pre-release/`0.0.x` checks).
- CLI subcommands: `audit`, `diff`, `git-diff`, and `rules`.
- Output formatters: terminal `text`, GitHub PR `markdown`, `json`, `sarif` (SARIF 2.1.0), and `github` workflow annotations.
- Composite GitHub Action (`action.yml`) and `.pre-commit-hooks.yaml`.
