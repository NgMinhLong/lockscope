# Contributing to lockscope

Thank you for your interest in contributing to `lockscope`!

## Guiding Principles

- **Zero runtime dependencies:** `lockscope` relies solely on the Python 3.9+ standard library so it remains fast, portable, and trivially auditable in security-sensitive CI pipelines.
- **High-signal rules:** Prefer low false-positive checks with clear remediation messages.
- **Thorough tests:** Every new parser or rule should include unit tests covering both positive detections and clean/benign fixtures.

## Local Setup

```bash
git clone https://github.com/NgMinhLong/lockscope.git
cd lockscope
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Submitting a Pull Request

1. Fork the repository and create a feature branch from `main`.
2. Add or update unit tests in `tests/`.
3. Ensure `PYTHONPATH=src python -m unittest discover -s tests -v` passes.
4. Open a pull request describing the motivation, behavior changes, and any new rules or lockfile formats supported.
