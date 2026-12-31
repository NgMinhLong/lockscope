"""Lightweight version parsing and comparison across SemVer and PEP 440."""

from __future__ import annotations

import re
from dataclasses import dataclass

_VERSION_RE = re.compile(
    r"^[vV]?(?P<core>\d+(?:\.\d+)*)(?P<pre>[-._]?(?:alpha|beta|rc|dev|a|b|pre|preview|nightly|canary|snapshot)[\w.-]*)?(?:\+(?P<build>[\w.-]+))?$",
    re.IGNORECASE,
)
_PRE_TOKEN_RE = re.compile(r"([a-zA-Z]+|\d+)")

_PRE_ORDER = {
    "dev": 0,
    "nightly": 1,
    "snapshot": 1,
    "canary": 2,
    "a": 3,
    "alpha": 3,
    "b": 4,
    "beta": 4,
    "pre": 5,
    "preview": 5,
    "rc": 6,
}


@dataclass(frozen=True)
class ParsedVersion:
    raw: str
    core: tuple[int, ...]
    prerelease: str = ""

    @property
    def major(self) -> int:
        return self.core[0] if self.core else 0

    @property
    def minor(self) -> int:
        return self.core[1] if len(self.core) > 1 else 0

    @property
    def patch(self) -> int:
        return self.core[2] if len(self.core) > 2 else 0

    @property
    def is_prerelease(self) -> bool:
        return bool(self.prerelease)

    @property
    def is_zero_zero(self) -> bool:
        return self.major == 0 and self.minor == 0


def parse_version(raw: str) -> ParsedVersion | None:
    """Parse common SemVer / PEP 440 / Go version strings."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    # Strip Go pseudo-version suffixes like +incompatible
    cleaned = cleaned.replace("+incompatible", "")
    match = _VERSION_RE.match(cleaned)
    if not match:
        # Fallback: extract leading dotted digits if present
        lead = re.match(r"^[vV]?(\d+(?:\.\d+)*)(.*)$", cleaned)
        if not lead:
            return None
        core = tuple(int(p) for p in lead.group(1).split("."))
        rest = lead.group(2).lstrip("-._")
        pre = rest.split("+", 1)[0] if rest and not rest.startswith("+") else ""
        return ParsedVersion(raw=raw, core=core, prerelease=pre)
    core = tuple(int(p) for p in match.group("core").split("."))
    pre = (match.group("pre") or "").lstrip("-._")
    return ParsedVersion(raw=raw, core=core, prerelease=pre)


def _prerelease_key(pre: str) -> tuple[tuple[int, int | str], ...]:
    tokens = _PRE_TOKEN_RE.findall(pre.lower())
    result: list[tuple[int, int | str]] = []
    for tok in tokens:
        if tok.isdigit():
            result.append((1, int(tok)))
        elif tok in _PRE_ORDER:
            result.append((0, _PRE_ORDER[tok]))
        else:
            result.append((2, tok))
    return tuple(result)


def compare_versions(old_raw: str, new_raw: str) -> int | None:
    """Compare two version strings.

    Returns:
        -1 if old < new (upgrade)
         0 if old == new (equal)
         1 if old > new (downgrade)
        None if versions cannot be meaningfully compared.
    """
    if old_raw.strip() == new_raw.strip():
        return 0
    old_v = parse_version(old_raw)
    new_v = parse_version(new_raw)
    if old_v is None or new_v is None:
        return None

    max_len = max(len(old_v.core), len(new_v.core))
    old_core = old_v.core + (0,) * (max_len - len(old_v.core))
    new_core = new_v.core + (0,) * (max_len - len(new_v.core))
    if old_core < new_core:
        return -1
    if old_core > new_core:
        return 1

    # Equal core: prerelease < release
    if old_v.prerelease and not new_v.prerelease:
        return -1
    if not old_v.prerelease and new_v.prerelease:
        return 1
    if old_v.prerelease and new_v.prerelease:
        ok = _prerelease_key(old_v.prerelease)
        nk = _prerelease_key(new_v.prerelease)
        if ok < nk:
            return -1
        if ok > nk:
            return 1
    return 0


def is_major_jump(old_raw: str, new_raw: str) -> bool:
    """Return True if new_raw represents a strictly higher major version (>= 1)."""
    old_v = parse_version(old_raw)
    new_v = parse_version(new_raw)
    if old_v is None or new_v is None:
        return False
    return new_v.major > old_v.major and new_v.major >= 1
