"""Zero-dependency parsers for common ecosystem lockfiles.

Supported formats:
- npm: package-lock.json (lockfileVersion 1, 2, 3)
- pnpm: pnpm-lock.yaml
- Python (uv): uv.lock
- Python (Poetry): poetry.lock
- Python (pip): requirements.txt / requirements-*.txt / *.lock.txt
- Rust: Cargo.lock
- Go: go.sum
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable

from lockscope.models import PackageEntry

SUPPORTED_FILENAMES = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "uv.lock",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
    "requirements.txt",
)

_REQ_FILENAME_RE = re.compile(r"^requirements(?:[-_.].+)?\.txt$", re.IGNORECASE)


def detect_lockfile_kind(path: str | Path) -> str | None:
    """Return canonical lockfile parser key for a file path, or None if unsupported."""
    name = Path(path).name
    lower = name.lower()
    if lower in ("package-lock.json", "npm-shrinkwrap.json"):
        return "npm"
    if lower == "pnpm-lock.yaml":
        return "pnpm"
    if lower == "uv.lock":
        return "uv"
    if lower == "poetry.lock":
        return "poetry"
    if lower == "cargo.lock":
        return "cargo"
    if lower == "go.sum":
        return "go"
    if _REQ_FILENAME_RE.match(name):
        return "requirements"
    return None


def _classify_source_type(url: str) -> str:
    if not url:
        return "registry"
    lower = url.lower().strip()
    if lower.startswith(("git+", "git://", "ssh://", "github:", "gitlab:", "bitbucket:")):
        return "vcs"
    if lower.startswith(("file:", "link:", "workspace:", "./", "../")):
        return "path"
    if lower.startswith(("http://", "https://")):
        return "registry"
    return "unknown"


def _find_line_map(text: str, pattern: str) -> dict[str, int]:
    """Map matched string keys to their 1-based line numbers."""
    line_map: dict[str, int] = {}
    regex = re.compile(pattern)
    for idx, line in enumerate(text.splitlines(), start=1):
        match = regex.search(line)
        if match:
            key = match.group(1)
            if key not in line_map:
                line_map[key] = idx
    return line_map


def parse_package_lock(text: str) -> list[PackageEntry]:
    """Parse npm package-lock.json (v1, v2, v3)."""
    data = json.loads(text)
    entries: list[PackageEntry] = []
    line_map = _find_line_map(text, r'"([^"]+)"\s*:\s*\{')

    packages = data.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            if meta.get("link") is True:
                continue
            # Extract package name from path like node_modules/@scope/pkg
            if "node_modules/" in pkg_path:
                name = pkg_path.rsplit("node_modules/", 1)[-1]
            else:
                name = meta.get("name") or pkg_path
            version = str(meta.get("version", "")).strip()
            if not name or not version:
                continue
            resolved = str(meta.get("resolved", "") or "")
            integrity = str(meta.get("integrity", "") or "")
            source_type = _classify_source_type(resolved)
            if resolved and not resolved.startswith(("http://", "https://")) and source_type == "registry":
                source_type = "unknown"
            entries.append(
                PackageEntry(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    source_url=resolved,
                    integrity=integrity,
                    source_type=source_type,
                    line=line_map.get(pkg_path, 1),
                    dev=bool(meta.get("dev", False)),
                )
            )
        return entries

    # Fallback for lockfileVersion 1 (`dependencies` tree)
    def _walk_v1(deps: dict) -> None:
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = str(meta.get("version", "")).strip()
            resolved = str(meta.get("resolved", "") or "")
            integrity = str(meta.get("integrity", "") or "")
            if version:
                entries.append(
                    PackageEntry(
                        name=name,
                        version=version,
                        ecosystem="npm",
                        source_url=resolved,
                        integrity=integrity,
                        source_type=_classify_source_type(resolved),
                        line=line_map.get(name, 1),
                        dev=bool(meta.get("dev", False)),
                    )
                )
            nested = meta.get("dependencies")
            if isinstance(nested, dict):
                _walk_v1(nested)

    if isinstance(data.get("dependencies"), dict):
        _walk_v1(data["dependencies"])
    return entries


def _parse_toml_package_blocks(text: str, section_header: str) -> list[tuple[int, dict[str, str]]]:
    """Parse [[package]] blocks from TOML lockfiles with zero external dependencies.

    Works on Python 3.9+ without needing third-party TOML libraries and preserves
    the exact 1-based line number of each package block.
    """
    blocks: list[tuple[int, dict[str, str]]] = []
    current_line = 0
    current: dict[str, str] | None = None
    in_subtable = False

    kv_re = re.compile(r'^([A-Za-z0-9_.-]+)\s*=\s*(.+?)\s*$')
    inline_url_re = re.compile(r'url\s*=\s*"([^"]+)"')
    inline_hash_re = re.compile(r'hash\s*=\s*"([^"]+)"')
    inline_git_re = re.compile(r'git\s*=\s*"([^"]+)"')
    inline_reg_re = re.compile(r'registry\s*=\s*"([^"]+)"')
    inline_path_re = re.compile(r'(?:path|directory|editable)\s*=\s*"([^"]+)"')

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == section_header:
            if current is not None:
                blocks.append((current_line, current))
            current = {}
            current_line = lineno
            in_subtable = False
            continue
        if stripped.startswith("["):
            # Sub-table inside package, e.g. [package.source] or [[package.wheels]]
            if current is not None and stripped.startswith(("[package.", "[[package.")):
                in_subtable = True
            else:
                if current is not None:
                    blocks.append((current_line, current))
                    current = None
                in_subtable = False
            continue
        if current is None:
            continue

        # Capture inline table hints (uv.lock sdist/wheels/source, poetry.lock files)
        if "hash =" in stripped and "integrity" not in current:
            hm = inline_hash_re.search(stripped)
            if hm:
                current["integrity"] = hm.group(1)
        if "url =" in stripped and "source_url" not in current:
            um = inline_url_re.search(stripped)
            if um:
                current["source_url"] = um.group(1)

        if in_subtable:
            if stripped.startswith("url"):
                um = inline_url_re.search(stripped)
                if um:
                    current["source_url"] = um.group(1)
            elif stripped.startswith("type"):
                tm = kv_re.match(stripped)
                if tm:
                    current["source_sub_type"] = tm.group(2).strip('"').strip("'")
            continue

        match = kv_re.match(stripped)
        if not match:
            continue
        key, val = match.group(1), match.group(2)
        if key == "source" and val.startswith("{"):
            gm = inline_git_re.search(val)
            rm = inline_reg_re.search(val)
            pm = inline_path_re.search(val)
            um = inline_url_re.search(val)
            if gm:
                current["source_url"] = f"git+{gm.group(1)}"
                current["source_type"] = "vcs"
            elif pm:
                current["source_url"] = f"file:{pm.group(1)}"
                current["source_type"] = "path"
            elif um:
                current["source_url"] = um.group(1)
                current["source_type"] = "url"
            elif rm:
                current["source_url"] = rm.group(1)
                current["source_type"] = "registry"
        elif val.startswith('"') and val.endswith('"'):
            current[key] = val[1:-1]
        elif val.startswith("'") and val.endswith("'"):
            current[key] = val[1:-1]

    if current is not None:
        blocks.append((current_line, current))
    return blocks


def parse_uv_lock(text: str) -> list[PackageEntry]:
    """Parse uv.lock (Python uv)."""
    entries: list[PackageEntry] = []
    for lineno, block in _parse_toml_package_blocks(text, "[[package]]"):
        name = block.get("name", "").strip()
        version = block.get("version", "").strip()
        if not name or not version:
            continue
        source_url = block.get("source_url", "")
        source_type = block.get("source_type") or _classify_source_type(source_url)
        # Skip virtual root workspace package (source = { virtual = "." })
        if source_type == "path" and source_url in ("file:.", "file:./"):
            continue
        entries.append(
            PackageEntry(
                name=name,
                version=version,
                ecosystem="pypi",
                source_url=source_url,
                integrity=block.get("integrity", ""),
                source_type=source_type,
                line=lineno,
            )
        )
    return entries


def parse_poetry_lock(text: str) -> list[PackageEntry]:
    """Parse poetry.lock (Python Poetry)."""
    entries: list[PackageEntry] = []
    for lineno, block in _parse_toml_package_blocks(text, "[[package]]"):
        name = block.get("name", "").strip()
        version = block.get("version", "").strip()
        if not name or not version:
            continue
        source_url = block.get("source_url", "")
        sub_type = block.get("source_sub_type", "").lower()
        if sub_type == "git":
            source_type = "vcs"
            if source_url and not source_url.startswith("git+"):
                source_url = f"git+{source_url}"
        elif sub_type in ("directory", "file"):
            source_type = "path"
        elif sub_type == "url":
            source_type = "url"
        else:
            source_type = _classify_source_type(source_url)
        entries.append(
            PackageEntry(
                name=name,
                version=version,
                ecosystem="pypi",
                source_url=source_url,
                integrity=block.get("integrity", ""),
                source_type=source_type,
                line=lineno,
            )
        )
    return entries


def parse_cargo_lock(text: str) -> list[PackageEntry]:
    """Parse Cargo.lock (Rust)."""
    entries: list[PackageEntry] = []
    for lineno, block in _parse_toml_package_blocks(text, "[[package]]"):
        name = block.get("name", "").strip()
        version = block.get("version", "").strip()
        if not name or not version:
            continue
        raw_source = block.get("source", "")
        if not raw_source:
            # Workspace local crate has no source field in Cargo.lock
            continue
        if raw_source.startswith("registry+"):
            source_url = raw_source[len("registry+") :]
            source_type = "registry"
        elif raw_source.startswith("git+"):
            source_url = raw_source
            source_type = "vcs"
        else:
            source_url = raw_source
            source_type = _classify_source_type(raw_source)
        checksum = block.get("checksum", "")
        integrity = f"sha256:{checksum}" if checksum else ""
        entries.append(
            PackageEntry(
                name=name,
                version=version,
                ecosystem="cargo",
                source_url=source_url,
                integrity=integrity,
                source_type=source_type,
                line=lineno,
            )
        )
    return entries


def parse_go_sum(text: str) -> list[PackageEntry]:
    """Parse Go go.sum."""
    entries: list[PackageEntry] = []
    seen: set[tuple[str, str]] = set()
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        module, version, digest = parts[0], parts[1], parts[2]
        if version.endswith("/go.mod"):
            continue
        key = (module, version)
        if key in seen:
            continue
        seen.add(key)
        integrity = f"sha256:{digest[3:]}" if digest.startswith("h1:") else digest
        entries.append(
            PackageEntry(
                name=module,
                version=version,
                ecosystem="go",
                source_url="https://proxy.golang.org",
                integrity=integrity,
                source_type="registry",
                line=lineno,
            )
        )
    return entries


def parse_requirements_txt(text: str) -> list[PackageEntry]:
    """Parse pip requirements.txt (including line continuations and --hash)."""
    entries: list[PackageEntry] = []
    logical_lines: list[tuple[int, str]] = []
    buf = ""
    start_line = 1

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buf:
            start_line = lineno
        if stripped.endswith("\\"):
            buf += stripped[:-1].strip() + " "
            continue
        full = (buf + stripped).strip()
        buf = ""
        if full:
            logical_lines.append((start_line, full))
    if buf.strip():
        logical_lines.append((start_line, buf.strip()))

    index_url = ""
    hash_re = re.compile(r"--hash=([a-zA-Z0-9]+:[a-fA-F0-9]+)")
    req_pin_re = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|~=|>=|<=|>|<)\s*([^\s;#]+)")
    direct_url_re = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*@\s*(\S+)")

    for lineno, line in logical_lines:
        if line.startswith("#"):
            continue
        # Remove inline comments
        code = re.split(r"\s+#", line, maxsplit=1)[0].strip()
        if not code:
            continue
        if code.startswith(("--index-url", "-i ", "--extra-index-url")):
            parts = code.split(None, 1)
            if len(parts) == 2:
                index_url = parts[1].strip()
            continue
        if code.startswith(("-r ", "--requirement", "-c ", "--constraint", "--")):
            continue

        hashes = hash_re.findall(code)
        integrity = hashes[0] if hashes else ""
        cleaned = hash_re.sub("", code).strip()
        cleaned = re.sub(r"^-e\s+|^--editable\s+", "", cleaned).strip()

        # Strip environment markers (`; python_version < ...`)
        cleaned = cleaned.split(";", 1)[0].strip()

        direct = direct_url_re.match(cleaned)
        if direct:
            name, url = direct.group(1), direct.group(2)
            source_type = _classify_source_type(url)
            if source_type == "registry":
                source_type = "url"
            entries.append(
                PackageEntry(
                    name=name,
                    version=url,
                    ecosystem="pypi",
                    source_url=url,
                    integrity=integrity,
                    source_type=source_type,
                    line=lineno,
                )
            )
            continue

        if cleaned.startswith(("git+", "http://", "https://", "file:", "./", "../")):
            source_type = _classify_source_type(cleaned)
            if source_type == "registry":
                source_type = "url"
            # Try to derive package name from #egg=name or filename
            egg = re.search(r"#egg=([A-Za-z0-9_.-]+)", cleaned)
            name = egg.group(1) if egg else cleaned.rstrip("/").rsplit("/", 1)[-1]
            entries.append(
                PackageEntry(
                    name=name,
                    version="unpinned",
                    ecosystem="pypi",
                    source_url=cleaned,
                    integrity=integrity,
                    source_type=source_type,
                    line=lineno,
                )
            )
            continue

        pinned = req_pin_re.match(cleaned)
        if pinned:
            name, version = pinned.group(1), pinned.group(2).rstrip(",")
            entries.append(
                PackageEntry(
                    name=name,
                    version=version,
                    ecosystem="pypi",
                    source_url=index_url,
                    integrity=integrity,
                    source_type="registry",
                    line=lineno,
                )
            )
            continue

        # Bare unpinned package name (e.g., `requests`)
        if re.match(r"^[A-Za-z0-9_.-]+(?:\[[^\]]+\])?$", cleaned):
            name = cleaned.split("[", 1)[0]
            entries.append(
                PackageEntry(
                    name=name,
                    version="unpinned",
                    ecosystem="pypi",
                    source_url=index_url,
                    integrity=integrity,
                    source_type="registry",
                    line=lineno,
                )
            )
    return entries


def parse_pnpm_lock(text: str) -> list[PackageEntry]:
    """Parse pnpm-lock.yaml (v6 and v9) using line-oriented YAML extraction."""
    entries: list[PackageEntry] = []
    in_packages = False
    current_name = ""
    current_version = ""
    current_line = 1
    current_integrity = ""
    current_url = ""
    current_dev = False

    pkg_key_re = re.compile(r"^\s{2}['\"]?/?((?:@[^/@'\"]+/)?[^/@'\"]+)[@/]([^'\"(:]+)")
    integrity_re = re.compile(r"integrity:\s*['\"]?([^'\"}\s,]+)")
    tarball_re = re.compile(r"tarball:\s*['\"]?([^'\"}\s,]+)")

    def _flush() -> None:
        if current_name and current_version:
            entries.append(
                PackageEntry(
                    name=current_name,
                    version=current_version,
                    ecosystem="npm",
                    source_url=current_url,
                    integrity=current_integrity,
                    source_type=_classify_source_type(current_url),
                    line=current_line,
                    dev=current_dev,
                )
            )

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line.startswith(" "):
            if in_packages:
                _flush()
                current_name = ""
            in_packages = raw_line.strip() == "packages:"
            continue
        if not in_packages:
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 2 and raw_line.rstrip().endswith(":"):
            _flush()
            current_name = ""
            current_version = ""
            current_integrity = ""
            current_url = ""
            current_dev = False
            current_line = lineno
            match = pkg_key_re.match(raw_line)
            if match:
                current_name = match.group(1)
                current_version = match.group(2).rstrip(":")
            continue

        if current_name:
            im = integrity_re.search(raw_line)
            if im:
                current_integrity = im.group(1)
            tm = tarball_re.search(raw_line)
            if tm:
                current_url = tm.group(1)
            if re.search(r"\bdev:\s*true\b", raw_line):
                current_dev = True

    if in_packages:
        _flush()
    return entries


_PARSERS: dict[str, Callable[[str], list[PackageEntry]]] = {
    "npm": parse_package_lock,
    "pnpm": parse_pnpm_lock,
    "uv": parse_uv_lock,
    "poetry": parse_poetry_lock,
    "cargo": parse_cargo_lock,
    "go": parse_go_sum,
    "requirements": parse_requirements_txt,
}


def parse_lockfile_text(text: str, filename: str | Path) -> list[PackageEntry]:
    """Parse raw lockfile text given its filename."""
    kind = detect_lockfile_kind(filename)
    if kind is None:
        raise ValueError(f"Unsupported lockfile format: {filename}")
    return _PARSERS[kind](text)


def parse_lockfile(path: str | Path) -> list[PackageEntry]:
    """Read and parse a lockfile from disk."""
    p = Path(path)
    return parse_lockfile_text(p.read_text(encoding="utf-8"), p)
