"""Unit tests for lockfile parsers."""

from __future__ import annotations

import json
import unittest

from lockscope.parsers import (
    detect_lockfile_kind,
    parse_cargo_lock,
    parse_go_sum,
    parse_package_lock,
    parse_pnpm_lock,
    parse_poetry_lock,
    parse_requirements_txt,
    parse_uv_lock,
)


class TestParsers(unittest.TestCase):
    def test_detect_lockfile_kind(self) -> None:
        self.assertEqual(detect_lockfile_kind("package-lock.json"), "npm")
        self.assertEqual(detect_lockfile_kind("sub/pnpm-lock.yaml"), "pnpm")
        self.assertEqual(detect_lockfile_kind("uv.lock"), "uv")
        self.assertEqual(detect_lockfile_kind("poetry.lock"), "poetry")
        self.assertEqual(detect_lockfile_kind("Cargo.lock"), "cargo")
        self.assertEqual(detect_lockfile_kind("go.sum"), "go")
        self.assertEqual(detect_lockfile_kind("requirements-dev.txt"), "requirements")
        self.assertIsNone(detect_lockfile_kind("README.md"))

    def test_parse_package_lock_v3(self) -> None:
        payload = {
            "name": "demo",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/axios": {
                    "version": "1.7.2",
                    "resolved": "https://registry.npmjs.org/axios/-/axios-1.7.2.tgz",
                    "integrity": "sha512-abc123",
                },
                "node_modules/@scope/tool": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/@scope/tool/-/tool-2.0.0.tgz",
                    "integrity": "sha512-def456",
                    "dev": True,
                },
            },
        }
        entries = parse_package_lock(json.dumps(payload, indent=2))
        self.assertEqual(len(entries), 2)
        by_name = {e.name: e for e in entries}
        self.assertEqual(by_name["axios"].version, "1.7.2")
        self.assertEqual(by_name["axios"].ecosystem, "npm")
        self.assertGreater(by_name["axios"].line, 1)
        self.assertTrue(by_name["@scope/tool"].dev)

    def test_parse_pnpm_lock(self) -> None:
        sample = """lockfileVersion: '9.0'
packages:
  axios@1.7.2:
    resolution: {integrity: sha512-xyz789}
  '@scope/pkg@0.2.0':
    resolution: {integrity: sha512-abc000, tarball: https://registry.npmjs.org/@scope/pkg/-/pkg-0.2.0.tgz}
    dev: true
snapshots:
  axios@1.7.2: {}
"""
        entries = parse_pnpm_lock(sample)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].name, "axios")
        self.assertEqual(entries[0].version, "1.7.2")
        self.assertEqual(entries[0].integrity, "sha512-xyz789")
        self.assertEqual(entries[1].name, "@scope/pkg")
        self.assertTrue(entries[1].dev)

    def test_parse_uv_lock(self) -> None:
        sample = """version = 1

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/requests-2.32.3.tar.gz", hash = "sha256:deadbeef" }

[[package]]
name = "custom-lib"
version = "0.1.0"
source = { git = "https://github.com/org/custom-lib" }
"""
        entries = parse_uv_lock(sample)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].name, "requests")
        self.assertEqual(entries[0].integrity, "sha256:deadbeef")
        self.assertEqual(entries[1].source_type, "vcs")

    def test_parse_poetry_lock(self) -> None:
        sample = """[[package]]
name = "httpx"
version = "0.27.2"
files = [
    {file = "httpx-0.27.2.tar.gz", hash = "sha256:1234567890abcdef"},
]

[[package]]
name = "private-dep"
version = "1.0.0"

[package.source]
type = "git"
url = "https://github.com/acme/private-dep.git"
"""
        entries = parse_poetry_lock(sample)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].integrity, "sha256:1234567890abcdef")
        self.assertEqual(entries[1].source_type, "vcs")

    def test_parse_cargo_lock(self) -> None:
        sample = """version = 3

[[package]]
name = "local-app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abcdef123456"
"""
        entries = parse_cargo_lock(sample)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].name, "serde")
        self.assertEqual(entries[0].integrity, "sha256:abcdef123456")
        self.assertEqual(entries[0].source_type, "registry")

    def test_parse_go_sum(self) -> None:
        sample = """github.com/stretchr/testify v1.9.0 h1:HtqpIVDClZ4nwg75+f6Lvsy/wHu+3BoSGCbBAcpTsTg=
github.com/stretchr/testify v1.9.0/go.mod h1:r2ic/lqez/lEtzL7wO/rwa5dbSLXVDPFyf8C91i36aY=
"""
        entries = parse_go_sum(sample)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].name, "github.com/stretchr/testify")
        self.assertEqual(entries[0].version, "v1.9.0")
        self.assertTrue(entries[0].integrity.startswith("sha256:"))

    def test_parse_requirements_txt(self) -> None:
        sample = """# Base deps
requests==2.32.3 \\
    --hash=sha256:aaaa1111
my-pkg @ https://evil.example/my_pkg-0.1.0.whl
git+https://github.com/org/tool.git#egg=tool
"""
        entries = parse_requirements_txt(sample)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0].name, "requests")
        self.assertEqual(entries[0].integrity, "sha256:aaaa1111")
        self.assertEqual(entries[1].source_type, "url")
        self.assertEqual(entries[2].name, "tool")
        self.assertEqual(entries[2].source_type, "vcs")


if __name__ == "__main__":
    unittest.main()
