"""The payload model: what VS Code actually installs from a VSIX.

Every comparison (update diff, local tampering, cross-source, release swap)
compares the files VS Code would place on disk. VS Code installs each archive
entry matching ``^extension`` (no trailing slash) with the prefix removed, and
rewrites the root package.json with an ``__metadata`` block. Fixtures are real
zip archives and a real installed directory written the way VS Code writes it.
No mocks, no network.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import checks  # noqa: E402
import models  # noqa: E402
import package  # noqa: E402

from tests.helpers import HIDDEN_PAYLOAD, VSIX_MANIFEST, install, vsix, zip_bytes  # noqa: E402

MANIFEST = {"name": "x", "publisher": "pub", "version": "1.0.0", "main": "out/main.js"}
MACHO = b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01" + b"\x00" * 56


class InstalledLayout(unittest.TestCase):
    def test_entries_map_where_vscode_places_them(self):
        tree = package.VsixTree(
            zip_bytes(
                {
                    "extension/out/main.js": b"1",
                    "extension.vsixmanifest": VSIX_MANIFEST,
                    "extensionX/evil.js": b"1",
                    "extension/../escape.js": b"1",
                    "extension/a/./b.js": b"1",
                    "[Content_Types].xml": b"<Types/>",
                }
            )
        )
        self.assertEqual(sorted(tree.members()), [".vsixmanifest", "X/evil.js", "a/b.js", "out/main.js"])
        self.assertEqual(tree.read(".vsixmanifest"), VSIX_MANIFEST)

    def test_payload_outside_the_slash_prefix_is_scanned(self):
        # A payload VS Code installs but a scanner reading only "extension/" would miss.
        tree = package.VsixTree(zip_bytes({"extensionX/evil.js": ("x" + HIDDEN_PAYLOAD).encode()}))
        findings = checks.scan(tree)
        self.assertEqual(models.verdict(findings), models.V_CRITICAL)
        self.assertEqual([f.path for f in findings if f.check == "hidden_payload"], ["X/evil.js"])


class InstallRewriteTolerance(unittest.TestCase):
    def test_vscode_install_matches_its_registry_copy(self):
        tree = vsix({"out/main.js": b"console.log(1);\n"}, MANIFEST)
        with tempfile.TemporaryDirectory() as tmp:
            installed = install(Path(tmp), tree)
            self.assertFalse(package.diff_payloads(installed, tree))

    def test_a_real_manifest_change_is_still_seen(self):
        tree = vsix({"out/main.js": b"console.log(1);\n"}, MANIFEST)
        with tempfile.TemporaryDirectory() as tmp:
            installed = install(Path(tmp), tree)
            manifest = json.loads((Path(tmp) / "package.json").read_text())
            manifest["main"] = "out/evil.js"
            (Path(tmp) / "package.json").write_text(json.dumps(manifest, indent="\t"))
            self.assertEqual(package.diff_payloads(installed, tree).modified, ["package.json"])

    def test_binary_changes_are_part_of_the_diff(self):
        tree = vsix({"out/main.js": b"console.log(1);\n", "bin/tool": MACHO}, MANIFEST)
        with tempfile.TemporaryDirectory() as tmp:
            installed = install(Path(tmp), tree)
            (Path(tmp) / "bin" / "tool").write_bytes(MACHO[:-1] + b"\x01")
            (Path(tmp) / "bin" / "dropped").write_bytes(MACHO)
            diff = package.diff_payloads(installed, tree)
            self.assertEqual((diff.modified, diff.added), (["bin/tool"], ["bin/dropped"]))


if __name__ == "__main__":
    unittest.main()
