"""Matching a version to GitHub: a release first, else a bare tag, and the
release asset that is the installed extension's own build.

Many repositories tag a version without publishing a release, so a release
listing alone reports "nothing on GitHub" for a tag that exists. A release can
also hold another extension's package under the same version number (the
microsoft/vscode-cpptools release 1.5.1 holds cpptools, not the extension pack
1.5.1), so the asset is chosen by the identity in its manifest. Fixtures use
the shapes of the real API responses (``/releases`` and
``/git/matching-refs/tags/``) and manifests taken from real release packages.
No network.
"""

import io
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import package  # noqa: E402
import registry  # noqa: E402

from tests.helpers import FIXTURES, zip_bytes  # noqa: E402

CPPTOOLS_1_5_1 = (FIXTURES / "cpptools-1.5.1-osx-arm64.vsixmanifest").read_bytes()
SHELLCHECK_0_42_0 = (FIXTURES / "shellcheck-0.42.0-darwin-arm64.vsixmanifest").read_bytes()
DART_CODE_3_144_0 = (FIXTURES / "dart-code-3.144.0.vsixmanifest").read_bytes()

RELEASES = [
    {"tag_name": "v3.144.0", "name": "v3.144.0", "assets": [{"name": "dart-code-3.144.0.vsix"}]},
    {"tag_name": "v3.142.0", "name": "v3.142.0", "assets": []},
]
REFS = [
    {
        "ref": "refs/tags/v1.13.0",
        "object": {"sha": "4d71cff8225e02410798b0a2a498b6eaa6a81866", "type": "commit"},
    },
    {
        "ref": "refs/tags/v1.14.0",
        "object": {"sha": "27df243cfe18e21a3545f1281d0b9ef8c5a4dd22", "type": "commit"},
    },
    {"ref": "refs/tags/2026.84.0", "object": {"sha": "329bac6000000000000000000000000000000000", "type": "commit"}},
]


class ReleaseMatching(unittest.TestCase):
    def test_matches_with_or_without_v_prefix(self):
        self.assertEqual(registry.match_release(RELEASES, "3.144.0")["tag_name"], "v3.144.0")

    def test_unlisted_version_has_no_release(self):
        self.assertIsNone(registry.match_release(RELEASES, "3.143.0"))


class TagMatching(unittest.TestCase):
    def test_v_prefixed_tag(self):
        self.assertEqual(registry.match_tag(REFS, "1.14.0"), ("v1.14.0", "27df243cfe18e21a3545f1281d0b9ef8c5a4dd22"))

    def test_bare_version_tag(self):
        self.assertEqual(registry.match_tag(REFS, "2026.84.0")[0], "2026.84.0")

    def test_prefix_of_another_tag_does_not_match(self):
        self.assertIsNone(registry.match_tag(REFS, "1.1"))


class PackageIdentity(unittest.TestCase):
    def test_reads_identity_from_real_manifests(self):
        self.assertEqual(
            package.parse_identity(CPPTOOLS_1_5_1), package.VsixIdentity("ms-vscode", "cpptools", "1.5.1", None)
        )
        self.assertEqual(
            package.parse_identity(SHELLCHECK_0_42_0),
            package.VsixIdentity("timonwong", "shellcheck", "0.42.0", "darwin-arm64"),
        )
        self.assertEqual(
            package.parse_identity(DART_CODE_3_144_0), package.VsixIdentity("Dart-Code", "dart-code", "3.144.0", None)
        )

    def test_reads_identity_from_the_package_archive(self):
        # Laid out as vsce writes it: the manifest first.
        archive = zip_bytes({"extension.vsixmanifest": SHELLCHECK_0_42_0, "extension/package.json": b"{}"})
        self.assertEqual(package.identity_of(io.BytesIO(archive)), package.parse_identity(SHELLCHECK_0_42_0))

    def test_file_that_is_not_a_vsix_has_no_identity(self):
        for data in (zip_bytes({"extension/package.json": b"{}"}), b"<html>rate limited</html>"):
            with self.subTest(data=data[:20]), self.assertRaises(package.IdentityError):
                package.identity_of(io.BytesIO(data))

    def test_document_type_declaration_is_refused(self):
        bomb = (
            b'<?xml version="1.0"?><!DOCTYPE m [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>'
            b'<PackageManifest><Metadata><Identity Id="x" Version="&b;" Publisher="p"/></Metadata></PackageManifest>'
        )
        with self.assertRaises(package.IdentityError):
            package.parse_identity(bomb)


class SameBuild(unittest.TestCase):
    """The release asset counts as the installed build only when extension,
    version, and platform all agree."""

    cpptools = package.parse_identity(CPPTOOLS_1_5_1)
    shellcheck = package.parse_identity(SHELLCHECK_0_42_0)
    dart = package.parse_identity(DART_CODE_3_144_0)

    def test_another_extension_of_the_same_version_is_not_the_build(self):
        self.assertFalse(self.cpptools.is_build_of("ms-vscode.cpptools-extension-pack", "1.5.1", None))
        self.assertTrue(self.cpptools.is_build_of("ms-vscode.cpptools", "1.5.1", None))

    def test_extension_ids_compare_case_insensitively(self):
        self.assertTrue(self.dart.is_build_of("dart-code.dart-code", "3.144.0", None))

    def test_version_must_match(self):
        self.assertFalse(self.dart.is_build_of("dart-code.dart-code", "3.142.0", None))

    def test_platform_must_match(self):
        self.assertTrue(self.shellcheck.is_build_of("timonwong.shellcheck", "0.42.0", "darwin-arm64"))
        self.assertFalse(self.shellcheck.is_build_of("timonwong.shellcheck", "0.42.0", "darwin-x64"))
        self.assertFalse(self.shellcheck.is_build_of("timonwong.shellcheck", "0.42.0", None))
        self.assertFalse(self.cpptools.is_build_of("ms-vscode.cpptools", "1.5.1", "darwin-arm64"))


if __name__ == "__main__":
    unittest.main()
