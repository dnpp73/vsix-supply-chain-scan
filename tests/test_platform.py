"""Target-platform-aware package selection on the Marketplace and Open VSX.

Platform-specific extensions (e.g. ruff, esbuild-based tools) publish one
package per platform under the same version number. Auditing the installed
``darwin-arm64`` build against a ``linux-x64`` download reports false
integrity findings, so only the installed platform's package, or a
platform-neutral one, may be picked -- never another platform's. Fixtures
reproduce the Marketplace gallery's ``versions`` entries and Open VSX's
per-version responses.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import registry  # noqa: E402

_VSIX = "Microsoft.VisualStudio.Services.VSIXPackage"


def _gallery_entry(version, target_platform=None, marker=""):
    """One Marketplace gallery ``versions`` entry, as the extensionquery API
    returns it (platform-neutral entries carry no ``targetPlatform`` key)."""
    entry = {
        "version": version,
        "assetUri": f"https://cdn.example/{version}/{marker or target_platform or 'universal'}",
        "files": [
            {
                "assetType": _VSIX,
                "source": f"https://cdn.example/{version}/{marker or target_platform or 'universal'}/pkg.vsix",
            }
        ],
    }
    if target_platform:
        entry["targetPlatform"] = target_platform
    return entry


def _meta(versions):
    return registry.ExtMeta(source="marketplace", available=True, raw={"versions": versions})


class NormalizeTargetPlatform(unittest.TestCase):
    def test_placeholders_mean_platform_neutral(self):
        # VS Code writes "undefined" for platform-neutral installs.
        for value in (None, "", "undefined", "UNIVERSAL", "unknown"):
            self.assertIsNone(registry.normalize_target_platform(value))


class MarketplacePlatformSelection(unittest.TestCase):
    def test_prefers_the_installed_platform_entry(self):
        meta = _meta(
            [
                _gallery_entry("1.0.0", "linux-x64"),
                _gallery_entry("1.0.0", "darwin-arm64"),
                _gallery_entry("1.0.0", "win32-x64"),
            ]
        )
        self.assertIn("darwin-arm64", registry.marketplace_assets(meta, "1.0.0", "darwin-arm64").vsix)

    def test_platform_neutral_extension_is_unaffected(self):
        meta = _meta([_gallery_entry("1.0.0")])
        self.assertIn("universal", registry.marketplace_assets(meta, "1.0.0", "darwin-arm64").vsix)

    def test_no_target_prefers_a_neutral_entry(self):
        meta = _meta([_gallery_entry("1.0.0", "linux-x64"), _gallery_entry("1.0.0")])
        self.assertIn("universal", registry.marketplace_assets(meta, "1.0.0", None).vsix)

    def test_platform_is_matched_within_the_requested_version(self):
        meta = _meta(
            [
                _gallery_entry("2.0.0", "darwin-arm64", marker="new-darwin"),
                _gallery_entry("1.0.0", "darwin-arm64", marker="old-darwin"),
            ]
        )
        self.assertIn("old-darwin", registry.marketplace_assets(meta, "1.0.0", "darwin-arm64").vsix)

    def test_another_platforms_build_is_never_used(self):
        meta = _meta([_gallery_entry("1.0.0", "linux-x64"), _gallery_entry("1.0.0", "win32-x64")])
        self.assertIsNone(registry.marketplace_assets(meta, "1.0.0", "darwin-arm64").vsix)
        self.assertIsNone(registry.marketplace_assets(meta, "1.0.0", None).vsix)

    def test_unlisted_version_yields_no_package(self):
        # Another version's package would make every comparison meaningless.
        meta = _meta([_gallery_entry("2.0.0", "darwin-arm64")])
        self.assertIsNone(registry.marketplace_assets(meta, "1.0.0", "darwin-arm64").vsix)


def _openvsx_response(target_platform):
    """A per-version Open VSX response, as /api/ms-python/debugpy/2026.6.0 returns it."""
    qualifier = "" if target_platform == "universal" else f"{target_platform}/"
    suffix = "" if target_platform == "universal" else f"@{target_platform}"
    base = f"https://open-vsx.org/api/ms-python/debugpy/{qualifier}2026.6.0/file/ms-python.debugpy-2026.6.0{suffix}"
    return {
        "version": "2026.6.0",
        "targetPlatform": target_platform,
        "preRelease": False,
        "engines": {"vscode": "^1.92.0"},
        "files": {"download": f"{base}.vsix", "signature": f"{base}.sigzip", "sha256": f"{base}.sha256"},
    }


class OpenVsxPlatformSelection(unittest.TestCase):
    """The plain per-version endpoint serves an arbitrary platform's build of
    a platform-specific extension, so the answer's own ``targetPlatform``
    decides whether it can be audited."""

    def test_installed_platform_or_neutral_build_is_used(self):
        for build, installed in (("darwin-arm64", "darwin-arm64"), ("universal", "darwin-arm64"), ("universal", None)):
            with self.subTest(build=build, installed=installed):
                found = registry.openvsx_version_from(_openvsx_response(build), "2026.6.0", installed)
                self.assertIsNotNone(found.assets.vsix)

    def test_another_platforms_build_is_never_used(self):
        for build, installed in (("linux-x64", "darwin-arm64"), ("darwin-arm64", None)):
            with self.subTest(build=build, installed=installed):
                found = registry.openvsx_version_from(_openvsx_response(build), "2026.6.0", installed)
                self.assertIsNone(found.assets.vsix)


if __name__ == "__main__":
    unittest.main()
