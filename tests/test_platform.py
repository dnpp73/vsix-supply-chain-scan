"""Target-platform-aware package selection across the download sources.

Platform-specific extensions (e.g. ruff, esbuild-based tools) publish one
package per platform under the same version number. Auditing the installed
``darwin-arm64`` build against a ``linux-x64`` download reports false
integrity findings, so each source must pick the installed platform's package.
Fixtures reproduce the real response shapes: the Marketplace gallery's
``versions`` entries, Open VSX's platform-qualified endpoint paths, and GitHub
release asset lists.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import audit  # noqa: E402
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
    def test_placeholders_collapse_to_none(self):
        # VS Code writes "undefined" for platform-neutral installs.
        for value in (None, "", "undefined", "UNIVERSAL", "unknown"):
            self.assertIsNone(registry.normalize_target_platform(value))

    def test_real_platforms_survive(self):
        self.assertEqual(registry.normalize_target_platform("darwin-arm64"), "darwin-arm64")
        self.assertEqual(registry.normalize_target_platform("Win32-X64"), "win32-x64")


class MarketplacePlatformSelection(unittest.TestCase):
    def test_prefers_the_installed_platform_entry(self):
        meta = _meta(
            [
                _gallery_entry("1.0.0", "linux-x64"),
                _gallery_entry("1.0.0", "darwin-arm64"),
                _gallery_entry("1.0.0", "win32-x64"),
            ]
        )
        assets = registry.marketplace_assets(meta, "1.0.0", "darwin-arm64")
        self.assertIn("darwin-arm64", assets.vsix)

    def test_platform_neutral_extension_is_unaffected(self):
        meta = _meta([_gallery_entry("1.0.0")])
        assets = registry.marketplace_assets(meta, "1.0.0", "darwin-arm64")
        self.assertIn("universal", assets.vsix)

    def test_no_target_prefers_a_neutral_entry(self):
        meta = _meta([_gallery_entry("1.0.0", "linux-x64"), _gallery_entry("1.0.0")])
        assets = registry.marketplace_assets(meta, "1.0.0", None)
        self.assertIn("universal", assets.vsix)

    def test_unmatched_platform_falls_back_to_first_entry(self):
        meta = _meta([_gallery_entry("1.0.0", "linux-x64"), _gallery_entry("1.0.0", "win32-x64")])
        assets = registry.marketplace_assets(meta, "1.0.0", "darwin-arm64")
        self.assertIn("linux-x64", assets.vsix)

    def test_platform_is_matched_within_the_requested_version(self):
        meta = _meta(
            [
                _gallery_entry("2.0.0", "darwin-arm64", marker="new-darwin"),
                _gallery_entry("1.0.0", "darwin-arm64", marker="old-darwin"),
            ]
        )
        assets = registry.marketplace_assets(meta, "1.0.0", "darwin-arm64")
        self.assertIn("old-darwin", assets.vsix)


class OpenVsxPlatformUrls(unittest.TestCase):
    def test_platform_endpoint_is_tried_first(self):
        urls = registry._openvsx_version_urls("pub", "ext", "1.0.0", "darwin-arm64")
        self.assertEqual(
            urls,
            [
                f"{registry.OPENVSX_API}/pub/ext/darwin-arm64/1.0.0",
                f"{registry.OPENVSX_API}/pub/ext/1.0.0",
            ],
        )

    def test_without_a_target_only_the_plain_endpoint(self):
        self.assertEqual(
            registry._openvsx_version_urls("pub", "ext", "1.0.0", None),
            [f"{registry.OPENVSX_API}/pub/ext/1.0.0"],
        )


class ReleaseAssetSelection(unittest.TestCase):
    @staticmethod
    def _release(*names):
        return {"assets": [{"name": n, "browser_download_url": f"https://github.example/{n}"} for n in names]}

    def test_prefers_the_installed_platform_asset(self):
        release = self._release("tool-1.0.0-linux-x64.vsix", "tool-1.0.0-darwin-arm64.vsix")
        self.assertIn("darwin-arm64", audit._release_vsix_url(release, "darwin-arm64"))

    def test_prefers_a_neutral_name_over_a_foreign_platform(self):
        release = self._release("tool-1.0.0-linux-x64.vsix", "tool-1.0.0.vsix")
        self.assertTrue(audit._release_vsix_url(release, "darwin-arm64").endswith("tool-1.0.0.vsix"))

    def test_falls_back_to_the_first_vsix(self):
        release = self._release("notes.txt", "tool-1.0.0-linux-x64.vsix")
        self.assertIn("linux-x64", audit._release_vsix_url(release, "darwin-arm64"))

    def test_no_vsix_asset_yields_none(self):
        self.assertIsNone(audit._release_vsix_url(self._release("notes.txt"), "darwin-arm64"))


if __name__ == "__main__":
    unittest.main()
