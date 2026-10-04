"""Version, channel, and repository logic from ``registry`` -- pure functions
that decide whether an update even gets flagged and which build is audited.

These are real algorithmic edge cases (pre-release ranking, engine gating),
easy to get subtly wrong, with a stable contract; that is what unit tests are
for. No network is touched: the network adapters above them are thin and only
meaningful against the live registries, so they are exercised in real runs, not
faked here.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import registry  # noqa: E402


class IsNewer(unittest.TestCase):
    def test_compares_release_versions(self):
        self.assertTrue(registry.is_newer("1.2.0", "1.1.9"))
        self.assertFalse(registry.is_newer("1.0.0", "1.0.0"))
        self.assertFalse(registry.is_newer("1.0.0", "1.0.1"))

    def test_release_outranks_its_own_prerelease(self):
        self.assertTrue(registry.is_newer("1.0.0", "1.0.0-rc1"))
        self.assertFalse(registry.is_newer("1.0.0-rc1", "1.0.0"))


class EngineCompatibility(unittest.TestCase):
    def test_gates_on_minimum_vscode_engine(self):
        self.assertTrue(registry.engine_ok("1.124.2", "^1.124.0"))
        self.assertFalse(registry.engine_ok("1.124.2", "^1.125.0"))

    def test_unknowns_are_treated_as_compatible(self):
        self.assertTrue(registry.engine_ok("1.124.2", "*"))
        self.assertTrue(registry.engine_ok(None, "^1.125.0"))


class ChannelLatest(unittest.TestCase):
    @staticmethod
    def _meta(versions, *, prerelease=(), engines=None):
        return registry.ExtMeta(
            source="marketplace",
            available=True,
            latest=versions[0],
            versions=versions,
            prerelease_versions=set(prerelease),
            engines=engines or {},
        )

    def test_stable_channel_skips_prereleases(self):
        meta = self._meta(["0.6.2026", "0.5.0"], prerelease=["0.6.2026"])
        self.assertEqual(meta.channel_latest(allow_prerelease=False), "0.5.0")
        self.assertEqual(meta.channel_latest(allow_prerelease=True), "0.6.2026")

    def test_skips_engine_incompatible_builds(self):
        meta = self._meta(["1.125.0", "1.124.0"], engines={"1.125.0": "^1.125.0", "1.124.0": "^1.124.0"})
        self.assertEqual(meta.channel_latest(allow_prerelease=False, vscode_version="1.124.2"), "1.124.0")
        self.assertEqual(meta.channel_latest(allow_prerelease=False, vscode_version="1.125.3"), "1.125.0")


class GithubRepoParsing(unittest.TestCase):
    def test_extracts_owner_and_name(self):
        self.assertEqual(registry.parse_github_repo("https://github.com/o/r.git"), ("o", "r"))
        self.assertEqual(registry.parse_github_repo("git@github.com:o/r.git"), ("o", "r"))
        self.assertEqual(registry.parse_github_repo({"url": "https://github.com/o/r"}), ("o", "r"))

    def test_rejects_non_github(self):
        self.assertIsNone(registry.parse_github_repo("https://gitlab.com/o/r"))
        self.assertIsNone(registry.parse_github_repo(None))


class OpenVsxVersions(unittest.TestCase):
    def test_alias_keys_are_not_versions(self):
        # Shape of /api/Dart-Code/dart-code "allVersions": aliases first, then versions newest first.
        all_versions = {
            "latest": "https://open-vsx.org/api/Dart-Code/dart-code/latest",
            "pre-release": "https://open-vsx.org/api/Dart-Code/dart-code/pre-release",
            "3.145.20260930": "https://open-vsx.org/api/Dart-Code/dart-code/3.145.20260930",
            "3.144.0": "https://open-vsx.org/api/Dart-Code/dart-code/3.144.0",
        }
        self.assertEqual(registry.openvsx_versions(all_versions), ["3.145.20260930", "3.144.0"])

    def test_a_failed_lookup_is_returned_not_skipped(self):
        # Skipping it would audit an older build as if it were the newest.
        failed = registry.OpenVsxVersion(version="2.0.0", error="IncompleteRead(100 bytes read)")
        older = registry.OpenVsxVersion(version="1.9.0", assets=registry.Assets(vsix="https://open-vsx.org/x.vsix"))
        self.assertIs(registry.first_installable([failed, older], False, None), failed)


if __name__ == "__main__":
    unittest.main()
