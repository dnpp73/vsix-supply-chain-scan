"""Reading the installed extensions off disk, the way VS Code stores them.

Built from real files: a real ``extensions.json`` and a real SQLite global-state
DB in the exact shapes VS Code writes. The security-critical property is the
blocklist merge -- a malicious-flagged extension must be surfaced, never hidden.
Pointing the module's directory/DB paths at a fixture is configuration, not a
mock; the parsing under test is the real thing.
"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import inventory  # noqa: E402


def state_db(key, value):
    """A real state.vscdb with one ItemTable row, as VS Code keeps it."""
    path = os.path.join(tempfile.mkdtemp(), "state.vscdb")
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)")
    con.execute("INSERT INTO ItemTable VALUES (?, ?)", (key, json.dumps(value)))
    con.commit()
    con.close()
    return path


class InstalledFromDisk(unittest.TestCase):
    def _point_at(self, ext_dir=None, state=None):
        if ext_dir is not None:
            original_dir = inventory.EXTENSIONS_DIR
            inventory.EXTENSIONS_DIR = Path(ext_dir)
            self.addCleanup(setattr, inventory, "EXTENSIONS_DIR", original_dir)
        if state is not None:
            original_db = inventory._STATE_DB
            inventory._STATE_DB = (state,)
            self.addCleanup(setattr, inventory, "_STATE_DB", original_db)

    def test_parses_extensions_json_and_merges_blocklist(self):
        ext_dir = Path(tempfile.mkdtemp())
        (ext_dir / "good.tool-1.0.0").mkdir()
        (ext_dir / "good.tool-1.0.0" / "package.json").write_text(
            json.dumps({"repository": {"url": "https://github.com/o/r"}})
        )
        (ext_dir / "extensions.json").write_text(
            json.dumps(
                [
                    {
                        "identifier": {"id": "good.tool"},
                        "version": "1.0.0",
                        "relativeLocation": "good.tool-1.0.0",
                        "metadata": {"publisherId": "GUID-1"},
                    },
                    {"identifier": {"id": "evil.ext"}, "version": "2.0.0", "metadata": {}},
                ]
            )
        )
        self._point_at(ext_dir=ext_dir, state=state_db("extensionsEnablement/malicious", [{"id": "evil.ext"}]))

        items = {i.id: i for i in inventory.installed()}
        self.assertEqual(set(items), {"good.tool", "evil.ext"})
        self.assertEqual(items["good.tool"].publisher_id, "GUID-1")
        self.assertEqual(items["good.tool"].repo, "https://github.com/o/r")
        self.assertTrue(items["evil.ext"].malicious)  # the blocklist must win

    def test_disabled_extension_is_marked_not_enabled(self):
        ext_dir = Path(tempfile.mkdtemp())
        (ext_dir / "extensions.json").write_text(
            json.dumps([{"identifier": {"id": "some.ext"}, "version": "1.0.0", "metadata": {}}])
        )
        self._point_at(
            ext_dir=ext_dir, state=state_db("extensionsIdentifiers/disabled", [{"id": "some.ext", "uuid": "x"}])
        )
        (item,) = inventory.installed()
        self.assertFalse(item.enabled)

    def test_target_platform_read_from_metadata(self):
        # VS Code records "undefined" for platform-neutral installs and the
        # real platform (e.g. darwin-arm64) for platform-specific ones.
        ext_dir = Path(tempfile.mkdtemp())
        (ext_dir / "extensions.json").write_text(
            json.dumps(
                [
                    {
                        "identifier": {"id": "platform.ext"},
                        "version": "1.0.0",
                        "metadata": {"targetPlatform": "darwin-arm64"},
                    },
                    {
                        "identifier": {"id": "neutral.ext"},
                        "version": "1.0.0",
                        "metadata": {"targetPlatform": "undefined"},
                    },
                ]
            )
        )
        self._point_at(ext_dir=ext_dir, state="/nonexistent/state.vscdb")
        items = {i.id: i for i in inventory.installed()}
        self.assertEqual(items["platform.ext"].target_platform, "darwin-arm64")
        self.assertIsNone(items["neutral.ext"].target_platform)

    def test_multiple_targets_filter_by_id(self):
        ext_dir = Path(tempfile.mkdtemp())
        (ext_dir / "extensions.json").write_text(
            json.dumps([{"identifier": {"id": f"pub.ext{n}"}, "version": "1.0.0", "metadata": {}} for n in (1, 2, 3)])
        )
        self._point_at(ext_dir=ext_dir, state="/nonexistent/state.vscdb")
        items = inventory.installed(["Pub.Ext1", "pub.ext3", "no.match"])
        self.assertEqual({i.id for i in items}, {"pub.ext1", "pub.ext3"})


class LocateDirectory(unittest.TestCase):
    def test_platform_suffixed_directory_is_found(self):
        # `code --list-extensions` reports id@version only; platform-specific
        # installs live in a directory with the platform appended.
        ext_dir = Path(tempfile.mkdtemp())
        (ext_dir / "pub.ext-1.0.0-darwin-arm64").mkdir()
        original = inventory.EXTENSIONS_DIR
        inventory.EXTENSIONS_DIR = ext_dir
        self.addCleanup(setattr, inventory, "EXTENSIONS_DIR", original)
        directory, target_platform = inventory._locate_directory("pub.ext", "1.0.0")
        self.assertEqual(directory, ext_dir / "pub.ext-1.0.0-darwin-arm64")
        self.assertEqual(target_platform, "darwin-arm64")

    def test_exact_directory_has_no_platform(self):
        ext_dir = Path(tempfile.mkdtemp())
        (ext_dir / "pub.ext-1.0.0").mkdir()
        original = inventory.EXTENSIONS_DIR
        inventory.EXTENSIONS_DIR = ext_dir
        self.addCleanup(setattr, inventory, "EXTENSIONS_DIR", original)
        directory, target_platform = inventory._locate_directory("pub.ext", "1.0.0")
        self.assertEqual(directory, ext_dir / "pub.ext-1.0.0")
        self.assertIsNone(target_platform)


class BlocklistParsing(unittest.TestCase):
    def _use(self, path):
        original = inventory._STATE_DB
        inventory._STATE_DB = (path,)
        self.addCleanup(setattr, inventory, "_STATE_DB", original)

    def test_accepts_plain_string_entries(self):
        # Some VS Code versions store ids as bare strings, not {id: ...} objects.
        self._use(state_db("extensionsEnablement/malicious", ["evil.one", "evil.two"]))
        self.assertEqual(inventory._malicious_ids(), {"evil.one", "evil.two"})

    def test_missing_db_is_empty_not_an_error(self):
        self._use("/nonexistent/state.vscdb")
        self.assertEqual(inventory._malicious_ids(), set())


if __name__ == "__main__":
    unittest.main()
