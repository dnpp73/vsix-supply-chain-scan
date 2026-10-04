"""Reading the installed extensions off disk, the way VS Code stores them.

Built from real files: a real ``extensions.json`` and a real SQLite global-state
DB in the exact shapes VS Code writes, passed to ``inventory.installed`` as the
locations to read. The security-critical property is the blocklist merge -- a
malicious-flagged extension must be surfaced, never hidden.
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


class InstalledFromDisk(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ext_dir = self.root / "extensions"
        self.ext_dir.mkdir()

    def extensions_json(self, entries):
        (self.ext_dir / "extensions.json").write_text(json.dumps(entries))

    def state_db(self, key, value):
        """A real state.vscdb with one ItemTable row, as VS Code keeps it."""
        path = self.root / "state.vscdb"
        con = sqlite3.connect(path)
        con.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)")
        con.execute("INSERT INTO ItemTable VALUES (?, ?)", (key, json.dumps(value)))
        con.commit()
        con.close()
        return (str(path),)

    def test_parses_extensions_json_and_merges_blocklist(self):
        (self.ext_dir / "good.tool-1.0.0").mkdir()
        (self.ext_dir / "good.tool-1.0.0" / "package.json").write_text(
            json.dumps({"repository": {"url": "https://github.com/o/r"}})
        )
        self.extensions_json(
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
        state = self.state_db("extensionsEnablement/malicious", [{"id": "evil.ext"}])
        items = {i.id: i for i in inventory.installed(extensions_dir=self.ext_dir, state_dbs=state)}
        self.assertEqual(set(items), {"good.tool", "evil.ext"})
        self.assertEqual(items["good.tool"].publisher_id, "GUID-1")
        self.assertEqual(items["good.tool"].repo, "https://github.com/o/r")
        self.assertTrue(items["evil.ext"].malicious)  # the blocklist must win

    def test_blocklist_of_plain_string_ids(self):
        # Some VS Code versions store ids as bare strings, not {id: ...} objects.
        self.extensions_json([{"identifier": {"id": "evil.one"}, "version": "1.0.0", "metadata": {}}])
        state = self.state_db("extensionsEnablement/malicious", ["evil.one", "evil.two"])
        (item,) = inventory.installed(extensions_dir=self.ext_dir, state_dbs=state)
        self.assertTrue(item.malicious)

    def test_disabled_extension_is_marked_not_enabled(self):
        self.extensions_json([{"identifier": {"id": "some.ext"}, "version": "1.0.0", "metadata": {}}])
        state = self.state_db("extensionsIdentifiers/disabled", [{"id": "some.ext", "uuid": "x"}])
        (item,) = inventory.installed(extensions_dir=self.ext_dir, state_dbs=state)
        self.assertFalse(item.enabled)

    def test_target_platform_read_from_metadata(self):
        # VS Code records "undefined" for platform-neutral installs and the
        # real platform (e.g. darwin-arm64) for platform-specific ones.
        self.extensions_json(
            [
                {
                    "identifier": {"id": "platform.ext"},
                    "version": "1.0.0",
                    "metadata": {"targetPlatform": "darwin-arm64"},
                },
                {"identifier": {"id": "neutral.ext"}, "version": "1.0.0", "metadata": {"targetPlatform": "undefined"}},
            ]
        )
        items = {i.id: i for i in inventory.installed(extensions_dir=self.ext_dir, state_dbs=())}
        self.assertEqual(items["platform.ext"].target_platform, "darwin-arm64")
        self.assertIsNone(items["neutral.ext"].target_platform)

    def test_targets_filter_by_id_ignoring_case(self):
        self.extensions_json(
            [{"identifier": {"id": f"pub.ext{n}"}, "version": "1.0.0", "metadata": {}} for n in (1, 2, 3)]
        )
        items = inventory.installed(["Pub.Ext1", "pub.ext3", "no.match"], extensions_dir=self.ext_dir, state_dbs=())
        self.assertEqual({i.id for i in items}, {"pub.ext1", "pub.ext3"})


if __name__ == "__main__":
    unittest.main()
