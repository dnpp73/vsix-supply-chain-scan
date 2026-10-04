"""Signature-manifest verification over real signed packages.

A signed VSIX ships a manifest listing the digest of every file. The security
property that matters: recomputing the digests catches a package altered after
signing. So each test builds a real VSIX, a real manifest of its real digests,
then either verifies it intact or tampers a byte and confirms the mismatch is
caught -- across the three manifest shapes seen in the wild (plain base64 digest,
Marketplace base64-encoded paths, hex). No mocks, no network.
"""

import base64
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import package  # noqa: E402

from tests.helpers import marketplace_signature, signature_archive, zip_bytes  # noqa: E402

VSIX_FILES = {
    "extension/package.json": b'{"name":"x"}',
    "extension/out/main.js": b"console.log(1);\n",
    "[Content_Types].xml": b"<Types/>",
}


def manifest_base64(files):
    digests = {
        n: {"digest": {"sha256": base64.b64encode(hashlib.sha256(d).digest()).decode()}} for n, d in files.items()
    }
    return signature_archive(json.dumps({"entries": digests}).encode())


def manifest_hex(files):
    return signature_archive(
        json.dumps({"files": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}}).encode()
    )


class IntactPackageVerifies(unittest.TestCase):
    def test_base64_digest_manifest(self):
        result = package.verify_signature(zip_bytes(VSIX_FILES), manifest_base64(VSIX_FILES))
        self.assertIs(result.verified, True)

    def test_hex_manifest(self):
        result = package.verify_signature(zip_bytes(VSIX_FILES), manifest_hex(VSIX_FILES))
        self.assertIs(result.verified, True)

    def test_marketplace_manifest_seals_whole_package(self):
        data = zip_bytes(VSIX_FILES)
        result = package.verify_signature(data, marketplace_signature(data))
        self.assertIs(result.verified, True)


class MarketplaceKeysMatchStoredNameBytes(unittest.TestCase):
    """Marketplace manifest keys are the base64 of each entry's stored name
    bytes. Names a text check would reject still name real entries, such as
    the U+202F NARROW NO-BREAK SPACE in macOS screenshot names (pgsql ships
    one); reporting them missing turns an intact package into a CRITICAL."""

    FILES = dict(VSIX_FILES, **{"extension/images/Screenshot 2025-02-03 at 10.15.42 AM.png": b"\x89PNG\r\n"})

    def test_entry_with_non_printable_name_verifies(self):
        data = zip_bytes(self.FILES)
        result = package.verify_signature(data, marketplace_signature(data))
        self.assertIs(result.verified, True)

    def test_entry_absent_from_archive_is_missing(self):
        result = package.verify_signature(zip_bytes(VSIX_FILES), marketplace_signature(zip_bytes(self.FILES)))
        self.assertIs(result.verified, False)
        self.assertEqual(len(result.missing), 1)


class TamperingIsCaught(unittest.TestCase):
    def test_altered_file_does_not_match(self):
        tampered = dict(VSIX_FILES, **{"extension/out/main.js": b"steal()\n"})
        result = package.verify_signature(zip_bytes(tampered), manifest_base64(VSIX_FILES))
        self.assertIs(result.verified, False)
        self.assertIn("extension/out/main.js", result.mismatches)

    def test_removed_file_does_not_match(self):
        signed = dict(VSIX_FILES, **{"extension/extra.js": b"x"})
        result = package.verify_signature(zip_bytes(VSIX_FILES), manifest_base64(signed))
        self.assertIs(result.verified, False)
        self.assertIn("extension/extra.js", result.missing)

    def test_no_signature_artifact(self):
        result = package.verify_signature(zip_bytes(VSIX_FILES), None)
        self.assertFalse(result.has_signature)
        self.assertIsNone(result.verified)


if __name__ == "__main__":
    unittest.main()
