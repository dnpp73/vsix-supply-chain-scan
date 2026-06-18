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
import io
import json
import os
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import audit  # noqa: E402
import package  # noqa: E402
from models import CRITICAL, WARN  # noqa: E402

VSIX_FILES = {
    "extension/package.json": b'{"name":"x"}',
    "extension/out/main.js": b"console.log(1);\n",
    "[Content_Types].xml": b"<Types/>",
}


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _b64(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def manifest_base64(files):
    return json.dumps({"entries": {n: {"digest": {"sha256": _b64(d)}} for n, d in files.items()}}).encode()


def manifest_marketplace(files, vsix_bytes):
    entries = {base64.b64encode(n.encode()).decode(): {"digests": {"sha256": _b64(d)}} for n, d in files.items()}
    return json.dumps({"package": {"digests": {"sha256": _b64(vsix_bytes)}}, "entries": entries}).encode()


def manifest_hex(files):
    return json.dumps({"files": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}}).encode()


def signature(manifest_bytes):
    """The .signature artifact: a zip of the manifest plus a (token) PKCS#7."""
    return zip_bytes({".signature.manifest": manifest_bytes, ".signature.p7s": b"\x30\x82\x00\x00"})


class IntactPackageVerifies(unittest.TestCase):
    def test_base64_digest_manifest(self):
        result = package.verify_signature(zip_bytes(VSIX_FILES), signature(manifest_base64(VSIX_FILES)))
        self.assertIs(result.verified, True)
        self.assertEqual(result.checked, len(VSIX_FILES))

    def test_hex_manifest(self):
        result = package.verify_signature(zip_bytes(VSIX_FILES), signature(manifest_hex(VSIX_FILES)))
        self.assertIs(result.verified, True)

    def test_marketplace_manifest_seals_whole_package(self):
        data = zip_bytes(VSIX_FILES)
        result = package.verify_signature(data, signature(manifest_marketplace(VSIX_FILES, data)))
        self.assertIs(result.verified, True)
        self.assertEqual(result.checked, len(VSIX_FILES) + 1)  # +1 for the <package> seal


class TamperingIsCaught(unittest.TestCase):
    def test_altered_file_does_not_match(self):
        manifest = signature(manifest_base64(VSIX_FILES))
        tampered = dict(VSIX_FILES, **{"extension/out/main.js": b"steal()\n"})
        result = package.verify_signature(zip_bytes(tampered), manifest)
        self.assertIs(result.verified, False)
        self.assertIn("extension/out/main.js", result.mismatches)

    def test_removed_file_does_not_match(self):
        signed = dict(VSIX_FILES, **{"extension/extra.js": b"x"})
        result = package.verify_signature(zip_bytes(VSIX_FILES), signature(manifest_base64(signed)))
        self.assertIs(result.verified, False)
        self.assertIn("extension/extra.js", result.missing)

    def test_no_signature_artifact(self):
        result = package.verify_signature(zip_bytes(VSIX_FILES), None)
        self.assertFalse(result.has_signature)
        self.assertIsNone(result.verified)


class VsixTreeAlignsWithInstalledDir(unittest.TestCase):
    """The payload prefix is stripped so a VSIX lines up with an installed dir;
    every diff and content scan depends on this."""

    def test_strips_extension_prefix_and_drops_metadata(self):
        tree = package.VsixTree(zip_bytes(VSIX_FILES))
        self.assertIn("out/main.js", tree.members())
        self.assertNotIn("[Content_Types].xml", tree.members())
        self.assertEqual(tree.manifest(), {"name": "x"})


class SignatureSeverityContract(unittest.TestCase):
    """The verify result must reach the user at the right severity: a tampered
    package is CRITICAL, an unsigned one is a warning."""

    def test_mismatch_is_critical(self):
        result = package.SigResult(has_signature=True, verified=False, mismatches=["out/main.js"])
        self.assertEqual(audit._sig_findings(result, "marketplace")[0].severity, CRITICAL)

    def test_unsigned_is_warn(self):
        self.assertEqual(audit._sig_findings(package.SigResult(has_signature=False), "openvsx")[0].severity, WARN)


if __name__ == "__main__":
    unittest.main()
