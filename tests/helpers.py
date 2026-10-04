"""Builders shared by the tests: real VSIX archives, the signature archives
registries serve for them, and extension directories written the way VS Code
installs them."""

import base64
import hashlib
import io
import json
import os
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import package  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
VSIX_MANIFEST = b'<?xml version="1.0"?><PackageManifest Version="2.0.0"/>'
# A run this long of invisible code points is how GlassWorm-style payloads hide.
HIDDEN_PAYLOAD = "\U000e0101" * 12


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def vsix_bytes(payload: dict[str, bytes], manifest: dict | None = None) -> bytes:
    """A VSIX as registries serve it: the payload under ``extension/``, plus
    the package manifest and content types at the archive root."""
    entries = {f"extension/{rel}": data for rel, data in payload.items()}
    if manifest is not None:
        entries["extension/package.json"] = json.dumps(manifest, indent=2).encode()
    entries["extension.vsixmanifest"] = VSIX_MANIFEST
    entries["[Content_Types].xml"] = b"<Types/>"
    return zip_bytes(entries)


def vsix(payload: dict[str, bytes], manifest: dict | None = None) -> package.VsixTree:
    return package.VsixTree(vsix_bytes(payload, manifest))


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def signature_archive(manifest: bytes) -> bytes:
    """A ``.signature`` archive: the signed manifest plus a (token) PKCS#7."""
    return zip_bytes({".signature.manifest": manifest, ".signature.p7s": b"\x30\x82\x00\x00"})


def marketplace_signature(signed_vsix: bytes) -> bytes:
    """The ``.signature`` archive the Marketplace serves for ``signed_vsix``:
    entries keyed by the base64 of each name's bytes, with their SHA-256 and
    the whole-package seal."""
    with zipfile.ZipFile(io.BytesIO(signed_vsix)) as zf:
        entries = {
            base64.b64encode(info.filename.encode()).decode(): {"digests": {"sha256": _sha256_b64(zf.read(info))}}
            for info in zf.infolist()
        }
    manifest = {"package": {"digests": {"sha256": _sha256_b64(signed_vsix)}}, "entries": entries}
    return signature_archive(json.dumps(manifest).encode())


def install(root: Path, tree: package.VsixTree) -> package.DirTree:
    """Write ``tree`` to ``root`` the way VS Code installs it: every payload
    file, with package.json re-serialized (tab indent) plus ``__metadata``."""
    for rel in tree.members():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        data = tree.read(rel)
        if rel == "package.json":
            manifest = json.loads(data)
            manifest["__metadata"] = {"installedTimestamp": 1790000000000, "targetPlatform": "undefined", "size": 42}
            data = json.dumps(manifest, indent="\t").encode()
        target.write_bytes(data)
    return package.DirTree(root)
