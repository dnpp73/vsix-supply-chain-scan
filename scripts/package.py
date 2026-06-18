# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""VSIX handling: download, extract, hashing, and signature-manifest verification.

A signed VSIX ships a ``.signature.manifest`` listing the digest of every file
in the archive (plus a whole-package seal). Recomputing those digests from the
downloaded bytes and comparing proves the package was not altered after signing.
Full X.509 chain validation to the Microsoft / Open VSX roots is out of scope;
the PKCS#7/CMS signer name is extracted via ``openssl`` for information only.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path

import registry

_EXT_PREFIX = "extension/"
_HASH_RE = re.compile(r"[0-9a-fA-F]{64}")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": registry.USER_AGENT})  # noqa: S310
    with urllib.request.urlopen(req, timeout=registry.TIMEOUT) as resp:  # noqa: S310
        body = resp.read()
        if resp.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
    if body[:2] == b"\x1f\x8b" and body[:4] != b"PK\x03\x04":
        with contextlib.suppress(OSError):
            body = gzip.decompress(body)
    return body


def persist(data: bytes, dest_dir: str | Path) -> dict:
    """Save the VSIX and its extracted contents for later inspection. zipfile
    sanitizes member paths, so a malicious archive cannot escape ``dest_dir``."""
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    vsix_path = dest / "package.vsix"
    vsix_path.write_bytes(data)
    extracted: str | None = str(dest / "extracted")
    try:
        with zipfile.ZipFile(BytesIO(data)) as zf:
            zf.extractall(dest / "extracted")
    except (zipfile.BadZipFile, OSError):
        extracted = None
    return {"vsix": str(vsix_path), "extracted": extracted}


# --------------------------------------------------------------------------- #
# File trees (a uniform payload view over a VSIX or an installed directory)
# --------------------------------------------------------------------------- #
class VsixTree:
    """A downloaded VSIX. The ``extension/`` payload prefix is stripped so it
    lines up with an installed ``DirTree``."""

    def __init__(self, data: bytes):
        self._zip = zipfile.ZipFile(BytesIO(data))
        self._names = [n for n in self._zip.namelist() if not n.endswith("/")]

    def raw_names(self) -> list[str]:
        return list(self._names)

    def raw_digest(self, name: str, algo: str) -> bytes:
        try:
            hasher = hashlib.new(algo)
        except ValueError:
            hasher = hashlib.sha256()
        hasher.update(self._zip.read(name))
        return hasher.digest()

    def members(self) -> list[str]:
        return [n[len(_EXT_PREFIX) :] for n in self._names if n.startswith(_EXT_PREFIX)]

    def read(self, rel: str) -> bytes:
        return self._zip.read(_EXT_PREFIX + rel)

    def manifest(self) -> dict:
        try:
            return json.loads(self.read("package.json"))
        except (KeyError, json.JSONDecodeError):
            return {}


class DirTree:
    """An installed extension directory."""

    def __init__(self, root: str | Path):
        self.root = Path(root)

    def members(self) -> list[str]:
        return [p.relative_to(self.root).as_posix() for p in self.root.rglob("*") if p.is_file()]

    def read(self, rel: str) -> bytes:
        return (self.root / rel).read_bytes()

    def manifest(self) -> dict:
        try:
            return json.loads(self.read("package.json"))
        except (OSError, json.JSONDecodeError):
            return {}


def payload_hashes(tree: VsixTree | DirTree) -> dict[str, str]:
    out: dict[str, str] = {}
    for rel in tree.members():
        try:
            out[rel] = _sha256(tree.read(rel))
        except (OSError, KeyError):
            continue
    return out


# --------------------------------------------------------------------------- #
# Published checksum (Open VSX)
# --------------------------------------------------------------------------- #
def published_sha256_ok(data: bytes, sha256_url: str | None) -> bool | None:
    if not sha256_url:
        return None
    try:
        text = download(sha256_url).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None
    match = _HASH_RE.search(text)
    return match.group(0).lower() == _sha256(data) if match else None


# --------------------------------------------------------------------------- #
# Signature manifest verification
# --------------------------------------------------------------------------- #
@dataclass
class SigResult:
    has_signature: bool = False
    verified: bool | None = None
    checked: int = 0
    signer: str | None = None
    mismatches: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    note: str = ""


def _digest_value(obj) -> str | None:
    if isinstance(obj, str):
        return obj
    if not isinstance(obj, dict):
        return None
    candidate = obj.get("digest") or obj.get("digests") or obj.get("sha256") or obj.get("hash")
    if isinstance(candidate, dict):
        for algo in ("sha256", "sha384", "sha512"):
            if candidate.get(algo):
                return candidate[algo]
        return next((v for v in candidate.values() if isinstance(v, str)), None)
    return candidate if isinstance(candidate, str) else None


def _parse_manifest(blob: bytes) -> tuple[dict[str, str], str | None, str]:
    data = json.loads(blob.decode("utf-8"))
    algo = str(data.get("digestAlgorithm", "sha256")).lower().replace("-", "")
    entries_raw = data.get("entries")
    if entries_raw is None:
        entries_raw = data.get("files") or {}
    entries: dict[str, str] = {}
    if isinstance(entries_raw, dict):
        for path, obj in entries_raw.items():
            digest = _digest_value(obj)
            if digest:
                entries[path] = digest
    elif isinstance(entries_raw, list):
        for obj in entries_raw:
            if isinstance(obj, dict):
                path = obj.get("path") or obj.get("name")
                digest = _digest_value(obj)
                if path and digest:
                    entries[path] = digest
    return entries, _digest_value(data.get("package")), algo


def _digest_eq(expected: str, actual: bytes) -> bool:
    token = expected.strip()
    try:
        if bytes.fromhex(token) == actual:
            return True
    except ValueError:
        pass
    padded = token + "=" * (-len(token) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            if decoder(padded) == actual:
                return True
        except (ValueError, binascii.Error):
            continue
    return False


def _bytes_digest(data: bytes, algo: str) -> bytes:
    try:
        hasher = hashlib.new(algo)
    except ValueError:
        hasher = hashlib.sha256()
    hasher.update(data)
    return hasher.digest()


def _resolve_path(key: str, present: set[str]) -> str | None:
    if key in present:
        return key
    try:
        decoded = base64.b64decode(key, validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return decoded if decoded in present and decoded.isprintable() else None


_CA_CN = re.compile(r"\b(ca\d*|root|certification)\b|code signing", re.IGNORECASE)


def _signer(cns: list[str]) -> str | None:
    for cn in cns:
        if cn.strip() and not _CA_CN.search(cn):
            return cn.strip()
    return cns[0].strip() if cns else None


def inspect_p7s(p7s: bytes) -> str | None:
    """Best-effort signer CN via openssl (VSIX signatures are CMS SignedData)."""
    if shutil.which("openssl") is None:
        return None
    tmp = tempfile.NamedTemporaryFile(suffix=".p7s", delete=False)  # noqa: SIM115
    try:
        tmp.write(p7s)
        tmp.close()
        for args in (
            ["openssl", "cms", "-inform", "DER", "-in", tmp.name, "-cmsout", "-print"],
            ["openssl", "pkcs7", "-inform", "DER", "-in", tmp.name, "-print_certs", "-noout"],
        ):
            try:
                proc = subprocess.run(args, capture_output=True, text=True, timeout=15, check=False)  # noqa: S603
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0 and proc.stdout.strip():
                return _signer(re.findall(r"CN\s*=\s*([^,/\n]+)", proc.stdout))
        return None
    finally:
        os.unlink(tmp.name)


def verify_signature(vsix_bytes: bytes, sig_bytes: bytes | None) -> SigResult:
    result = SigResult(has_signature=bool(sig_bytes))
    if not sig_bytes:
        result.note = "no signature artifact"
        return result

    manifest = p7s = None
    if sig_bytes[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(BytesIO(sig_bytes)) as sz:
                for name in sz.namelist():
                    low = name.lower()
                    if low.endswith(".manifest"):
                        manifest = sz.read(name)
                    elif low.endswith((".p7s", ".sig")):
                        p7s = sz.read(name)
        except zipfile.BadZipFile as exc:
            result.note = f"signature zip unreadable: {exc}"
            return result
    else:
        p7s = sig_bytes

    if p7s:
        result.signer = inspect_p7s(p7s)
    if not manifest:
        result.note = "no signed manifest"
        return result

    try:
        entries, package_digest, algo = _parse_manifest(manifest)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        result.note = f"manifest parse failed: {exc}"
        return result

    tree = VsixTree(vsix_bytes)
    present = set(tree.raw_names())
    if package_digest:
        if _digest_eq(package_digest, _bytes_digest(vsix_bytes, algo)):
            result.checked += 1
        else:
            result.mismatches.append("<package>")
    for key, expected in entries.items():
        path = _resolve_path(key, present)
        if path is None:
            result.missing.append(key)
            continue
        if not _digest_eq(expected, tree.raw_digest(path, algo)):
            result.mismatches.append(path)
        result.checked += 1

    if result.checked == 0:
        result.note = "manifest had no comparable entries"
    else:
        result.verified = not result.mismatches and not result.missing
    return result
