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
import errno
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from xml.parsers import expat

import registry

# VS Code installs every archive entry whose name matches ^extension (no
# trailing slash) with that prefix removed, so ``extension.vsixmanifest`` lands
# as ``.vsixmanifest`` (src/vs/base/node/zip.ts, extract with sourcePath 'extension').
_PAYLOAD_PREFIX = "extension"
_ROOT_MANIFEST = "package.json"
# Added to the root package.json by VS Code at install time (extensionsScannerService.updateManifestMetadata).
_INSTALL_METADATA = "__metadata"
_HASH_RE = re.compile(r"[0-9a-fA-F]{64}")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    """Fetch a VSIX, signature, or checksum asset through the resumable
    transport in ``registry``."""
    return registry.download(url)


def persist(data: bytes, dest_dir: str | Path) -> dict:
    """Save the VSIX and its extracted contents for later inspection. zipfile
    sanitizes member paths, so a malicious archive cannot escape ``dest_dir``."""
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    vsix_path = dest / "package.vsix"
    vsix_path.write_bytes(data)
    extracted: str | None = str(dest / "extracted")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            zf.extractall(dest / "extracted")
    except (zipfile.BadZipFile, OSError):
        extracted = None
    return {"vsix": str(vsix_path), "extracted": extracted}


# --------------------------------------------------------------------------- #
# File trees (a uniform payload view over a VSIX or an installed directory)
# --------------------------------------------------------------------------- #
def installed_path(entry: str) -> str | None:
    """Where VS Code places an archive entry inside the extension directory, or
    None when it does not install it (outside the payload prefix, a directory,
    or a path escaping the directory, which makes VS Code reject the install)."""
    if not entry.startswith(_PAYLOAD_PREFIX) or entry.endswith("/"):
        return None
    rel = posixpath.normpath(entry[len(_PAYLOAD_PREFIX) :].lstrip("/"))
    if rel in ("", ".") or rel == ".." or rel.startswith("../"):
        return None
    return rel


def _name_bytes(info: zipfile.ZipInfo) -> bytes:
    """An entry's name as the archive stores it. zipfile decodes it as UTF-8
    when the entry sets the language-encoding flag (bit 11) and as cp437
    otherwise; ``orig_filename`` is that decoding before path normalization."""
    return info.orig_filename.encode("utf-8" if info.flag_bits & 0x800 else "cp437")


class VsixTree:
    """A downloaded VSIX, viewed as the files VS Code would install from it, so
    it lines up with an installed ``DirTree``."""

    def __init__(self, data: bytes):
        self._zip = zipfile.ZipFile(io.BytesIO(data))
        entries = [info for info in self._zip.infolist() if not info.is_dir()]
        self._names = [info.filename for info in entries]
        self._by_name_bytes = {_name_bytes(info): info.filename for info in entries}
        self._payload: dict[str, str] = {}
        for name in self._names:  # a later entry overwrites an earlier one on disk
            rel = installed_path(name)
            if rel is not None:
                self._payload[rel] = name

    def raw_names(self) -> list[str]:
        return list(self._names)

    def entry_by_name_bytes(self, name: bytes) -> str | None:
        """The entry whose name is stored in the archive as exactly ``name``."""
        return self._by_name_bytes.get(name)

    def raw_digest(self, name: str, algo: str) -> bytes:
        try:
            hasher = hashlib.new(algo)
        except ValueError:
            hasher = hashlib.sha256()
        hasher.update(self._zip.read(name))
        return hasher.digest()

    def members(self) -> list[str]:
        return list(self._payload)

    def read(self, rel: str) -> bytes:
        return self._zip.read(self._payload[rel])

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


def _comparable(rel: str, data: bytes) -> bytes:
    """The bytes a payload comparison should see. VS Code rewrites the root
    package.json at install time (re-serialized, plus ``__metadata``), so it is
    compared as canonical JSON without that key; everything else byte for byte."""
    if rel != _ROOT_MANIFEST:
        return data
    try:
        manifest = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return data
    if isinstance(manifest, dict):
        manifest.pop(_INSTALL_METADATA, None)
    return json.dumps(manifest, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def payload_hashes(tree: VsixTree | DirTree) -> dict[str, str]:
    out: dict[str, str] = {}
    for rel in tree.members():
        try:
            out[rel] = _sha256(_comparable(rel, tree.read(rel)))
        except (OSError, KeyError):
            continue
    return out


@dataclass
class PayloadDiff:
    """How ``new`` differs from ``base``, over every file of either payload."""

    added: list[str] = field(default_factory=list)  # only in new
    modified: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)  # only in base

    def __bool__(self) -> bool:
        return bool(self.added or self.modified or self.removed)

    @property
    def changed(self) -> list[str]:
        """Files present in ``new`` that ``base`` lacks or holds differently."""
        return sorted(self.added + self.modified)


def diff_payloads(new: VsixTree | DirTree, base: VsixTree | DirTree) -> PayloadDiff:
    new_hashes, base_hashes = payload_hashes(new), payload_hashes(base)
    return PayloadDiff(
        added=sorted(set(new_hashes) - set(base_hashes)),
        modified=sorted(p for p, h in new_hashes.items() if p in base_hashes and base_hashes[p] != h),
        removed=sorted(set(base_hashes) - set(new_hashes)),
    )


# --------------------------------------------------------------------------- #
# Package identity (extension.vsixmanifest)
# --------------------------------------------------------------------------- #
_VSIX_MANIFEST = "extension.vsixmanifest"
_VSIX_MANIFEST_LIMIT = 1 << 20  # real manifests are a few KB
# zipfile looks for the end-of-central-directory record in the last 64 KiB + 22 bytes.
_REMOTE_TAIL = (1 << 16) + 22
_REMOTE_BLOCK = 1 << 16


@dataclass(frozen=True)
class VsixIdentity:
    """The ``<Identity>`` of a package's ``extension.vsixmanifest``: which
    extension, version, and platform build the package holds."""

    publisher: str
    name: str
    version: str
    target_platform: str | None = None

    @property
    def id(self) -> str:
        return f"{self.publisher}.{self.name}"

    def is_build_of(self, ext_id: str, version: str | None, target_platform: str | None) -> bool:
        """Whether this is the given extension's build of ``version`` for
        ``target_platform`` (None: platform-neutral). Extension IDs compare
        case-insensitively, as VS Code compares them."""
        return (
            self.id.lower() == ext_id.lower()
            and self.version == version
            and self.target_platform == registry.normalize_target_platform(target_platform)
        )

    def __str__(self) -> str:
        platform = f" ({self.target_platform})" if self.target_platform else ""
        return f"{self.id}@{self.version}{platform}"


class IdentityError(Exception):
    """The file holds no readable extension identity."""


class RemoteReadError(Exception):
    """Reading a remote file failed (network or HTTP). Not an OSError on
    purpose: zipfile turns an OSError raised while it locates the central
    directory into BadZipFile, which would disguise the failure as a bad file."""


def parse_identity(manifest: bytes) -> VsixIdentity:
    """The ``<Identity>`` element of an ``extension.vsixmanifest``. Parsed with
    expat directly so that a document type declaration, which carries entity
    expansion attacks and never appears in a real manifest, is refused."""
    identities: list[dict[str, str]] = []

    def start_element(tag: str, attributes: dict[str, str]) -> None:
        if tag.rpartition(" ")[2] == "Identity":
            identities.append(attributes)

    def refuse_doctype(*_args) -> None:
        raise IdentityError(f"{_VSIX_MANIFEST} declares a document type")

    parser = expat.ParserCreate(namespace_separator=" ")
    parser.StartElementHandler = start_element
    parser.StartDoctypeDeclHandler = refuse_doctype
    try:
        parser.Parse(manifest, True)
    except expat.ExpatError as exc:
        raise IdentityError(f"{_VSIX_MANIFEST} is not well-formed XML ({exc})") from exc
    if not identities:
        raise IdentityError(f"{_VSIX_MANIFEST} has no <Identity>")
    identity = identities[0]
    publisher, name, version = identity.get("Publisher"), identity.get("Id"), identity.get("Version")
    if not (publisher and name and version):
        raise IdentityError(f"{_VSIX_MANIFEST} <Identity> lacks Publisher, Id, or Version")
    return VsixIdentity(publisher, name, version, registry.normalize_target_platform(identity.get("TargetPlatform")))


def identity_of(file) -> VsixIdentity:
    """The identity of the VSIX in a seekable binary file, reading only the
    archive's central directory and its manifest entry."""
    try:
        with zipfile.ZipFile(file) as zf:
            info = zf.getinfo(_VSIX_MANIFEST)
            if max(info.file_size, info.compress_size) > _VSIX_MANIFEST_LIMIT:
                raise IdentityError(f"{_VSIX_MANIFEST} is implausibly large ({info.file_size} bytes)")
            manifest = zf.read(info)
    except KeyError as exc:
        raise IdentityError(f"no {_VSIX_MANIFEST}") from exc
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError) as exc:
        raise IdentityError(f"not a readable zip archive ({exc})") from exc
    return parse_identity(manifest)


class _RemoteFile(io.RawIOBase):
    """A read-only, seekable view of a remote file that fetches only the byte
    ranges read from it, at least _REMOTE_BLOCK at a time, so zipfile can read
    one entry of a large archive without downloading the archive."""

    def __init__(self, url: str):
        super().__init__()
        # The head states the total size and usually holds the manifest, the
        # first entry vsce writes; the tail holds the end-of-central-directory
        # record zipfile reads first.
        head = self._fetch(url, 0, _REMOTE_BLOCK - 1)
        # Later ranges go to the URL that answered, skipping redirects (a
        # GitHub release asset redirects to a short-lived signed URL).
        self._url = head.url
        self._size = head.total
        self._spans: list[tuple[int, bytes]] = [(head.start, head.data)]
        self._position = 0
        tail_start = max(self._size - _REMOTE_TAIL, 0)
        if self._cached(tail_start, self._size - tail_start) is None:
            tail = self._fetch(self._url, tail_start, self._size - 1)
            self._spans.append((tail.start, tail.data))

    @staticmethod
    def _fetch(url: str, first: int, last: int) -> registry.ByteRange:
        try:
            return registry.fetch_range(url, first, last)
        except Exception as exc:  # noqa: BLE001
            raise RemoteReadError(registry.describe_error(exc)) from exc

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        if base + offset < 0:
            raise OSError(errno.EINVAL, "negative seek position")
        self._position = base + offset
        return self._position

    def readinto(self, buffer) -> int:
        size = min(len(buffer), self._size - self._position)
        if size <= 0:
            return 0
        data = self._cached(self._position, size)
        if data is None:
            last = min(self._position + max(size, _REMOTE_BLOCK), self._size) - 1
            span = self._fetch(self._url, self._position, last)
            self._spans.append((span.start, span.data))
            data = span.data[:size]
        buffer[:size] = data
        self._position += size
        return size

    def _cached(self, start: int, size: int) -> bytes | None:
        for span_start, data in self._spans:
            if span_start <= start and start + size <= span_start + len(data):
                return data[start - span_start : start - span_start + size]
        return None


def remote_identity(url: str) -> VsixIdentity:
    """The identity of the VSIX at ``url``, read with HTTP Range requests
    (a few requests, whatever the package size). Raises RemoteReadError
    when the reads fail and IdentityError when the file is not a readable VSIX."""
    return identity_of(_RemoteFile(url))


# --------------------------------------------------------------------------- #
# Published checksum (Open VSX)
# --------------------------------------------------------------------------- #
def published_sha256_ok(data: bytes, published: str) -> bool | None:
    """Whether ``data`` matches a published ``.sha256`` file's digest; None when
    the file holds no digest."""
    match = _HASH_RE.search(published)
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


def _resolve_path(key: str, present: set[str], tree: VsixTree) -> str | None:
    """The archive entry a manifest key names: the entry name itself, or the
    base64 of the name's stored bytes (the Marketplace format). Matching the
    bytes avoids decoding them, so any name the archive holds resolves."""
    if key in present:
        return key
    try:
        name = base64.b64decode(key, validate=True)
    except ValueError:
        return None
    return tree.entry_by_name_bytes(name)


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
            with zipfile.ZipFile(io.BytesIO(sig_bytes)) as sz:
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
        path = _resolve_path(key, present, tree)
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
