# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Marketplace, Open VSX, and GitHub adapters (standard library only).

Network failures are recorded in ``ExtMeta.error`` rather than raised, so the
audit degrades gracefully.
"""

from __future__ import annotations

import contextlib
import gzip
import http.client
import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

USER_AGENT = "vsix-supply-chain-scan/1.1"
TIMEOUT = 30
RETRY_ATTEMPTS = 3
RETRY_BACKOFF = 0.5  # seconds; exponential (waits 0.5s then 1.0s between attempts)
_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


@dataclass
class ExtMeta:
    source: str
    available: bool = False
    latest: str | None = None
    publisher_id: str | None = None
    verified: bool | None = None
    repository: str | None = None
    versions: list[str] = field(default_factory=list)
    prerelease_versions: set[str] = field(default_factory=set)
    engines: dict[str, str] = field(default_factory=dict)  # version -> engines.vscode
    raw: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def channel_latest(self, allow_prerelease: bool, vscode_version: str | None = None) -> str | None:
        """Newest version installable on this machine: on the requested channel
        (stable installs skip pre-release builds) and engine-compatible with the
        running VS Code."""
        if not self.available:
            return None
        for version in self.versions:  # newest first
            if not allow_prerelease and version in self.prerelease_versions:
                continue
            if not engine_ok(vscode_version, self.engines.get(version)):
                continue
            return version
        return None

    def summary(self) -> dict:
        return {
            "available": self.available,
            "latest": self.latest,
            "verified": self.verified,
            "publisher_id": self.publisher_id,
            "error": self.error,
        }


@dataclass
class Assets:
    vsix: str | None = None
    signature: str | None = None
    sha256: str | None = None


# --------------------------------------------------------------------------- #
# HTTP + version helpers
# --------------------------------------------------------------------------- #
def _is_retryable(exc: Exception) -> bool:
    """Transient failures worth another attempt: truncated reads, timeouts,
    dropped connections, and the handful of retryable HTTP status codes.
    Permanent failures (404, 403, a malformed request) are not retried."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in _RETRYABLE_STATUS
    return isinstance(
        exc,
        (http.client.IncompleteRead, http.client.HTTPException, urllib.error.URLError, ConnectionError, TimeoutError),
    )


def request(url, *, data=None, headers=None, method=None) -> bytes:
    """HTTP transport shared by every registry and VSIX fetch. Requests gzip --
    large Marketplace responses are otherwise sent uncompressed and get truncated
    mid-stream (an ``IncompleteRead``) -- and retries transient failures with
    exponential backoff. The body is returned decompressed whether the server
    signalled ``Content-Encoding: gzip`` or sent a raw gzip stream."""
    hdrs = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if headers:
        hdrs.update(headers)
    last_exc: Exception = RuntimeError("no request attempted")
    for attempt in range(RETRY_ATTEMPTS):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:  # noqa: S310
                body = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip":
                    body = gzip.decompress(body)
            if body[:2] == b"\x1f\x8b" and body[:4] != b"PK\x03\x04":
                with contextlib.suppress(OSError):
                    body = gzip.decompress(body)
            return body
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            if attempt + 1 >= RETRY_ATTEMPTS or not _is_retryable(exc):
                raise
            time.sleep(RETRY_BACKOFF * (2**attempt))
    raise last_exc


def _get_json(url, headers=None) -> Any:
    return json.loads(request(url, headers=headers).decode("utf-8"))


def _http_error(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return "not found" if exc.code == 404 else f"HTTP {exc.code}"
    return str(exc)


def split_id(ext_id: str) -> tuple[str, str]:
    publisher, _, name = ext_id.partition(".")
    return publisher, name


# Placeholder values registries and VS Code use for platform-neutral builds.
_NO_PLATFORM = frozenset({"", "undefined", "universal", "unknown", "none", "null"})


def normalize_target_platform(value) -> str | None:
    """Collapse the placeholder ``targetPlatform`` values ("undefined",
    "universal", ...) to None so only real platform qualifiers such as
    ``darwin-arm64`` survive."""
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    return None if value in _NO_PLATFORM else value


def _match_platform_entry(entries: list[dict], target_platform: str | None) -> dict | None:
    """Pick the version entry built for ``target_platform``. Platform-specific
    extensions publish one entry per platform under the same version number;
    prefer the installed platform's, then a platform-neutral entry, then the
    first."""
    if not entries:
        return None
    if target_platform:
        for entry in entries:
            if normalize_target_platform(entry.get("targetPlatform")) == target_platform:
                return entry
    for entry in entries:
        if normalize_target_platform(entry.get("targetPlatform")) is None:
            return entry
    return entries[0]


def _vkey(version: str) -> tuple:
    version = version or ""
    core = re.split(r"[-+]", version, maxsplit=1)[0]
    release = tuple(int(n) for n in re.findall(r"\d+", core))
    suffix = version[len(core) :]
    if not suffix:  # a release outranks any pre-release of the same core
        return (release, 1, ())
    tokens = tuple((1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"[0-9A-Za-z]+", suffix))
    return (release, 0, tokens)


def is_newer(latest: str | None, installed: str | None) -> bool:
    if not latest or not installed:
        return False
    try:
        return _vkey(latest) > _vkey(installed)
    except TypeError:
        return latest != installed


def engine_ok(vscode_version: str | None, engine: str | None) -> bool:
    """Whether the installed VS Code satisfies an extension's ``engines.vscode``
    minimum. Unknowns are treated as compatible (never over-exclude)."""
    if not vscode_version or not engine or engine.strip() in ("", "*"):
        return True
    match = re.search(r"\d+\.\d+\.\d+", engine)
    if not match:
        return True
    return not is_newer(match.group(0), vscode_version)


# --------------------------------------------------------------------------- #
# Open VSX
# --------------------------------------------------------------------------- #
OPENVSX_API = "https://open-vsx.org/api"


def openvsx_metadata(ext_id: str) -> ExtMeta:
    meta = ExtMeta(source="openvsx")
    namespace, name = split_id(ext_id)
    try:
        data = _get_json(f"{OPENVSX_API}/{namespace}/{name}")
    except Exception as exc:  # noqa: BLE001
        meta.error = _http_error(exc)
        return meta
    meta.available = True
    meta.latest = data.get("version")
    meta.publisher_id = data.get("namespace")
    meta.verified = data.get("verified")
    meta.versions = list((data.get("allVersions") or {}).keys())
    repo = data.get("repository")
    meta.repository = repo.get("url") if isinstance(repo, dict) else repo
    meta.raw = data
    return meta


def _openvsx_version_urls(namespace: str, name: str, version: str | None, target_platform: str | None) -> list[str]:
    """Candidate metadata URLs, most specific first: the platform-qualified
    endpoint (``/{target}/{version}``) before the plain one, which returns an
    arbitrary platform's build for platform-specific extensions."""
    base = f"{OPENVSX_API}/{namespace}/{name}"
    urls = []
    if version and target_platform:
        urls.append(f"{base}/{target_platform}/{version}")
    urls.append(f"{base}/{version}" if version else base)
    return urls


def openvsx_assets(ext_id: str, version: str | None, target_platform: str | None = None) -> Assets:
    namespace, name = split_id(ext_id)
    for url in _openvsx_version_urls(namespace, name, version, target_platform):
        try:
            files = (_get_json(url).get("files")) or {}
        except Exception:  # noqa: BLE001, S112  # a missing platform build 404s; fall through to the next URL
            continue
        if files.get("download"):
            return Assets(
                vsix=files.get("download"),
                signature=files.get("signature"),
                sha256=files.get("sha256"),
            )
    return Assets()


# --------------------------------------------------------------------------- #
# Visual Studio Marketplace
# --------------------------------------------------------------------------- #
MARKETPLACE_QUERY = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
_MARKETPLACE_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json;api-version=7.2-preview.1",
}
_FLAGS = 0x1 | 0x2 | 0x10 | 0x80 | 0x100  # versions, files, version-props, asset-uri, statistics
_ASSET_VSIX = "Microsoft.VisualStudio.Services.VSIXPackage"
_ASSET_SIGNATURE = "Microsoft.VisualStudio.Services.VsixSignature"
_PRERELEASE_PROP = "Microsoft.VisualStudio.Code.PreRelease"
_ENGINE_PROP = "Microsoft.VisualStudio.Code.Engine"
_REPO_PROPS = (
    "Microsoft.VisualStudio.Services.Links.Source",
    "Microsoft.VisualStudio.Services.Links.GitHub",
    "Microsoft.VisualStudio.Services.Links.Repository",
)


def _props(version_entry: dict) -> dict:
    return {p.get("key"): p.get("value") for p in (version_entry.get("properties") or [])}


def marketplace_metadata(ext_id: str) -> ExtMeta:
    meta = ExtMeta(source="marketplace")
    body = json.dumps(
        {
            "filters": [
                {
                    "criteria": [
                        {"filterType": 7, "value": ext_id},
                        {"filterType": 8, "value": "Microsoft.VisualStudio.Code"},
                    ],
                    "pageNumber": 1,
                    "pageSize": 1,
                    "sortBy": 0,
                    "sortOrder": 0,
                }
            ],
            "assetTypes": [],
            "flags": _FLAGS,
        }
    ).encode("utf-8")
    try:
        data = json.loads(
            request(MARKETPLACE_QUERY, data=body, headers=_MARKETPLACE_HEADERS, method="POST").decode("utf-8")
        )
    except Exception as exc:  # noqa: BLE001
        meta.error = _http_error(exc)
        return meta
    extensions = (data.get("results") or [{}])[0].get("extensions") or []
    if not extensions:
        meta.error = "not found"
        return meta
    ext = extensions[0]
    publisher = ext.get("publisher") or {}
    meta.available = True
    meta.publisher_id = publisher.get("publisherId")
    meta.verified = "verified" in (publisher.get("flags") or "")
    versions = ext.get("versions") or []
    meta.versions = [v.get("version") for v in versions if v.get("version")]
    for v in versions:
        ver = v.get("version")
        props = _props(v)
        if str(props.get(_PRERELEASE_PROP, "")).lower() == "true":
            meta.prerelease_versions.add(ver)
        engine = props.get(_ENGINE_PROP)
        if ver and engine:
            meta.engines[ver] = engine
    if versions:
        meta.latest = versions[0].get("version")
        latest_props = _props(versions[0])
        meta.repository = next((latest_props[k] for k in _REPO_PROPS if latest_props.get(k)), None)
    meta.raw = ext
    return meta


def marketplace_assets(meta: ExtMeta, version: str | None, target_platform: str | None = None) -> Assets:
    versions = meta.raw.get("versions") or []
    same_version = [v for v in versions if v.get("version") == version]
    entry = _match_platform_entry(same_version or versions[:1], target_platform)
    if not entry:
        return Assets()
    by_type = {f.get("assetType"): f.get("source") for f in (entry.get("files") or [])}
    base = entry.get("assetUri") or entry.get("fallbackAssetUri")
    return Assets(
        vsix=by_type.get(_ASSET_VSIX) or (f"{base}/{_ASSET_VSIX}" if base else None),
        signature=by_type.get(_ASSET_SIGNATURE) or (f"{base}/{_ASSET_SIGNATURE}" if base else None),
    )


# --------------------------------------------------------------------------- #
# GitHub releases
# --------------------------------------------------------------------------- #
_GITHUB_RE = re.compile(r"github\.com[:/]+([^/]+)/([^/#?]+?)(?:\.git)?/?$")


def parse_github_repo(repo_url) -> tuple[str, str] | None:
    if isinstance(repo_url, dict):
        repo_url = repo_url.get("url")
    if not repo_url:
        return None
    match = _GITHUB_RE.search(repo_url.strip())
    return (match.group(1), match.group(2)) if match else None


def github_releases(repo_url) -> list[dict] | None:
    parsed = parse_github_repo(repo_url)
    if not parsed:
        return None
    owner, name = parsed
    try:
        data = _get_json(
            f"https://api.github.com/repos/{owner}/{name}/releases?per_page=30",
            headers={"Accept": "application/vnd.github+json"},
        )
    except Exception:  # noqa: BLE001
        return None
    return data if isinstance(data, list) else None
