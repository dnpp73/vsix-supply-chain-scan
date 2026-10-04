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
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, TypeVar

T = TypeVar("T")

USER_AGENT = "vsix-supply-chain-scan/1.2"
TIMEOUT = 30
RETRY_ATTEMPTS = 3
RETRY_BACKOFF = 0.5  # seconds; doubles per attempt up to RETRY_BACKOFF_CAP
RETRY_BACKOFF_CAP = 4.0
DOWNLOAD_CHUNK = 1 << 16
DOWNLOAD_ATTEMPT_CAP = 64
NOT_FOUND = "not found"
_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
_CONTENT_RANGE = re.compile(r"bytes\s+(\d+)-(\d+)/(\d+|\*)")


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

    @property
    def unreachable(self) -> bool:
        """The lookup failed (network, HTTP error), as opposed to the registry
        answering that it does not list the extension."""
        return self.error is not None and self.error != NOT_FOUND

    def channel_latest(self, allow_prerelease: bool, vscode_version: str | None = None) -> str | None:
        """Newest version installable on this machine: on the requested channel
        (stable installs skip pre-release builds) and engine-compatible with the
        running VS Code."""
        if not self.available:
            return None
        for version in self.versions:  # newest first
            if installable(
                version in self.prerelease_versions, self.engines.get(version), allow_prerelease, vscode_version
            ):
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


@dataclass
class OpenVsxVersion:
    """One published Open VSX version, read from its per-version endpoint."""

    version: str
    prerelease: bool = False
    engine: str | None = None  # engines.vscode
    assets: Assets = field(default_factory=Assets)
    error: str | None = None  # the lookup failed; absent builds leave it None


# --------------------------------------------------------------------------- #
# HTTP + version helpers
# --------------------------------------------------------------------------- #
class _KeepAliveHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection that sends no ``Connection`` header.

    urllib adds ``Connection: close`` to every request, so the server closes
    the connection right after the response. Some paths (proxies in
    particular) then drop the tail of the response, which surfaces as an
    ``IncompleteRead``. Without the header the request uses HTTP/1.1
    persistent connections: the response is delimited by Content-Length or
    chunked framing, and the client closes the connection once it is read."""

    def request(self, method, url, body=None, headers=None, *, encode_chunked=False):
        headers = {key: value for key, value in (headers or {}).items() if key.lower() != "connection"}
        super().request(method, url, body, headers, encode_chunked=encode_chunked)


class _KeepAliveHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_KeepAliveHTTPSConnection, req, context=self._context)


# urllib's opener (environment proxies, redirects, TLS) with keep-alive HTTPS.
_OPENER = urllib.request.build_opener(_KeepAliveHTTPSHandler())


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


def _backoff(attempt: int) -> float:
    return min(RETRY_BACKOFF * (2**attempt), RETRY_BACKOFF_CAP)


def _unwrap_gzip(body: bytes, content_encoding: str | None) -> bytes:
    """The body decompressed whether the server signalled
    ``Content-Encoding: gzip`` or sent a raw gzip stream."""
    if content_encoding == "gzip":
        body = gzip.decompress(body)
    if body[:2] == b"\x1f\x8b" and body[:4] != b"PK\x03\x04":
        with contextlib.suppress(OSError):
            body = gzip.decompress(body)
    return body


def _retrying(attempt_once: Callable[[], T]) -> T:
    """Run one HTTP exchange, retrying transient failures (timeouts, dropped
    connections, a response cut off mid-stream) with capped exponential
    backoff; the last failure, or the first permanent one, is raised."""
    for attempt in range(RETRY_ATTEMPTS):
        try:
            return attempt_once()
        except Exception as exc:  # noqa: BLE001
            if attempt + 1 >= RETRY_ATTEMPTS or not _is_retryable(exc):
                raise
            time.sleep(_backoff(attempt))
    raise AssertionError("RETRY_ATTEMPTS must be positive")


def request(url, *, data=None, headers=None, method=None) -> bytes:
    """HTTP transport for registry and GitHub API calls. Requests gzip --
    large Marketplace responses are otherwise sent uncompressed -- and retries
    transient failures."""
    hdrs = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if headers:
        hdrs.update(headers)

    def attempt_once() -> bytes:
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)  # noqa: S310
        with _OPENER.open(req, timeout=TIMEOUT) as resp:
            return _unwrap_gzip(resp.read(), resp.headers.get("Content-Encoding"))

    return _retrying(attempt_once)


class RangeError(Exception):
    """A server answered a Range request with something other than the
    requested part of the resource."""


@dataclass
class ByteRange:
    data: bytes
    start: int  # offset of data[0] within the resource
    total: int  # size of the whole resource
    url: str  # the URL that answered, after redirects


def fetch_range(url, first: int, last: int) -> ByteRange:
    """Bytes ``first`` through ``last`` (inclusive, clipped to the resource's
    end) of a resource. A server that ignores Range raises RangeError instead
    of sending the whole resource. Retries transient failures. Suffix ranges
    (``bytes=-N``) are not offered: GitHub's release asset host answers them
    with 501."""
    spec = f"bytes={first}-{last}"
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity", "Range": spec}

    def attempt_once() -> ByteRange:
        req = urllib.request.Request(url, headers=headers)  # noqa: S310
        with _OPENER.open(req, timeout=TIMEOUT) as resp:
            if resp.status != 206:
                raise RangeError(f"HTTP {resp.status} to Range {spec}")
            content_range = resp.headers.get("Content-Range") or ""
            match = _CONTENT_RANGE.match(content_range)
            if not match or match.group(3) == "*" or int(match.group(1)) != first:
                raise RangeError(f"Content-Range {content_range!r} does not answer Range {spec}")
            start, end, total = int(match.group(1)), int(match.group(2)), int(match.group(3))
            data = resp.read()
            if len(data) != end - start + 1:
                raise ConnectionError(f"range closed at {len(data)} of {end - start + 1} bytes")
            return ByteRange(data=data, start=start, total=total, url=resp.geturl())

    return _retrying(attempt_once)


def _download_into(url, received: bytearray, total: int | None) -> tuple[int | None, str | None]:
    """One GET appending to ``received``, resuming with a Range request when
    bytes are already held. Returns the total size (when the server states it)
    and the content encoding. A full response -- the first request, or a server
    that ignored Range -- replaces whatever was held."""
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if received:
        headers["Range"] = f"bytes={len(received)}-"
    req = urllib.request.Request(url, headers=headers)  # noqa: S310
    with _OPENER.open(req, timeout=TIMEOUT) as resp:
        if resp.status == 206:
            content_range = _CONTENT_RANGE.match(resp.headers.get("Content-Range") or "")
            if not content_range or int(content_range.group(1)) != len(received):
                received.clear()
                raise ConnectionError(f"misaligned partial response: {resp.headers.get('Content-Range')}")
            if content_range.group(3) != "*":
                total = int(content_range.group(3))
        else:
            received.clear()
            length = resp.headers.get("Content-Length") or ""
            total = int(length) if length.isdigit() else None
        while chunk := resp.read(DOWNLOAD_CHUNK):
            received.extend(chunk)
        return total, resp.headers.get("Content-Encoding")


def download(url) -> bytes:
    """Fetch a package asset (VSIX, signature, checksum). A transfer cut off
    mid-stream resumes from the received offset with an HTTP Range request
    rather than starting over, so a large package completes on an unstable
    network; the Marketplace CDN, Open VSX, and GitHub release hosts all
    answer Range with 206. Gives up after RETRY_ATTEMPTS consecutive attempts
    that add no bytes, or DOWNLOAD_ATTEMPT_CAP in all."""
    received = bytearray()
    total: int | None = None
    stalled = 0
    last_exc: Exception = RuntimeError("no request attempted")
    for _ in range(DOWNLOAD_ATTEMPT_CAP):
        before = len(received)
        try:
            total, encoding = _download_into(url, received, total)
            # a non-chunked response that closes early returns short, without raising
            if total is None or len(received) >= total:
                return _unwrap_gzip(bytes(received), encoding)
            last_exc = ConnectionError(f"connection closed at {len(received)} of {total} bytes")
        except http.client.IncompleteRead as exc:
            received.extend(exc.partial)
            last_exc = exc
        except Exception as exc:  # noqa: BLE001
            if not _is_retryable(exc):
                raise
            last_exc = exc
        stalled = 0 if len(received) > before else stalled + 1
        if stalled >= RETRY_ATTEMPTS:
            break
        time.sleep(_backoff(stalled))
    raise ConnectionError(
        f"download incomplete at {len(received)} of {total if total is not None else 'unknown'} bytes "
        f"({describe_error(last_exc)})"
    ) from last_exc


def _get_json(url, headers=None) -> Any:
    return json.loads(request(url, headers=headers).decode("utf-8"))


def describe_error(exc: Exception) -> str:
    """A short, report-ready description of a failed request. A 404 is
    ``NOT_FOUND`` (absent, not a failure); an exhausted GitHub API quota names
    its reset time so the reader knows when a re-run can succeed."""
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code == 404:
            return NOT_FOUND
        if exc.code in (403, 429) and (exc.headers or {}).get("X-RateLimit-Remaining") == "0":
            reset = (exc.headers or {}).get("X-RateLimit-Reset") or ""
            when = time.strftime("%H:%M UTC", time.gmtime(int(reset))) if reset.isdigit() else "unknown"
            return f"GitHub API rate limit exhausted (resets {when})"
        return f"HTTP {exc.code}"
    return f"{type(exc).__name__}: {exc}"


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


def _fits_platform(build_platform, target_platform: str | None) -> bool:
    """Whether a build for ``build_platform`` is what VS Code installs on
    ``target_platform``: a build for exactly that platform, or a
    platform-neutral one. Another platform's build would report false
    differences against the installed copy."""
    build = normalize_target_platform(build_platform)
    return build is None or build == target_platform


def _match_platform_entry(entries: list[dict], target_platform: str | None) -> dict | None:
    """Pick the version entry built for ``target_platform``. Platform-specific
    extensions publish one entry per platform under the same version number;
    prefer the installed platform's, then a platform-neutral entry. None when
    only other platforms' builds are listed."""
    fitting = [entry for entry in entries if _fits_platform(entry.get("targetPlatform"), target_platform)]
    exact = [entry for entry in fitting if normalize_target_platform(entry.get("targetPlatform")) is not None]
    return (exact or fitting or [None])[0]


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


def installable(prerelease: bool, engine: str | None, allow_prerelease: bool, vscode_version: str | None) -> bool:
    """Whether VS Code would install this build: on the requested channel
    (stable installs skip pre-release builds) and engine-compatible."""
    return (allow_prerelease or not prerelease) and engine_ok(vscode_version, engine)


# --------------------------------------------------------------------------- #
# Open VSX
# --------------------------------------------------------------------------- #
OPENVSX_API = "https://open-vsx.org/api"
OPENVSX_CHANNEL_LOOKUPS = 10  # per-version lookups spent finding the channel's latest build
_VERSION_KEY = re.compile(r"^\d")


def openvsx_versions(all_versions) -> list[str]:
    """Version numbers from Open VSX ``allVersions``, newest first. The map also
    carries alias keys (``latest``, ``pre-release``) that are not versions."""
    return [key for key in (all_versions or {}) if _VERSION_KEY.match(key)]


def openvsx_metadata(ext_id: str) -> ExtMeta:
    """Extension-level metadata. Its ``latest`` is the newest version on any
    channel (it can be a pre-release), and ``versions`` holds only the newest
    100 (``allVersions`` is capped), so absence from it does not mean a version
    is unpublished; per-version data comes from ``openvsx_version``."""
    meta = ExtMeta(source="openvsx")
    namespace, name = split_id(ext_id)
    try:
        data = _get_json(f"{OPENVSX_API}/{namespace}/{name}")
    except Exception as exc:  # noqa: BLE001
        meta.error = describe_error(exc)
        return meta
    meta.available = True
    meta.latest = data.get("version")
    meta.publisher_id = data.get("namespace")
    meta.verified = data.get("verified")
    meta.versions = openvsx_versions(data.get("allVersions"))
    repo = data.get("repository")
    meta.repository = repo.get("url") if isinstance(repo, dict) else repo
    meta.raw = data
    return meta


def _openvsx_version_urls(namespace: str, name: str, version: str | None, target_platform: str | None) -> list[str]:
    """Candidate metadata URLs, most specific first: the platform-qualified
    endpoint (``/{target}/{version}``) before the plain one, which returns an
    arbitrary platform's build for platform-specific extensions (and the
    platform-neutral build otherwise)."""
    base = f"{OPENVSX_API}/{namespace}/{name}"
    urls = []
    if version and target_platform:
        urls.append(f"{base}/{target_platform}/{version}")
    urls.append(f"{base}/{version}" if version else base)
    return urls


def openvsx_version_from(data: dict, version: str, target_platform: str | None) -> OpenVsxVersion:
    """An ``OpenVsxVersion`` from a per-version endpoint response. A build for
    another platform than ``target_platform`` carries no assets, so it is
    never audited against the installed copy."""
    files = data.get("files") or {}
    fits = _fits_platform(data.get("targetPlatform"), target_platform)
    return OpenVsxVersion(
        version=data.get("version") or version,
        prerelease=bool(data.get("preRelease")),
        engine=(data.get("engines") or {}).get("vscode"),
        assets=(
            Assets(vsix=files.get("download"), signature=files.get("signature"), sha256=files.get("sha256"))
            if fits
            else Assets()
        ),
    )


def openvsx_version(ext_id: str, version: str, target_platform: str | None = None) -> OpenVsxVersion:
    """One version's build for the installed platform, else its
    platform-neutral build. A missing platform build 404s and falls through to
    the plain endpoint, whose answer is used only when it is platform-neutral;
    any other failure is reported rather than falling back."""
    namespace, name = split_id(ext_id)
    for url in _openvsx_version_urls(namespace, name, version, target_platform):
        try:
            data = _get_json(url)
        except Exception as exc:  # noqa: BLE001
            error = describe_error(exc)
            if error == NOT_FOUND:
                continue
            return OpenVsxVersion(version=version, error=error)
        found = openvsx_version_from(data, version, target_platform)
        if found.assets.vsix:
            return found
    return OpenVsxVersion(version=version)


def first_installable(
    candidates: Iterable[OpenVsxVersion], allow_prerelease: bool, vscode_version: str | None
) -> OpenVsxVersion | None:
    """The first candidate VS Code would install, or the first failed lookup
    (so the caller reports it instead of silently skipping a version)."""
    for candidate in candidates:
        if candidate.error:
            return candidate
        if candidate.assets.vsix and installable(
            candidate.prerelease, candidate.engine, allow_prerelease, vscode_version
        ):
            return candidate
    return None


def openvsx_channel_latest(
    ext_id: str,
    meta: ExtMeta,
    allow_prerelease: bool,
    vscode_version: str | None = None,
    target_platform: str | None = None,
) -> OpenVsxVersion | None:
    """Open VSX's own newest build on the installed channel, looked up lazily
    newest first (usually one to three requests)."""
    lookups = (openvsx_version(ext_id, version, target_platform) for version in meta.versions[:OPENVSX_CHANNEL_LOOKUPS])
    return first_installable(lookups, allow_prerelease, vscode_version)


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
        meta.error = describe_error(exc)
        return meta
    extensions = (data.get("results") or [{}])[0].get("extensions") or []
    if not extensions:
        meta.error = NOT_FOUND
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
    """The package for exactly ``version``, preferring the installed platform's
    build. An unlisted version yields no assets: another version's package
    would make every comparison against the installed copy meaningless."""
    versions = meta.raw.get("versions") or []
    same_version = [v for v in versions if v.get("version") == version]
    entry = _match_platform_entry(same_version, target_platform)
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


GITHUB_API = "https://api.github.com"
_GITHUB_HEADERS = {"Accept": "application/vnd.github+json"}


@dataclass
class GithubMatch:
    """What GitHub holds for one version: a release, a bare tag, or nothing."""

    release: dict | None = None
    tag: str | None = None
    sha: str | None = None  # the tag ref's object (a commit, or an annotated tag object)
    error: str | None = None  # the lookup failed before it could decide


def _tag_names(version: str) -> tuple[str, str]:
    return f"v{version}", version


def match_release(releases, version: str | None) -> dict | None:
    """The release tagged ``version`` or ``v{version}`` in a releases listing."""
    if not version or not isinstance(releases, list):
        return None
    wanted = set(_tag_names(version))
    return next((r for r in releases if (r.get("tag_name") or "").strip() in wanted), None)


def match_tag(refs, version: str | None) -> tuple[str, str | None] | None:
    """``(tag, sha)`` for ``version`` or ``v{version}`` in a ``matching-refs``
    listing (``[{"ref": "refs/tags/v1.0.0", "object": {"sha": ...}}, ...]``)."""
    if not version or not isinstance(refs, list):
        return None
    wanted = {f"refs/tags/{tag}": tag for tag in _tag_names(version)}
    for ref in refs:
        tag = wanted.get(ref.get("ref") if isinstance(ref, dict) else None)
        if tag:
            return tag, (ref.get("object") or {}).get("sha")
    return None


# How release asset names spell each part of a VS Code target platform
# (``darwin-arm64`` appears as darwin-arm64, osx-arm64, macOS-arm64, ...).
_OS_ALIASES = {
    "darwin": frozenset({"darwin", "osx", "mac", "macos"}),
    "win32": frozenset({"win32", "windows", "win"}),
    "linux": frozenset({"linux"}),
    "alpine": frozenset({"alpine"}),
    "web": frozenset({"web"}),
}
_ARCH_ALIASES = {
    "x64": frozenset({"x64", "amd64", "x86_64"}),
    "arm64": frozenset({"arm64", "aarch64"}),
    "armhf": frozenset({"armhf", "arm32", "armv7"}),
}
_ASSET_NAME_SEPARATOR = re.compile(r"[^a-z0-9_]+")


def _platform_fit(asset_name: str, target_platform: str | None) -> int:
    """How well an asset name's words fit the target platform, higher is
    better: its OS and architecture (3), its OS alone (2), its OS with another
    architecture (1), no OS (0, the best fit for a platform-neutral target),
    another OS (-1)."""
    words = set(_ASSET_NAME_SEPARATOR.split(asset_name.lower()))
    named_os = {name for name, aliases in _OS_ALIASES.items() if words & aliases}
    if target_platform is None:
        return -1 if named_os else 0
    target_os, _, target_arch = target_platform.partition("-")
    if named_os - {target_os}:
        return -1
    if target_os not in named_os:
        return 0
    named_arch = {name for name, aliases in _ARCH_ALIASES.items() if words & aliases}
    if not named_arch:
        return 2
    return 3 if target_arch in named_arch else 1


def release_vsix_assets(release: dict, ext_name: str, target_platform: str | None) -> list[dict]:
    """The release's ``.vsix`` assets in the order to read their identities:
    names containing the extension's name first, then by how well the name
    fits the installed platform. The order only saves requests; which asset
    is the extension's build is decided by the package manifest."""
    assets = [a for a in (release.get("assets") or []) if (a.get("name") or "").lower().endswith(".vsix")]
    wanted = ext_name.lower()
    return sorted(
        assets,
        key=lambda a: (wanted not in a["name"].lower(), -_platform_fit(a["name"], target_platform)),
    )


def find_github_release(owner: str, name: str, version: str | None) -> GithubMatch:
    """Find ``version`` on GitHub at the lowest API cost: the first releases
    page (one request, the common case), then every tag (one request, no
    paging), then the release for a found tag, which may sit past the first
    page or not exist (a repository that tags without publishing releases)."""
    api = f"{GITHUB_API}/repos/{owner}/{name}"
    try:
        release = match_release(_get_json(f"{api}/releases?per_page=30", headers=_GITHUB_HEADERS), version)
        if release:
            return GithubMatch(release=release, tag=release.get("tag_name"))
        found = match_tag(_get_json(f"{api}/git/matching-refs/tags/", headers=_GITHUB_HEADERS), version)
    except Exception as exc:  # noqa: BLE001
        return GithubMatch(error=describe_error(exc))
    if not found:
        return GithubMatch()
    tag, sha = found
    try:
        release = _get_json(f"{api}/releases/tags/{urllib.parse.quote(tag)}", headers=_GITHUB_HEADERS)
    except Exception as exc:  # noqa: BLE001
        error = describe_error(exc)
        return GithubMatch(tag=tag, sha=sha, error=None if error == NOT_FOUND else error)
    return GithubMatch(release=release if isinstance(release, dict) else None, tag=tag, sha=sha)
