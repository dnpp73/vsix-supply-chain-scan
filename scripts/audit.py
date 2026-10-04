# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Per-extension audit: build the triage dossier a downstream agent investigates.

An audit has two layers. ``gather`` does all of the network I/O and records
what the registries and GitHub returned as ``Evidence``; ``judge`` turns the
evidence into a ``Result`` without touching the network. Both decide what to
look at with the same plan, so what was fetched and what is judged agree.
"""

from __future__ import annotations

import concurrent.futures
import posixpath
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import checks
import models
import package
import registry
from inventory import Installed
from models import CRITICAL, INFO, WARN, Finding, Result

_LABELS = {"marketplace": "Marketplace", "openvsx": "Open VSX", "github": "GitHub"}


def _safe(ext_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", ext_id)


def _label(source: str) -> str:
    return _LABELS.get(source, source)


def _norm_repo(url: str | None) -> str | None:
    if not url:
        return None
    text = re.sub(r"^(https?://|git@)", "", re.sub(r"\.git$", "", re.sub(r"^git\+", "", url.strip().lower())))
    return text.replace("github.com:", "github.com/").rstrip("/") or None


def _web_hints(ext_id: str, version: str | None) -> list[str]:
    """Prompt the agent to bring in current, external information."""
    target = f"{ext_id}@{version}" if version else ext_id
    return [
        f"Web-search whether {target} has reported issues (malware, compromise, "
        "supply-chain advisories) -- static checks cannot see external reports.",
        "Web-search the latest VS Code / Open VSX supply-chain attack techniques "
        "before judging; methods evolve (invisible-Unicode payloads, malicious "
        "postinstall, release swaps, stolen publisher tokens).",
    ]


# --------------------------------------------------------------------------- #
# Evidence: what the network returned for one audit
# --------------------------------------------------------------------------- #
@dataclass
class Download:
    """A package as fetched: the VSIX and the files that vouch for it. Each
    ``*_error`` says why its part is missing: ``registry.NOT_FOUND`` when the
    source publishes no such file, otherwise the failure."""

    vsix: bytes | None = None
    error: str | None = None
    signature: bytes | None = None
    signature_error: str | None = registry.NOT_FOUND
    sha256: bytes | None = None
    sha256_error: str | None = registry.NOT_FOUND
    saved: dict | None = None  # where the VSIX and its extracted payload were saved


@dataclass
class OpenVsxLookup:
    """The Open VSX builds looked up for one audit."""

    requested: registry.OpenVsxVersion  # the candidate version, or the version only Open VSX lists
    fallback: registry.OpenVsxVersion | None = None  # Open VSX's own newest build on the installed channel
    package: Download | None = None  # the audited build

    @property
    def target(self) -> registry.OpenVsxVersion | None:
        """The lookup that decides what is audited: the requested version when
        Open VSX answered for it (a build or an error), else the fallback."""
        if self.requested.error or self.requested.assets.vsix:
            return self.requested
        return self.fallback

    @property
    def audited(self) -> registry.OpenVsxVersion | None:
        """The build to audit, or None when there is none or its lookup failed."""
        target = self.target
        return target if target is not None and not target.error and target.assets.vsix else None


@dataclass
class ReleaseBuild:
    """What reading the identities of a release's ``.vsix`` assets found."""

    vsix_assets: int = 0
    url: str | None = None  # the asset that is the installed extension's build
    name: str | None = None
    others: list[str] = field(default_factory=list)  # what the other assets hold
    unread: list[str] = field(default_factory=list)  # assets whose identity could not be read
    not_probed: int = 0  # assets past GITHUB_ASSET_PROBES


@dataclass
class GithubLookup:
    """What GitHub holds for the audited version."""

    repo: str  # owner/name
    match: registry.GithubMatch
    build: ReleaseBuild | None = None  # the identities read from the release's .vsix assets
    package: Download | None = None  # the release VSIX that is the extension's build


@dataclass
class Evidence:
    """Everything one audit fetched. Packages and lookups are present only for
    a deep audit; ``github`` is None when there is no GitHub repository."""

    marketplace: registry.ExtMeta
    openvsx: registry.ExtMeta
    marketplace_package: Download | None = None
    openvsx_lookup: OpenVsxLookup | None = None
    github: GithubLookup | None = None


# --------------------------------------------------------------------------- #
# Plan: what an audit looks at (shared by gather and judge)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _Plan:
    latest: str | None
    update: bool | None  # None: the Marketplace lookup failed, so the update status is unknown
    openvsx_ahead: bool
    deep: bool
    candidate: str  # the version audited: the update, else the installed version


def _update_status(inst: Installed, mkt, vscode_version) -> tuple[str | None, bool | None]:
    """``(latest, update)`` for the update VS Code would offer, which comes from
    the Marketplace only. A failed lookup leaves the update status unknown
    (None) instead of reporting "no update"."""
    if mkt.unreachable:
        return None, None
    latest = mkt.channel_latest(inst.prerelease, vscode_version)
    return latest, registry.is_newer(latest, inst.version)


def _openvsx_ahead(mkt, ovsx) -> bool:
    """Open VSX publishes a version the Marketplace does not list and that is
    newer than anything it does: the shape of a stolen publisher token pushing
    a release to one registry only."""
    if not (mkt.available and ovsx.available and ovsx.latest):
        return False
    return ovsx.latest not in mkt.versions and registry.is_newer(ovsx.latest, mkt.latest)


def _plan(inst: Installed, mkt, ovsx, vscode_version, always_deep: bool) -> _Plan:
    latest, update = _update_status(inst, mkt, vscode_version)
    openvsx_ahead = _openvsx_ahead(mkt, ovsx)
    return _Plan(
        latest=latest,
        update=update,
        openvsx_ahead=openvsx_ahead,
        deep=always_deep or bool(update) or inst.malicious or openvsx_ahead,
        candidate=latest if update else inst.version,
    )


# --------------------------------------------------------------------------- #
# Gather: all network I/O of an audit
# --------------------------------------------------------------------------- #
def _fetch(url: str) -> tuple[bytes | None, str | None]:
    """Download an asset: ``(data, None)``, ``(None, NOT_FOUND)`` when the
    asset is absent, or ``(None, error)`` when the download failed."""
    try:
        return package.download(url), None
    except Exception as exc:  # noqa: BLE001
        return None, registry.describe_error(exc)


def _download(assets: registry.Assets, save_to: Path | None) -> Download:
    """Fetch a package with its signature and checksum, and save a readable one
    under ``save_to`` for the agent to inspect."""
    data, error = _fetch(assets.vsix)
    download = Download(vsix=data, error=error)
    if data is None or _open_vsix(data) is None:
        return download
    if assets.signature:
        download.signature, download.signature_error = _fetch(assets.signature)
    if assets.sha256:
        download.sha256, download.sha256_error = _fetch(assets.sha256)
    if save_to is not None:
        download.saved = package.persist(data, save_to)
    return download


GITHUB_ASSET_PROBES = 16  # release .vsix assets whose identity is read, at most


def _find_release_build(release: dict, ext_id: str, version, target_platform) -> ReleaseBuild:
    """The release asset that is ``ext_id``'s build of ``version`` for the
    installed platform, decided by each package's own manifest. Asset names
    only set the reading order: a repository can publish several extensions
    (microsoft/vscode-cpptools releases hold cpptools, not the extension pack
    of the same version) and names spell platforms many ways."""
    assets = registry.release_vsix_assets(release, registry.split_id(ext_id)[1], target_platform)
    build = ReleaseBuild(vsix_assets=len(assets), not_probed=max(len(assets) - GITHUB_ASSET_PROBES, 0))
    for asset in assets[:GITHUB_ASSET_PROBES]:
        url = asset.get("browser_download_url")
        if not url:
            continue
        try:
            identity = package.remote_identity(url)
        except package.RemoteReadError as exc:
            build.unread.append(f"{asset['name']}: {exc}")
            continue
        except package.IdentityError as exc:
            build.others.append(f"{asset['name']} ({exc})")
            continue
        if identity.is_build_of(ext_id, version, target_platform):
            build.url, build.name = url, asset["name"]
            return build
        build.others.append(str(identity))
    return build


def gather(inst: Installed, *, vscode_version=None, always_deep=False, work_dir=None) -> Evidence:
    """Fetch what the audit of ``inst`` needs: registry metadata and, for a
    deep audit, the packages, the Open VSX lookups, and the GitHub release.
    Downloaded packages are saved under ``work_dir``."""
    mkt = registry.marketplace_metadata(inst.id)
    ovsx = registry.openvsx_metadata(inst.id)
    evidence = Evidence(marketplace=mkt, openvsx=ovsx)
    plan = _plan(inst, mkt, ovsx, vscode_version, always_deep)
    if not plan.deep:
        return evidence
    ext_work = (work_dir / _safe(inst.id)) if work_dir else None

    def save_to(source: str) -> Path | None:
        return ext_work / source if ext_work is not None else None

    if mkt.available and plan.candidate in mkt.versions:
        assets = registry.marketplace_assets(mkt, plan.candidate, inst.target_platform)
        if assets.vsix:
            evidence.marketplace_package = _download(assets, save_to("marketplace"))
    if ovsx.available:
        # ``ovsx.versions`` holds only the newest 100, so the version is looked up directly.
        version = ovsx.latest if plan.openvsx_ahead else plan.candidate
        lookup = OpenVsxLookup(requested=registry.openvsx_version(inst.id, version, inst.target_platform))
        requested = lookup.requested
        if not plan.openvsx_ahead and not requested.error and not requested.assets.vsix:
            lookup.fallback = registry.openvsx_channel_latest(
                inst.id, ovsx, inst.prerelease, vscode_version, inst.target_platform
            )
        if lookup.audited is not None:
            lookup.package = _download(lookup.audited.assets, save_to("openvsx"))
        evidence.openvsx_lookup = lookup
    parsed = registry.parse_github_repo(mkt.repository or ovsx.repository or inst.repo)
    if parsed:
        owner, name = parsed
        match = registry.find_github_release(owner, name, plan.candidate)
        github = GithubLookup(repo=f"{owner}/{name}", match=match)
        if match.release is not None and not match.error:
            github.build = _find_release_build(match.release, inst.id, plan.candidate, inst.target_platform)
            if github.build.url and _registry_trees(evidence, plan).primary is not None:
                github.package = _download(registry.Assets(vsix=github.build.url), save_to("github"))
        evidence.github = github
    return evidence


# --------------------------------------------------------------------------- #
# Judge: the result from the evidence, without network access
# --------------------------------------------------------------------------- #
def _fetch_failed(source: str, what: str, error: str | None) -> tuple[Finding, str]:
    label = _label(source)
    return (
        Finding("fetch_failed", WARN, f"{label} {what} download failed", detail=error or "", source=source),
        f"{label} {what} download failed ({error}); re-run the scan for this extension, or fetch it manually to inspect.",
    )


def _open_vsix(data: bytes) -> package.VsixTree | None:
    try:
        return package.VsixTree(data)
    except zipfile.BadZipFile:
        return None


def _update_findings(inst: Installed, mkt) -> tuple[list[Finding], list[str]]:
    if not mkt.unreachable:
        return [], []
    return (
        [
            Finding(
                "fetch_failed",
                WARN,
                "Marketplace metadata unavailable; update status unknown",
                detail=mkt.error,
                source="marketplace",
            )
        ],
        [f"Marketplace lookup failed ({mkt.error}); re-run the scan with `{inst.id}` to retry."],
    )


def _provenance(inst: Installed, mkt, ovsx, latest, update, openvsx_ahead) -> list[Finding]:
    findings: list[Finding] = []
    if inst.publisher_id and mkt.available and mkt.publisher_id and inst.publisher_id != mkt.publisher_id:
        findings.append(
            Finding(
                "publisher_changed",
                WARN,
                "publisher identity changed since install",
                detail=f"installed {inst.publisher_id} != Marketplace {mkt.publisher_id}; "
                "legitimate transfer or takeover -- investigate",
                source="marketplace",
            )
        )
    if mkt.error == registry.NOT_FOUND and not ovsx.available:
        unreachable = f"; Open VSX lookup failed ({ovsx.error})" if ovsx.unreachable else ""
        findings.append(
            Finding(
                "removed_from_registry",
                WARN,
                "not listed on Marketplace or Open VSX" if not unreachable else "not listed on Marketplace",
                detail="delisted (often after a malware report) or never published -- verify" + unreachable,
                source="marketplace",
            )
        )
    if openvsx_ahead:
        findings.append(
            Finding(
                "openvsx_only_version",
                WARN,
                f"Open VSX publishes {ovsx.latest}, which Marketplace does not list",
                detail=f"Marketplace latest is {mkt.latest}; a release pushed to one registry only is how "
                "stolen publisher tokens were abused -- audit the Open VSX package",
                source="openvsx",
            )
        )
    inst_repo, reg_repo = _norm_repo(inst.repo), _norm_repo(mkt.repository or ovsx.repository)
    if inst_repo and reg_repo and inst_repo != reg_repo:
        findings.append(
            Finding(
                "repository_changed",
                WARN,
                "repository URL differs from the installed version",
                detail=f"installed {inst_repo} -> registry {reg_repo}",
                source="marketplace",
            )
        )
    if update:
        findings.append(
            Finding("update_available", INFO, f"update available {inst.version} -> {latest}", source="marketplace")
        )
    return findings


# --------------------------------------------------------------------------- #
# Integrity per downloaded package
# --------------------------------------------------------------------------- #
def _sig_findings(result: package.SigResult, source: str) -> list[Finding]:
    label = _label(source)
    if not result.has_signature:
        return [Finding("unsigned", WARN, f"{label}: no signature published", source=source)]
    if result.verified is True:
        return [
            Finding(
                "signature_ok",
                INFO,
                f"{label}: signature manifest verified ({result.checked} files)",
                detail=f"signer: {result.signer or 'n/a'}",
                source=source,
            )
        ]
    if result.verified is False:
        return [
            Finding(
                "integrity_mismatch",
                CRITICAL,
                f"{label}: signed manifest does NOT match the package",
                detail=f"mismatched={result.mismatches[:5]} missing={result.missing[:5]}",
                source=source,
            )
        ]
    return [
        Finding(
            "signature_unverified",
            INFO,
            f"{label}: signature present, digests not checkable",
            detail=result.note,
            source=source,
        )
    ]


def _signature_findings(data: bytes, signature: bytes | None, error: str | None, source: str):
    """``(findings, hints)`` for a package's signature. A signature that could
    not be downloaded is a fetch failure, not an unsigned package."""
    if error and error != registry.NOT_FOUND:
        finding, hint = _fetch_failed(source, "signature", error)
        return [finding], [hint]
    return _sig_findings(package.verify_signature(data, signature), source), []


def _checksum_findings(data: bytes, published: bytes | None, error: str | None, source: str):
    label = _label(source)
    if published is None:
        if error == registry.NOT_FOUND:
            return [], []
        finding, hint = _fetch_failed(source, "checksum", error)
        return [finding], [hint]
    ok = package.published_sha256_ok(data, published.decode("utf-8", "replace"))
    if ok is True:
        return [Finding("checksum_ok", INFO, f"{label} published SHA-256 matches download", source=source)], []
    if ok is False:
        return [
            Finding("integrity_mismatch", CRITICAL, f"{label} published SHA-256 does NOT match download", source=source)
        ], []
    return [], []


def _package_findings(source: str, download: Download, tree: package.VsixTree | None):
    """``(findings, hints)`` for one downloaded registry package, ``tree``
    being its payload when the VSIX is readable."""
    if tree is None:
        finding, hint = _fetch_failed(source, "VSIX", download.error or "not a readable zip archive")
        return [finding], [hint]
    findings, hints = _signature_findings(download.vsix, download.signature, download.signature_error, source)
    more_findings, more_hints = _checksum_findings(download.vsix, download.sha256, download.sha256_error, source)
    return findings + more_findings, hints + more_hints


def _marketplace_findings(
    mkt, candidate: str, target_platform: str | None, download: Download | None, tree: package.VsixTree | None
):
    """``(findings, hints)`` for the Marketplace build of exactly
    ``candidate``. An installed version the Marketplace no longer lists is
    itself a red flag: versions are pulled after malware reports. A listed
    version with no build for the installed platform (nor a platform-neutral
    one) leaves nothing to compare, which is reported rather than skipped."""
    if not mkt.available:
        return [], []
    if candidate not in mkt.versions:
        return (
            [
                Finding(
                    "version_unlisted",
                    WARN,
                    f"Marketplace no longer lists {candidate}",
                    detail=f"Marketplace latest is {mkt.latest}; versions are often pulled after a malware "
                    "report -- investigate",
                    source="marketplace",
                )
            ],
            [],
        )
    if download is None:
        return (
            [
                Finding(
                    "version_unlisted",
                    INFO,
                    f"Marketplace has no {target_platform or 'platform-neutral'} build of {candidate}",
                    detail="a build for another platform would report false differences, so the Marketplace "
                    "package is not compared",
                    source="marketplace",
                )
            ],
            [],
        )
    return _package_findings("marketplace", download, tree)


def _openvsx_findings(inst: Installed, ovsx, lookup: OpenVsxLookup | None, plan: _Plan):
    """``(findings, hints)`` for choosing the Open VSX build to audit. Open VSX
    is audited on its own even when it does not carry the candidate, since a
    compromise confined to Open VSX is an early sign of a stolen publisher
    token: the version only Open VSX lists, else the candidate, else Open VSX's
    own newest build on the installed channel."""
    if not ovsx.available:
        if not ovsx.unreachable:
            return [], []
        return (
            [Finding("fetch_failed", WARN, "Open VSX metadata unavailable", detail=ovsx.error, source="openvsx")],
            [f"Open VSX lookup failed ({ovsx.error}); re-run the scan with `{inst.id}` to retry."],
        )
    if lookup is None:
        return [], []
    findings: list[Finding] = []
    requested = lookup.requested
    if not plan.openvsx_ahead and not requested.error and not requested.assets.vsix:
        audited = lookup.audited
        findings.append(
            Finding(
                "version_unlisted",
                INFO,
                f"Open VSX does not publish {plan.candidate}",
                detail=(
                    f"auditing Open VSX's own latest {audited.version} on its own"
                    if audited is not None
                    else "no installable Open VSX build to audit"
                )
                + "; no cross-source comparison",
                source="openvsx",
            )
        )
    target = lookup.target
    if target is not None and target.error:
        findings.append(
            Finding(
                "fetch_failed", WARN, f"Open VSX {target.version} lookup failed", detail=target.error, source="openvsx"
            )
        )
        return findings, [f"Open VSX lookup failed ({target.error}); re-run the scan with `{inst.id}` to retry."]
    return findings, []


def _from_source(findings: list[Finding], source: str) -> list[Finding]:
    """Attribute content-scan findings to the package they came from."""
    for finding in findings:
        finding.source = source
        finding.title = f"{_label(source)}: {finding.title}"
    return findings


def _cross_source(diff: package.PayloadDiff) -> Finding:
    if not diff:
        return Finding("cross_source", INFO, "Marketplace and Open VSX payloads are consistent", source="openvsx")
    differing = sorted(diff.added + diff.modified + diff.removed)
    return Finding(
        "cross_source",
        INFO,
        f"{len(differing)} payload file(s) differ between Marketplace and Open VSX",
        detail="independent repackaging is common; skim: " + ", ".join(differing[:8]),
        source="openvsx",
    )


def _openvsx_package_findings(
    ovsx_tree, mkt_tree, installed_tree, *, same_version: bool, older_than_installed: bool
) -> tuple[list[Finding], list[str]]:
    """``(findings, changed_files)`` for the Open VSX build as a package of its
    own. The same version is compared byte for byte with the Marketplace build;
    a payload of its own is content-scanned, against the installed copy unless
    Open VSX lags behind it (a diff against a newer baseline would be backwards)."""
    findings: list[Finding] = []
    if same_version and mkt_tree is not None:
        cross = package.diff_payloads(ovsx_tree, mkt_tree)
        findings.append(_cross_source(cross))
        if not cross:
            return findings, []  # identical payloads scan identically
    baseline = None if older_than_installed else installed_tree
    findings += _from_source(checks.scan(ovsx_tree, baseline), "openvsx")
    changed = package.diff_payloads(ovsx_tree, baseline).changed if baseline is not None else []
    return findings, changed


def _by_location(paths: list[str], registry_members: list[str]) -> str:
    """``paths`` summarized by where they sit: under the shallowest directory
    the registry copy does not have (a tree written after install), or one by
    one when they sit in a directory the registry copy has."""
    known: set[str] = set()
    for member in registry_members:
        directory = posixpath.dirname(member)
        while directory and directory not in known:
            known.add(directory)
            directory = posixpath.dirname(directory)
    groups: Counter[str] = Counter()
    for path in paths:
        parts = path.split("/")
        ancestors = ("/".join(parts[:depth]) for depth in range(1, len(parts)))
        new_directory = next((d for d in ancestors if d not in known), None)
        groups[f"{new_directory}/" if new_directory else path] += 1
    shown = [f"{where} ({count})" if where.endswith("/") else where for where, count in groups.most_common(6)]
    return ", ".join(shown) + (f", +{len(groups) - 6} more" if len(groups) > 6 else "")


def _local_findings(installed_tree, registry_tree) -> tuple[list[Finding], list[str], list[str]]:
    """``(findings, changed_files, hints)`` comparing the installed directory
    with the registry copy of the same version, every file included. Modified
    and missing files are local tampering. Files only on disk are split by
    whether they can run: executable ones lie outside the registry signature
    (a runtime an extension downloaded and unpacked, or a dropped payload) and
    warn; caches and logs an extension writes into its own directory are context."""
    diff = package.diff_payloads(installed_tree, registry_tree)
    runnable_extra = [p for p in diff.added if checks.can_execute(installed_tree, p)]
    data_extra = sorted(set(diff.added) - set(runnable_extra))
    registry_members = registry_tree.members()
    findings: list[Finding] = []
    hints: list[str] = []
    if diff.modified or diff.removed:
        findings.append(
            Finding(
                "local_modified",
                WARN,
                f"{len(diff.modified) + len(diff.removed)} installed file(s) differ from the registry copy",
                detail=f"{len(diff.modified)} modified, {len(diff.removed)} missing -- possible local tampering; "
                "compare to the extracted registry payload",
                source="local",
            )
        )
    else:
        findings.append(Finding("local_modified", INFO, "installed files match the registry copy", source="local"))
    if runnable_extra:
        where = _by_location(runnable_extra, registry_members)
        findings.append(
            Finding(
                "local_extra",
                WARN,
                f"{len(runnable_extra)} executable file(s) on disk are not in the registry copy",
                detail=f"not covered by the registry signature: {where}",
                source="local",
            )
        )
        hints.append(
            f"Executable files the registry did not ship are on disk at {where}. Extensions can download and unpack "
            "components at runtime; search the extension's code for that location to learn what wrote them, and "
            "treat them as unverified until then."
        )
    if data_extra:
        findings.append(
            Finding(
                "local_extra",
                INFO,
                f"{len(data_extra)} non-executable file(s) only on disk",
                detail="extensions write caches and logs into their own directory: "
                + _by_location(data_extra, registry_members),
                source="local",
            )
        )
    return findings, sorted(diff.modified + runnable_extra), hints


# --------------------------------------------------------------------------- #
# GitHub
# --------------------------------------------------------------------------- #
def _github_unchecked(step: str, reason: str, hint: str) -> tuple[Finding, str]:
    """A GitHub cross-check that could not be completed. GitHub corroborates
    the registry package rather than supplying it, so an unfinished check is
    INFO, as for an extension with no repository, and the verdict stays."""
    return (
        Finding("github_unchecked", INFO, f"GitHub cross-check not done: {step}", detail=reason, source="github"),
        hint,
    )


def _github_match_findings(repo: str, version, match: registry.GithubMatch) -> tuple[list[Finding], list[str], dict]:
    """``(findings, hints, artifacts)`` for what GitHub holds for ``version``,
    before any release asset is read."""
    if match.error:
        finding, hint = _github_unchecked(
            "release lookup failed",
            match.error,
            f"GitHub lookup for {repo} failed ({match.error}); retry later, or list the releases with "
            f"`gh release list -R {repo}`.",
        )
        return [finding], [hint], {}
    if match.release is None and match.tag is None:
        return (
            [Finding("github_release", INFO, f"no GitHub release or tag matching {version}", source="github")],
            [],
            {},
        )
    if match.release is None:
        tag_url = f"https://github.com/{repo}/tree/{match.tag}"
        return (
            [Finding("github_release", INFO, f"GitHub tag {match.tag} exists but has no release", source="github")],
            [f"No GitHub release .vsix for {version}; compare the registry payload against the source at {tag_url}."],
            {"github_tag": {"tag": match.tag, "sha": match.sha, "url": tag_url}},
        )
    return [Finding("github_release", INFO, f"GitHub release found for {version}", source="github")], [], {}


def _no_release_build_findings(
    repo: str, tag: str, wanted: str, build: ReleaseBuild
) -> tuple[list[Finding], list[str]]:
    """``(findings, hints)`` when no release asset is the extension's build.
    Only assets that were all read prove the build is absent; otherwise the
    cross-check is unfinished."""
    if build.unread or build.not_probed:
        reason = (
            build.unread[0]
            if build.unread
            else f"{build.not_probed} .vsix asset(s) past the first {GITHUB_ASSET_PROBES} not read"
        )
        finding, hint = _github_unchecked(
            f"release {tag} assets not read",
            reason,
            f"Could not identify the .vsix assets of release {tag} ({reason}); retry later, or inspect them with "
            f"`gh release view {tag} -R {repo}`.",
        )
        return [finding], [hint]
    if not build.vsix_assets:
        return [], [f"GitHub release {tag} has no .vsix asset; review https://github.com/{repo}/releases/tag/{tag}."]
    distinct = list(dict.fromkeys(build.others))  # platform builds of one extension often share an identity
    held = ", ".join(distinct[:4]) + (f", +{len(distinct) - 4} more" if len(distinct) > 4 else "")
    return (
        [
            Finding(
                "github_release",
                INFO,
                f"GitHub release {tag} has no .vsix of {wanted}",
                detail=f"its .vsix assets hold {held}",
                source="github",
            )
        ],
        [
            f"Release {tag} of {repo} publishes other packages ({held}); compare the registry payload against the "
            f"source at https://github.com/{repo}/tree/{tag}."
        ],
    )


def _github_findings(inst: Installed, github: GithubLookup | None, version, primary_tree):
    """``(findings, artifacts, hints)`` for the GitHub cross-check."""
    if github is None:
        return [Finding("github_release", INFO, "no GitHub repository to cross-check", source="github")], {}, []
    repo, match = github.repo, github.match
    findings, hints, artifacts = _github_match_findings(repo, version, match)
    artifacts["github_repo"] = repo
    if match.error or match.release is None:
        return findings, artifacts, hints
    tag = match.tag or version
    build = github.build or ReleaseBuild()
    if build.url is None:
        wanted = f"{inst.id}@{version}" + (f" ({inst.target_platform})" if inst.target_platform else "")
        more_findings, more_hints = _no_release_build_findings(repo, tag, wanted, build)
        return findings + more_findings, artifacts, hints + more_hints
    artifacts["github_release_url"] = build.url
    if primary_tree is None:
        return findings, artifacts, hints
    download = github.package or Download()
    release_tree = _open_vsix(download.vsix) if download.vsix is not None else None
    if release_tree is None:
        reason = download.error or "not a readable zip archive"
        finding, hint = _github_unchecked(
            "release VSIX download failed",
            reason,
            f"GitHub release VSIX download failed ({reason}); retry later, or fetch it with "
            f"`gh release download {tag} -R {repo} -p '{build.name}'`.",
        )
        findings.append(finding)
        hints.append(hint)
        return findings, artifacts, hints
    if download.saved:
        artifacts["github_release"] = download.saved
    diff = package.diff_payloads(release_tree, primary_tree)
    if diff:
        differing = sorted(diff.added + diff.modified + diff.removed)
        findings.append(
            Finding(
                "release_mismatch",
                WARN,
                f"GitHub release VSIX differs from the registry package in {len(differing)} file(s)",
                detail="a swapped package is a known tactic -- compare: " + ", ".join(differing[:8]),
                source="github",
            )
        )
    else:
        findings.append(
            Finding("github_release", INFO, "GitHub release VSIX matches the registry package", source="github")
        )
    return findings, artifacts, hints


# --------------------------------------------------------------------------- #
# Dossier + orchestration
# --------------------------------------------------------------------------- #
@dataclass
class _RegistryTrees:
    marketplace: package.VsixTree | None
    openvsx: package.VsixTree | None
    openvsx_is_candidate: bool  # the audited Open VSX build is the candidate version

    @property
    def primary(self) -> package.VsixTree | None:
        """The package VS Code would install: the Marketplace build, else Open
        VSX's build of the same version."""
        return self.marketplace or (self.openvsx if self.openvsx_is_candidate else None)


def _registry_trees(evidence: Evidence, plan: _Plan) -> _RegistryTrees:
    """The payloads of the downloaded registry packages that are readable."""

    def tree(download: Download | None) -> package.VsixTree | None:
        return _open_vsix(download.vsix) if download is not None and download.vsix is not None else None

    mkt, lookup = evidence.marketplace, evidence.openvsx_lookup
    audited = lookup.audited if lookup is not None else None
    listed = mkt.available and plan.candidate in mkt.versions
    return _RegistryTrees(
        marketplace=tree(evidence.marketplace_package) if listed else None,
        openvsx=tree(lookup.package) if audited is not None else None,
        openvsx_is_candidate=audited is not None and audited.version == plan.candidate,
    )


def _dossier(inst: Installed, evidence: Evidence, plan: _Plan):
    findings: list[Finding] = []
    artifacts: dict = {}
    hints: list[str] = []
    mkt, ovsx, update = evidence.marketplace, evidence.openvsx, plan.update
    old_tree = package.DirTree(inst.directory) if inst.directory and Path(inst.directory).is_dir() else None
    if old_tree is not None:
        artifacts["installed_dir"] = inst.directory

    trees = _registry_trees(evidence, plan)
    mkt_tree, ovsx_tree, ovsx_is_candidate = trees.marketplace, trees.openvsx, trees.openvsx_is_candidate

    f, h = _marketplace_findings(mkt, plan.candidate, inst.target_platform, evidence.marketplace_package, mkt_tree)
    findings += f
    hints += h
    if mkt_tree is not None and evidence.marketplace_package.saved:
        artifacts["marketplace"] = dict(evidence.marketplace_package.saved)

    f, h = _openvsx_findings(inst, ovsx, evidence.openvsx_lookup, plan)
    findings += f
    hints += h
    lookup = evidence.openvsx_lookup
    target = lookup.audited if lookup is not None else None
    if target is not None and lookup.package is not None:
        f, h = _package_findings("openvsx", lookup.package, ovsx_tree)
        findings += f
        hints += h
        if ovsx_tree is not None and lookup.package.saved:
            artifacts["openvsx"] = dict(lookup.package.saved)

    primary = trees.primary
    if primary is not None:
        baseline = old_tree if update else None
        scan_findings = checks.scan(primary, baseline)
        findings += scan_findings
        if update and old_tree is not None:
            changed = package.diff_payloads(primary, old_tree).changed
            if changed:
                artifacts["changed_files"] = changed
            if not any(x.severity in (CRITICAL, WARN) for x in scan_findings):
                findings.append(
                    Finding(
                        "diff_clean",
                        INFO,
                        f"code diff vs installed {inst.version}: no static red flags",
                        detail="static scan only; read the changed files to confirm intent",
                        source="local",
                    )
                )

    # Local tampering is judged against the registry the extension installs from;
    # with the Marketplace unreachable that registry is unknown, so it is skipped.
    install_source = mkt_tree if mkt.available else None
    if mkt.error == registry.NOT_FOUND and ovsx_is_candidate:
        install_source = ovsx_tree
    if not update and old_tree is not None and install_source is not None:
        local_findings, local_changed, local_hints = _local_findings(old_tree, install_source)
        findings += local_findings
        hints += local_hints
        if local_changed:
            artifacts["changed_files"] = local_changed

    if ovsx_tree is not None and ovsx_tree is not primary:
        ovsx_findings, ovsx_changed = _openvsx_package_findings(
            ovsx_tree,
            mkt_tree,
            old_tree,
            same_version=ovsx_is_candidate,
            older_than_installed=registry.is_newer(inst.version, target.version),
        )
        findings += ovsx_findings
        if ovsx_changed and "openvsx" in artifacts:
            artifacts["openvsx"]["changed_files"] = ovsx_changed

    gh_findings, gh_artifacts, gh_hints = _github_findings(inst, evidence.github, plan.candidate, primary)
    findings += gh_findings
    artifacts.update(gh_artifacts)
    hints += gh_hints

    if any(x.severity in (CRITICAL, WARN) for x in findings):
        hints.append(
            "Static analysis is limited: read the changed files in the extracted payload to judge "
            "intent (dynamic loaders, exfiltration, obfuscation)."
        )
    return findings, artifacts, hints


def judge(inst: Installed, evidence: Evidence, *, vscode_version=None, always_deep=False) -> Result:
    """The audit result for ``inst`` from what ``gather`` fetched. No network
    access; the installed directory is read from disk."""
    mkt, ovsx = evidence.marketplace, evidence.openvsx
    plan = _plan(inst, mkt, ovsx, vscode_version, always_deep)
    findings, hints = _update_findings(inst, mkt)
    findings += _provenance(inst, mkt, ovsx, plan.latest, plan.update, plan.openvsx_ahead)
    if inst.malicious:
        findings.append(
            Finding(
                "flagged_malicious",
                CRITICAL,
                "VS Code flagged this extension as malicious",
                detail="on VS Code's marketplace blocklist and auto-disabled; treat as compromised",
                source="local",
            )
        )
    if not inst.enabled:
        findings.append(Finding("disabled", INFO, "extension is disabled in VS Code", source="local"))
    artifacts: dict = {}
    if plan.deep:
        deep_findings, artifacts, deep_hints = _dossier(inst, evidence, plan)
        findings += deep_findings
        hints += deep_hints
    verdict = models.verdict(findings)
    if plan.update or verdict != models.V_CLEAR:
        hints += _web_hints(inst.id, plan.latest if plan.update else inst.version)
    return Result(
        id=inst.id,
        installed=inst.version,
        channel="pre-release" if inst.prerelease else "stable",
        latest=plan.latest,
        update=plan.update,
        audited=plan.deep,
        verdict=verdict,
        marketplace=mkt.summary(),
        openvsx=ovsx.summary(),
        findings=models.by_severity(findings),
        artifacts=artifacts,
        hints=hints,
    )


def audit_extension(inst: Installed, *, vscode_version=None, always_deep=False, work_dir=None) -> Result:
    evidence = gather(inst, vscode_version=vscode_version, always_deep=always_deep, work_dir=work_dir)
    return judge(inst, evidence, vscode_version=vscode_version, always_deep=always_deep)


def audit_all(items, *, vscode_version=None, always_deep=False, work_dir=None, progress=None) -> list[Result]:
    results: list[Result] = []
    total = len(items)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, total or 1)) as pool:
        futures = [
            pool.submit(audit_extension, i, vscode_version=vscode_version, always_deep=always_deep, work_dir=work_dir)
            for i in items
        ]
        for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
            result = future.result()
            results.append(result)
            if progress:
                progress(done, total, result)
    return results
