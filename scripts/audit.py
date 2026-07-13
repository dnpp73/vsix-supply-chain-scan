# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Per-extension audit: build the triage dossier a downstream agent investigates."""

from __future__ import annotations

import concurrent.futures
import re
from pathlib import Path

import checks
import models
import package
import registry
from inventory import Installed
from models import CRITICAL, INFO, WARN, Finding, Result

_CODEISH = re.compile(r"\.(js|ts|mjs|cjs|jsx|tsx|json)$", re.IGNORECASE)


def _safe(ext_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", ext_id)


def _label(source: str) -> str:
    return "Open VSX" if source == "openvsx" else "Marketplace"


def _norm_repo(url: str | None) -> str | None:
    if not url:
        return None
    text = re.sub(r"^(https?://|git@)", "", re.sub(r"\.git$", "", re.sub(r"^git\+", "", url.strip().lower())))
    return text.replace("github.com:", "github.com/").rstrip("/") or None


def _changed(new_tree, base_tree) -> list[str]:
    new_hashes = package.payload_hashes(new_tree)
    base_hashes = package.payload_hashes(base_tree)
    return sorted(p for p, h in new_hashes.items() if base_hashes.get(p) != h and _CODEISH.search(p))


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
# Provenance (cheap, from metadata)
# --------------------------------------------------------------------------- #
def _provenance(inst: Installed, mkt, ovsx, latest, update) -> list[Finding]:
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
    if mkt.error == "not found" and not ovsx.available:
        findings.append(
            Finding(
                "removed_from_registry",
                WARN,
                "not listed on Marketplace or Open VSX",
                detail="delisted (often after a malware report) or never published -- verify",
                source="marketplace",
            )
        )
    elif not mkt.available and not ovsx.available:
        findings.append(
            Finding(
                "not_in_registries",
                INFO,
                "not found on Marketplace or Open VSX",
                detail="side-loaded; only local checks apply",
                source="local",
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
# Integrity / provenance per downloaded source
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


def _fetch_source(meta, source: str, inst: Installed, version, ext_work):
    """Returns (tree, findings, artifact, hints) for one registry source."""
    findings: list[Finding] = []
    hints: list[str] = []
    if not meta.available:
        return None, findings, None, hints
    if source == "marketplace":
        assets = registry.marketplace_assets(meta, version, inst.target_platform)
    else:
        assets = registry.openvsx_assets(
            inst.id, version if version in meta.versions else meta.latest, inst.target_platform
        )
    if not assets.vsix:
        return None, findings, None, hints
    try:
        data = package.download(assets.vsix)
    except Exception as exc:  # noqa: BLE001
        findings.append(
            Finding("fetch_failed", WARN, f"{_label(source)} download failed", detail=str(exc), source=source)
        )
        hints.append(f"{_label(source)} VSIX download failed; retry or fetch it manually to inspect.")
        return None, findings, None, hints
    tree = package.VsixTree(data)
    artifact = package.persist(data, ext_work / source) if ext_work is not None else None
    sig = None
    if assets.signature:
        try:
            sig = package.download(assets.signature)
        except Exception:  # noqa: BLE001
            sig = None
    findings += _sig_findings(package.verify_signature(data, sig), source)
    if source == "openvsx" and assets.sha256:
        ok = package.published_sha256_ok(data, assets.sha256)
        if ok is True:
            findings.append(
                Finding("checksum_ok", INFO, "Open VSX published SHA-256 matches download", source="openvsx")
            )
        elif ok is False:
            findings.append(
                Finding(
                    "integrity_mismatch",
                    CRITICAL,
                    "Open VSX published SHA-256 does NOT match download",
                    source="openvsx",
                )
            )
    return tree, findings, artifact, hints


def _cross_source(mkt_tree, ovsx_tree) -> list[Finding]:
    diff = _changed(mkt_tree, ovsx_tree)
    if not diff:
        return [Finding("cross_source", INFO, "Marketplace and Open VSX payloads are consistent", source="openvsx")]
    return [
        Finding(
            "cross_source",
            INFO,
            f"{len(diff)} payload file(s) differ between Marketplace and Open VSX",
            detail="independent repackaging is common; skim: " + ", ".join(diff[:8]),
            source="openvsx",
        )
    ]


def _match_release(releases, version):
    if not version:
        return None
    wanted = {version, f"v{version}"}
    return next(
        (
            r
            for r in releases
            if (r.get("tag_name") or "").strip() in wanted or (r.get("tag_name") or "").strip().lstrip("v") == version
        ),
        None,
    )


_PLATFORM_TOKEN = re.compile(r"\b(win32|linux|alpine|darwin|web)\b", re.IGNORECASE)


def _release_vsix_url(release, target_platform: str | None = None) -> str | None:
    """The release ``.vsix`` asset to compare against. Platform-specific
    extensions attach one asset per platform; prefer the installed platform's,
    then a platform-neutral name, then the first."""
    assets = [a for a in (release.get("assets") or []) if (a.get("name") or "").lower().endswith(".vsix")]
    if not assets:
        return None
    if target_platform:
        for asset in assets:
            if target_platform in asset["name"].lower():
                return asset.get("browser_download_url")
    for asset in assets:
        if not _PLATFORM_TOKEN.search(asset["name"]):
            return asset.get("browser_download_url")
    return assets[0].get("browser_download_url")


def _github(inst: Installed, mkt, ovsx, version, primary_tree, ext_work):
    findings: list[Finding] = []
    artifacts: dict = {}
    hints: list[str] = []
    parsed = registry.parse_github_repo(mkt.repository or ovsx.repository or inst.repo)
    if not parsed:
        findings.append(Finding("github_release", INFO, "no GitHub repository to cross-check", source="github"))
        return findings, artifacts, hints
    owner, name = parsed
    artifacts["github_repo"] = f"{owner}/{name}"
    releases = registry.github_releases(f"github.com/{owner}/{name}")
    if releases is None:
        findings.append(Finding("fetch_failed", WARN, "GitHub releases not retrievable", source="github"))
        hints.append(
            f"Fetch with gh: `gh release list -R {owner}/{name}`, then "
            f"`gh release download <tag> -R {owner}/{name} -D <dir>` and compare the .vsix."
        )
        return findings, artifacts, hints
    release = _match_release(releases, version)
    if release is None:
        findings.append(Finding("github_release", INFO, f"no GitHub release/tag matching {version}", source="github"))
        return findings, artifacts, hints
    findings.append(Finding("github_release", INFO, f"GitHub release found for {version}", source="github"))
    asset_url = _release_vsix_url(release, inst.target_platform)
    if not asset_url:
        hints.append(f"GitHub release {version} has no .vsix asset; review https://github.com/{owner}/{name}/releases.")
        return findings, artifacts, hints
    artifacts["github_release_url"] = asset_url
    if primary_tree is None:
        return findings, artifacts, hints
    try:
        data = package.download(asset_url)
    except Exception:  # noqa: BLE001
        hints.append(
            f"GitHub .vsix download failed; fetch with `gh release download {release.get('tag_name') or version} -R {owner}/{name}`."
        )
        return findings, artifacts, hints
    if ext_work is not None:
        artifacts["github_release"] = package.persist(data, ext_work / "github")
    diff = _changed(package.VsixTree(data), primary_tree)
    if diff:
        findings.append(
            Finding(
                "release_mismatch",
                WARN,
                f"GitHub release VSIX differs from the registry package in {len(diff)} code file(s)",
                detail="a swapped package is a known tactic -- compare: " + ", ".join(diff[:8]),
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
def _dossier(inst: Installed, mkt, ovsx, latest, update, work_dir):
    findings: list[Finding] = []
    artifacts: dict = {}
    hints: list[str] = []
    ext_work = (work_dir / _safe(inst.id)) if work_dir else None
    candidate = latest if update else inst.version
    old_tree = package.DirTree(inst.directory) if inst.directory and Path(inst.directory).is_dir() else None
    if old_tree is not None:
        artifacts["installed_dir"] = inst.directory

    mkt_tree, f, art, h = _fetch_source(mkt, "marketplace", inst, candidate, ext_work)
    findings += f
    hints += h
    if art:
        artifacts["marketplace"] = art
    ovsx_tree, f, art, h = _fetch_source(ovsx, "openvsx", inst, candidate, ext_work)
    findings += f
    hints += h
    if art:
        artifacts["openvsx"] = art

    primary = mkt_tree or ovsx_tree
    if primary is not None:
        baseline = old_tree if update else None
        scan_findings = checks.scan(primary, baseline)
        findings += scan_findings
        if update and old_tree is not None:
            changed = _changed(primary, old_tree)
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
        elif old_tree is not None:
            local = _changed(old_tree, primary)
            if local:
                findings.append(
                    Finding(
                        "local_modified",
                        WARN,
                        f"{len(local)} installed file(s) differ from the registry copy",
                        detail="possible local tampering -- compare to the extracted registry payload",
                        source="local",
                    )
                )
                artifacts["changed_files"] = local
            else:
                findings.append(
                    Finding("local_modified", INFO, "installed files match the registry copy", source="local")
                )
    if mkt_tree and ovsx_tree:
        findings += _cross_source(mkt_tree, ovsx_tree)

    gh_findings, gh_artifacts, gh_hints = _github(inst, mkt, ovsx, candidate, primary, ext_work)
    findings += gh_findings
    artifacts.update(gh_artifacts)
    hints += gh_hints

    if any(x.severity in (CRITICAL, WARN) for x in findings):
        hints.append(
            "Static analysis is limited: read the changed files in the extracted payload to judge "
            "intent (dynamic loaders, exfiltration, obfuscation)."
        )
    return findings, artifacts, hints


def audit_extension(inst: Installed, *, vscode_version=None, always_deep=False, work_dir=None) -> Result:
    mkt = registry.marketplace_metadata(inst.id)
    ovsx = registry.openvsx_metadata(inst.id)
    latest = mkt.channel_latest(inst.prerelease, vscode_version) or ovsx.channel_latest(inst.prerelease, vscode_version)
    update = registry.is_newer(latest, inst.version)
    findings = _provenance(inst, mkt, ovsx, latest, update)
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
    hints: list[str] = []
    deep = always_deep or update or inst.malicious
    if deep:
        deep_findings, artifacts, hints = _dossier(inst, mkt, ovsx, latest, update, work_dir)
        findings += deep_findings
    verdict = models.verdict(findings)
    if update or verdict != models.V_CLEAR:
        hints += _web_hints(inst.id, latest if update else inst.version)
    return Result(
        id=inst.id,
        installed=inst.version,
        channel="pre-release" if inst.prerelease else "stable",
        latest=latest,
        update=update,
        audited=deep,
        verdict=verdict,
        marketplace=mkt.summary(),
        openvsx=ovsx.summary(),
        findings=models.by_severity(findings),
        artifacts=artifacts,
        hints=hints,
    )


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
