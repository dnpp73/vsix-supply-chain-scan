# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""The VS Code extensions installed on this machine, and their enablement."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from registry import normalize_target_platform

EXTENSIONS_DIR = Path.home() / ".vscode" / "extensions"

# VS Code keeps enablement and version in its global state DB, not in
# extensions.json. Paths by platform; the first that exists wins.
_STATE_DB = (
    "~/Library/Application Support/Code/User/globalStorage/state.vscdb",
    "~/.config/Code/User/globalStorage/state.vscdb",
)


@dataclass
class Installed:
    id: str  # publisher.name
    version: str
    publisher_id: str | None = None  # publisher GUID, for identity comparison
    prerelease: bool = False  # installed from the pre-release channel
    enabled: bool = True
    malicious: bool = False  # on VS Code's marketplace blocklist
    repo: str | None = None
    directory: str | None = None
    target_platform: str | None = None  # e.g. darwin-arm64; None for platform-neutral builds


def _repo_of(directory: Path) -> str | None:
    try:
        manifest = json.loads((directory / "package.json").read_text())
    except (OSError, json.JSONDecodeError):
        return None
    repo = manifest.get("repository")
    if isinstance(repo, dict):
        repo = repo.get("url")
    return repo if isinstance(repo, str) else None


def _state_ids(key: str) -> set[str]:
    """Extension ids stored under ``key`` in VS Code's global state DB
    (read-only, never locks). The value is a JSON list of ``{id, ...}``."""
    for raw in _STATE_DB:
        path = os.path.expanduser(raw)
        if not os.path.isfile(path):
            continue
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
            row = con.execute("SELECT value FROM ItemTable WHERE key=?", (key,)).fetchone()
            con.close()
        except sqlite3.Error:
            continue
        if not row:
            return set()
        try:
            entries = json.loads(row[0])
        except (ValueError, TypeError):
            return set()
        ids: set[str] = set()
        for entry in entries if isinstance(entries, list) else []:
            if isinstance(entry, dict) and entry.get("id"):
                ids.add(entry["id"])
            elif isinstance(entry, str):
                ids.add(entry)
        return ids
    return set()


def _disabled_ids() -> set[str]:
    return _state_ids("extensionsIdentifiers/disabled")


def _malicious_ids() -> set[str]:
    """Extensions VS Code's marketplace flagged malicious (a synced blocklist)."""
    return _state_ids("extensionsEnablement/malicious")


def vscode_version() -> str | None:
    """The installed VS Code version (used to gate engine-incompatible updates)."""
    try:
        out = subprocess.run(
            ["code", "--version"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    lines = out.strip().splitlines()
    return lines[0].strip() if lines else None


def _from_extensions_json() -> list[Installed]:
    data = json.loads((EXTENSIONS_DIR / "extensions.json").read_text())
    out: list[Installed] = []
    for entry in data:
        ext_id = (entry.get("identifier") or {}).get("id")
        if not ext_id:
            continue
        meta = entry.get("metadata") or {}
        directory = EXTENSIONS_DIR / entry.get("relativeLocation", "") if entry.get("relativeLocation") else None
        out.append(
            Installed(
                id=ext_id,
                version=entry.get("version"),
                publisher_id=meta.get("publisherId"),
                prerelease=bool(meta.get("preRelease") or meta.get("isPreReleaseVersion")),
                repo=_repo_of(directory) if directory and directory.is_dir() else None,
                directory=str(directory) if directory else None,
                target_platform=normalize_target_platform(entry.get("targetPlatform") or meta.get("targetPlatform")),
            )
        )
    return out


def _locate_directory(ext_id: str, version: str) -> tuple[Path | None, str | None]:
    """The on-disk directory of an installed extension, and the target platform
    it was built for. Platform-specific builds append the platform to the
    directory name (``publisher.name-1.2.3-darwin-arm64``)."""
    exact = EXTENSIONS_DIR / f"{ext_id}-{version}"
    if exact.is_dir():
        return exact, None
    prefix = f"{ext_id}-{version}-"
    for candidate in sorted(EXTENSIONS_DIR.glob(f"{prefix}*")):
        if candidate.is_dir():
            return candidate, normalize_target_platform(candidate.name[len(prefix) :])
    return None, None


def _from_code_cli() -> list[Installed]:
    try:
        out = subprocess.run(
            ["code", "--list-extensions", "--show-versions"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    items: list[Installed] = []
    for line in out.splitlines():
        ext_id, _, version = line.strip().partition("@")
        if not ext_id or not version:
            continue
        directory, target_platform = _locate_directory(ext_id, version)
        items.append(
            Installed(
                id=ext_id,
                version=version,
                repo=_repo_of(directory) if directory else None,
                directory=str(directory) if directory else None,
                target_platform=target_platform,
            )
        )
    return items


def installed(targets: Sequence[str] | None = None) -> list[Installed]:
    items = _from_extensions_json() if (EXTENSIONS_DIR / "extensions.json").is_file() else _from_code_cli()
    if targets:
        wanted = {t.lower() for t in targets}
        items = [i for i in items if i.id.lower() in wanted]
    disabled, malicious = _disabled_ids(), _malicious_ids()
    for item in items:
        item.enabled = item.id not in disabled
        item.malicious = item.id in malicious
    return items
