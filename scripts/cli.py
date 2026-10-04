#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Command-line entry point for vsix-supply-chain-scan."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

import audit
import inventory
from models import V_CLEAR, V_CRITICAL, V_FLAGGED

_VERDICT_RANK = {V_CRITICAL: 0, V_FLAGGED: 1, V_CLEAR: 2}


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="vsix-supply-chain-scan",
        description="Triage installed VS Code extensions for supply-chain tampering.",
        epilog="With no id, audits extensions that have an update; one or more ids audit "
        "those extensions; --all audits every installed extension.",
    )
    parser.add_argument(
        "extension_ids",
        nargs="*",
        metavar="extension_id",
        help="audit specific extensions by id (e.g. ms-python.python), update or not",
    )
    parser.add_argument(
        "--all", action="store_true", help="audit every installed extension, not just ones with an update"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="show finding details and per-extension progress")
    return parser.parse_args(argv[1:])


def _progress(done: int, total: int, result) -> None:
    print(f"  ({done}/{total}) {result.verdict:<8} {result.id}", file=sys.stderr)


def _print_dossier(artifacts: dict, hints: list[str]) -> None:
    if artifacts.get("installed_dir"):
        print(f"        · installed:   {artifacts['installed_dir']}")
    for label, key in (("marketplace", "marketplace"), ("open vsx", "openvsx"), ("github", "github_release")):
        entry = artifacts.get(key)
        if isinstance(entry, dict) and entry.get("extracted"):
            print(f"        · {label}: {entry['extracted']}")
    if artifacts.get("github_release_url"):
        print(f"        · github release: {artifacts['github_release_url']}")
    changed = artifacts.get("changed_files")
    if changed:
        extra = f", +{len(changed) - 6} more" if len(changed) > 6 else ""
        print(f"        · changed ({len(changed)}): {', '.join(changed[:6])}{extra}")
    for hint in hints:
        print(f"        → {hint}")


def _github_skipped(results) -> str | None:
    """One line saying how many extensions went without the GitHub
    cross-check and why; those results can be CLEAR and hidden from the list."""
    reasons: Counter[str] = Counter()
    for r in results:
        reason = next((f.detail for f in r.findings if f.check == "github_unchecked"), None)
        if reason is not None:
            reasons[reason] += 1
    if not reasons:
        return None
    if len(reasons) == 1:
        because = next(iter(reasons))
    else:
        because = "; ".join(f"{reason} ({count})" for reason, count in reasons.most_common())
    return f"GitHub cross-check skipped for {sum(reasons.values())} extension(s): {because}"


def _render(results, out_path, *, verbose: bool, explicit: bool, skipped: int = 0) -> None:
    shown = results if explicit else [r for r in results if r.update or r.verdict != V_CLEAR]
    width = max((len(r.id) for r in shown), default=10)
    print(f"\nvsix-supply-chain-scan: {len(results)} extension(s) checked\n")
    for r in shown:
        version = r.installed
        if r.update and r.latest:
            version += f" -> {r.latest}"
        elif r.update is None:
            version += " -> ? (update status unknown)"
        print(f"  [{r.verdict:<8}] {r.id:<{width}}  {version}")
        for finding in r.findings:
            print(f"        {finding.severity}: {finding.title}")
            if verbose and finding.detail:
                print(f"          {finding.detail}")
        _print_dossier(r.artifacts, r.hints)
    hidden = len(results) - len(shown)
    if hidden and not explicit:
        print(f"  (+{hidden} up to date with no findings)")
    if skipped:
        print(f"  (+{skipped} disabled, skipped)")
    counts: dict[str, int] = {}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    print("\n  " + ", ".join(f"{k}={counts.get(k, 0)}" for k in (V_CRITICAL, V_FLAGGED, V_CLEAR)))
    github_skipped = _github_skipped(results)
    if github_skipped:
        print(f"  {github_skipped}")
    print(f"  report: {out_path}\n")


def main(argv: list[str]) -> int:
    args = _parse_args(argv)
    targets = args.extension_ids
    items = inventory.installed(targets)
    if targets:
        found = {i.id.lower() for i in items}
        for target in targets:
            if target.lower() not in found:
                print(f"no installed extension matched: {target}", file=sys.stderr)
    if not items:
        if not targets:
            print("no installed extensions found", file=sys.stderr)
        return 1

    vscode = inventory.vscode_version()
    work_dir = Path(os.environ.get("TMPDIR", "/tmp")) / f"vsix-supply-chain-scan-{time.strftime('%Y%m%d%H%M%S')}"  # noqa: S108
    work_dir.mkdir(parents=True, exist_ok=True)

    skipped = 0
    progress = _progress if args.verbose else None
    if targets:
        # named extensions are always deep-audited, disabled or not
        results = audit.audit_all(items, vscode_version=vscode, always_deep=True, work_dir=work_dir, progress=progress)
    else:
        active = [i for i in items if i.enabled or i.malicious]  # skip disabled, never hide a malicious one
        skipped = len(items) - len(active)
        results = audit.audit_all(
            active, vscode_version=vscode, always_deep=args.all, work_dir=work_dir, progress=progress
        )

    results.sort(key=lambda r: (_VERDICT_RANK.get(r.verdict, 3), r.id))
    report = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "count": len(results),
        "disabled_skipped": skipped,
        "work_dir": str(work_dir),
        "results": [r.to_dict() for r in results],
    }
    out_path = work_dir / "report.json"
    out_path.write_text(json.dumps(report, indent=2))
    _render(results, out_path, verbose=args.verbose, explicit=bool(targets), skipped=skipped)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
