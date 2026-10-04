---
name: vsix-supply-chain-scan
description: Triage installed VS Code extensions for supply-chain tampering before trusting an update. Detects GlassWorm-style invisible-Unicode payloads, native-binary droppers, malicious install hooks, publisher/repo changes, and integrity mismatches; downloads and extracts candidate packages and returns a dossier (changed files, paths, GitHub URLs, investigation hints) to dig into. Use when reviewing extension updates or sweeping installed extensions.
disable-model-invocation: true
argument-hint: "[publisher.extension-id ...]"
metadata:
  language: en
  author: Yusuke Sugamiya (https://github.com/dnpp73)
  homepage: https://github.com/dnpp73/vsix-supply-chain-scan
---

# VS Code extension supply-chain triage

Triages installed VS Code extensions for the supply-chain attacks of 2024-2026
(GlassWorm, WhiteCobra, ETHcode, Shai-Hulud, Open VSX token abuse). It flags
anything suspicious and hands back a dossier to investigate. It never updates or
installs anything; the verdict ranks priority and does not certify safety.

## How to run

```bash
${CLAUDE_SKILL_DIR}/vsix-supply-chain-scan.sh $ARGUMENTS
```

Approve the one-time permission prompt for this command if asked. If preflight
fails it prints `vsix-supply-chain-scan: PREREQUISITE FAILED:` with a `Why:` and
`Fix:`. Relay the `Fix:` and stop.

- no argument → check every installed extension for an update and build a
  dossier for the ones with an update; up-to-date extensions collapse to a count.
- `publisher.name [publisher.name ...]` → audit those extensions (update or not).
- `--all` → audit every installed extension, comparing on-disk files to the
  registry copy (catches already-installed or locally tampered extensions); slow.
- `-v` → finding details and progress.

The engine writes `<work_dir>/report.json` (path on the last line) and extracts
the downloaded packages under `<work_dir>`.

## How to investigate and report

This tool triages; you investigate using the dossier. For each extension with
`"update": true` or a non-`CLEAR` `verdict`:

1. Read the report JSON (path on the last line), or use the stdout summary.
2. Investigate with the artifacts; static checks are limited:
   - Read the files in `artifacts.changed_files` inside the extracted payload
     (`artifacts.marketplace.extracted` / `artifacts.openvsx.extracted`). Hunt
     for dynamic loaders (`eval`/`Function` + `atob`/`fromCharCode`), network
     exfiltration, `child_process`, credential/token access, obfuscation, and
     suspicious new `package.json` dependencies. Diff against
     `artifacts.installed_dir` when useful.
   - Findings titled `Open VSX:` come from the Open VSX build audited on its
     own; its changes vs the installed copy are in
     `artifacts.openvsx.changed_files`.
   - Do every step in `hints`: when a fetch failed (`"update": null` means the
     Marketplace lookup failed), re-run the scan with that id. Run a suggested
     `gh` command (it uses gh's own login and quota) and compare the release
     `.vsix` to the extracted payload. `github_unchecked` means the GitHub
     cross-check did not finish, often because the unauthenticated API quota
     ran out; it does not raise the verdict, so finish it with `gh` where the
     extension matters.
3. Report per extension with concrete evidence (file + line); recommend, don't act:
   - `CRITICAL` (integrity mismatch / hidden payload) → do not update / uninstall.
   - `FLAGGED` → what you found and what is still uncertain.
   - `CLEAR` → which checks passed (signature, checksum, diff).
4. Collapse up-to-date, clean extensions to a count.
5. Never run an update, uninstall, or `code --install-extension` yourself.

See [reference.md](reference.md) for the checks, verdicts, and the honest scope
of signature verification.
