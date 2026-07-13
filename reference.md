# vsix-supply-chain-scan reference

English | [日本語](reference.ja.md)

## Purpose

A triage tool for a downstream agent, not a final judge. It flags anything
suspicious (high recall) and, for each audited extension, emits a dossier (the
extracted package payloads, the files that changed vs the installed version,
GitHub URLs, and `hints`) so an agent can investigate what static checks cannot
decide. The verdict ranks priority; it is not proof.

## Modes

- (default) audit extensions that have an update on their installed channel.
- `<publisher.name> [...]` audit the named extensions, update or not.
- `--all` audit every installed extension and compare its on-disk files to the
  registry copy (detects local tampering or already-installed compromise); slow.
- `-v` finding details and progress.

Update detection matches what VS Code would offer: it respects the installed
**channel** (a stable install never sees a pre-release build) and the installed
**VS Code version** (a version whose `engines.vscode` exceeds it is not an
update). A sweep skips **disabled** extensions (read from VS Code's state DB);
name one to audit it anyway.

Downloads follow the installed **target platform** (e.g. `darwin-arm64`, read
from VS Code's install metadata): platform-specific extensions publish one
package per platform under the same version, so comparing the installed build
against a foreign platform's package reports false integrity findings. The
engine selects the Marketplace version entry, the Open VSX endpoint, and the
GitHub release asset for that platform, and falls back to a platform-neutral
package when none matches.

## Verdicts (priority, not a safety judgement)

- `CRITICAL`: conclusive. Integrity mismatch (signed manifest ≠ bytes, or
  published SHA-256 ≠ download), or a hidden-payload run (invisible-Unicode ≥ 8).
- `FLAGGED`: suspicious; investigate.
- `CLEAR`: nothing flagged. Low priority, not "safe": static checks are limited.
  A `verified` badge or registry presence earns no trust credit.

## Threat model → checks

| Incident (2024-2026) | Tactic | Check |
| --- | --- | --- |
| GlassWorm | invisible-Unicode payload, native-binary dropper | `hidden_payload`, `native_binary` |
| GlassWorm release swap | registry VSIX ≠ source release | `release_mismatch` |
| Open VSX token abuse / republish | altered bytes, re-publish | `integrity_mismatch`, `publisher_changed` |
| ETHcode | malicious dependency via PR | `dependency_added`, `credential_access` |
| Shai-Hulud | `postinstall` runs arbitrary code | `install_hook` |
| WhiteCobra | identity games, obfuscated stealer | `publisher_changed`, `obfuscated_code` |
| local tampering | on-disk files modified after install | `local_modified` |
| known-malicious | VS Code's synced blocklist flags the extension | `flagged_malicious` |

## Checks

| check | severity | trigger |
| --- | --- | --- |
| `flagged_malicious` | critical | the extension is on VS Code's synced malicious-extensions blocklist |
| `integrity_mismatch` | critical | signed manifest digests ≠ VSIX bytes, or Open VSX published SHA-256 ≠ download |
| `hidden_payload` | critical (run ≥ 8) / warn (≥ 4) | consecutive run of invisible code points (incidental emoji is a run of 1, ignored) |
| `obfuscated_code` | warn | `eval`/`Function` next to `atob`/`fromCharCode`/`codePointAt` in a changed file |
| `native_binary` | warn (newly added) / info (baseline) | bundled `.node/.dll/.dylib/.so/.exe` |
| `install_hook` | warn / info | npm `preinstall`/`install`/`postinstall` (dangerous body, newly added, or a dangerous bundled-dependency hook → warn) |
| `publisher_changed` | warn | installed publisher GUID ≠ Marketplace |
| `repository_changed` | warn | repository URL differs from the installed manifest |
| `dependency_added` | warn | new `package.json` dependency |
| `release_mismatch` | warn | GitHub release `.vsix` differs from the registry package |
| `local_modified` | warn / info | installed files differ from / match the registry copy (`--all`, single id) |
| `credential_access` | warn | changed file reads `.npmrc`/`id_rsa`/`*_TOKEN` |
| `removed_from_registry` | warn | not listed on Marketplace or Open VSX |
| `fetch_failed` | warn | a registry/GitHub download failed (a `hint` says how to retrieve it, often via `gh`) |
| `unsigned` | warn | no signature published |
| `signature_ok` / `checksum_ok` / `cross_source` / `diff_clean` / `network_or_process` / `bidi_control` / `size_jump` / `update_available` / `github_release` / `not_in_registries` / `signature_unverified` / `disabled` | info | evidence / context (`disabled` appears only when you name a disabled extension) |

## Signature verification (honest scope)

Recomputes the SHA-256 of every file (plus the whole-package seal) and compares
it to the signed `.signature.manifest` to detect tampering. Also checks Open
VSX's published SHA-256 and extracts the CMS signer name via `openssl`. Full
X.509 chain validation up to the Microsoft / Open VSX roots is out of scope, so
`signature_ok` means "the bytes match what was signed", not "the signer is
Microsoft". (Marketplace manifest keys are base64-encoded paths with digests
under `digests.sha256`.)

## Output

Written to `<work_dir>/report.json`, alongside the extracted payloads:

```jsonc
{
  "generated": "ISO-8601", "count": N, "disabled_skipped": N, "work_dir": "/.../vsix-supply-chain-scan-<ts>",
  "results": [{
    "id", "installed", "channel": "stable|pre-release", "latest", "update": bool,
    "audited": bool, "verdict": "CRITICAL|FLAGGED|CLEAR",
    "marketplace": {available,latest,verified,publisher_id,error},
    "openvsx":     {available,latest,verified,publisher_id,error},
    "findings": [{check,severity,title,detail?,path?,source?}],
    "artifacts": {installed_dir, marketplace{vsix,extracted}, openvsx{vsix,extracted},
                  github_repo, github_release_url, github_release{vsix,extracted}, changed_files[]},
    "hints": ["..."]
  }]
}
```

The engine sorts results CRITICAL → FLAGGED → CLEAR, findings most-severe first.
It populates `artifacts` and `hints` for audited extensions. `hints` include
prompts to web-search the version for reported issues and the latest
supply-chain attack techniques. Bring in current, external information before
judging.

## Network & sandbox

All HTTP is Python `urllib`, so it works under the OS sandbox without the `curl`
permission gate; TLS uses the OpenSSL CA bundle. GitHub is unauthenticated
(rate-limit → a `gh` hint, not a failure). The engine saves and extracts
downloaded packages under `<work_dir>` (sandbox-writable; `zipfile` blocks
zip-slip); `~/.vscode/extensions` is read-only.
