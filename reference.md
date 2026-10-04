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

Update detection matches what VS Code would offer, so it reads the
**Marketplace** only: it respects the installed **channel** (a stable install
never sees a pre-release build) and the installed **VS Code version** (a version
whose `engines.vscode` exceeds it is not an update). When the Marketplace lookup
fails, the update status is unknown (`"update": null`) and a `fetch_failed`
warning asks for a re-run; it is never reported as "no update". A sweep skips
**disabled** extensions (read from VS Code's state DB); name one to audit it
anyway.

Downloads follow the installed **target platform** (e.g. `darwin-arm64`, read
from VS Code's install metadata): platform-specific extensions publish one
package per platform under the same version, so comparing the installed build
against a foreign platform's package reports false integrity findings. The
engine selects the Marketplace version entry and the Open VSX build for that
platform, else a platform-neutral build of the same version, and never another
platform's build: when none fits, it reports `version_unlisted` (info) and
compares nothing. A GitHub release asset is used only when its own manifest
names the same extension, version, and platform. It never substitutes another
version.

## Sources

- **Marketplace**: the package VS Code installs. Update diffs and the
  local-tampering check compare against it.
- **Open VSX**: audited as a package of its own, because compromises have been
  confined to Open VSX (a stolen publisher token pushing a release to one
  registry only), an early sign of a takeover. The engine audits the same
  version as the Marketplace candidate when Open VSX publishes it (compared byte
  for byte, `cross_source`), otherwise Open VSX's own newest build on the
  installed channel (`version_unlisted` info). Whenever its payload differs from
  the Marketplace build, it is content-scanned; those findings carry
  `source: "openvsx"` and an `Open VSX:` title prefix. A version only Open VSX
  lists, newer than anything on the Marketplace, is flagged
  (`openvsx_only_version`) and triggers an audit even without an update.
- **GitHub**: the release `.vsix` for the version, else the bare tag (many
  repositories tag without publishing releases), as a cross-check. A
  repository can publish several extensions, and asset names spell platforms
  many ways (`macOS-arm64`, `osx-arm64`, `darwin-arm64`), so the engine reads
  the `<Identity>` of each `.vsix` asset's `extension.vsixmanifest` with HTTP
  Range requests and compares only the asset whose extension ID, version, and
  target platform match.

Every comparison covers what VS Code actually installs: each archive entry
matching `^extension` (no trailing slash, so `extension.vsixmanifest` lands as
`.vsixmanifest`), every file type including binaries. The root `package.json` is
compared as JSON without the `__metadata` block VS Code adds at install time.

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
| GlassWASM | payload hidden in a WebAssembly module | `native_binary` |
| GlassWorm release swap | registry VSIX ≠ source release | `release_mismatch` |
| Open VSX token abuse / republish | altered bytes, re-publish, a release pushed to Open VSX only | `integrity_mismatch`, `publisher_changed`, `openvsx_only_version` |
| pulled release | a version withdrawn after a malware report | `version_unlisted` |
| ETHcode | malicious dependency via PR | `dependency_added`, `credential_access` |
| Shai-Hulud | `postinstall` runs arbitrary code | `install_hook` |
| WhiteCobra | identity games, obfuscated stealer | `publisher_changed`, `obfuscated_code` |
| local tampering | on-disk files modified after install, or executable files added | `local_modified`, `local_extra` |
| known-malicious | VS Code's synced blocklist flags the extension | `flagged_malicious` |

## Checks

| check | severity | trigger |
| --- | --- | --- |
| `flagged_malicious` | critical | the extension is on VS Code's synced malicious-extensions blocklist |
| `integrity_mismatch` | critical | signed manifest digests ≠ VSIX bytes, or Open VSX published SHA-256 ≠ download |
| `hidden_payload` | critical (run ≥ 8) / warn (≥ 4) | consecutive run of invisible code points (incidental emoji is a run of 1, ignored) |
| `obfuscated_code` | warn | `eval`/`Function` next to `atob`/`fromCharCode`/`codePointAt` in a changed file |
| `native_binary` | warn (newly added) / info (changed, or baseline) | bundled `.node/.dll/.dylib/.so/.exe/.wasm`, or any file with a Mach-O / ELF / PE / WebAssembly header |
| `install_hook` | warn / info | npm `preinstall`/`install`/`postinstall` (dangerous body, newly added, or a dangerous bundled-dependency hook → warn) |
| `publisher_changed` | warn | installed publisher GUID ≠ Marketplace |
| `repository_changed` | warn | repository URL differs from the installed manifest |
| `dependency_added` | warn | new `package.json` dependency |
| `release_mismatch` | warn | the GitHub release `.vsix` that is this extension's build differs from the registry package in any file; the asset is chosen by the extension ID, version, and target platform in its `extension.vsixmanifest`, read with HTTP Range requests |
| `local_modified` | warn / info | installed files differ from / match the registry copy of the same version, every file (`--all`, named ids); the detail counts modified and missing files |
| `local_extra` | warn / info | files only on disk, grouped by the directory the registry copy lacks. Executable ones (code, scripts including `.pyc`, native or WebAssembly binaries, shebang files) are not covered by the registry signature, such as a runtime an extension downloads and unpacks or a dropped payload (warn); others, such as caches an extension writes into its own directory, are context (info) |
| `credential_access` | warn | changed file reads `.npmrc`/`id_rsa`/`*_TOKEN` |
| `removed_from_registry` | warn | not listed on Marketplace or Open VSX |
| `version_unlisted` | warn (Marketplace) / info (Open VSX, or no build for the platform) | the Marketplace no longer lists the installed version (versions are pulled after malware reports) / Open VSX does not publish the version, so its own newest build is audited instead / the Marketplace lists the version but has no build for the installed platform (nor a platform-neutral one), so its package is not compared |
| `openvsx_only_version` | warn | Open VSX publishes a version the Marketplace does not list, newer than its latest |
| `fetch_failed` | warn | a Marketplace or Open VSX lookup or download failed (metadata, VSIX, signature, checksum); a failure is never reported as an absent asset, and a `hint` says how to retry |
| `github_unchecked` | info | the GitHub cross-check could not finish (API quota, network, unreadable release assets); like an extension with no repository, it does not raise the verdict, and a `hint` gives the `gh` command to finish it |
| `unsigned` | warn | no signature published |
| `signature_ok` / `checksum_ok` / `cross_source` / `diff_clean` / `network_or_process` / `bidi_control` / `size_jump` / `update_available` / `github_release` / `signature_unverified` / `disabled` | info | evidence / context (`disabled` appears only when you name a disabled extension) |

## Signature verification (honest scope)

Recomputes the SHA-256 of every file (plus the whole-package seal) and compares
it to the signed `.signature.manifest` to detect tampering. Also checks Open
VSX's published SHA-256 and extracts the CMS signer name via `openssl`. Full
X.509 chain validation up to the Microsoft / Open VSX roots is out of scope, so
`signature_ok` means "the bytes match what was signed", not "the signer is
Microsoft". (Marketplace manifest keys are the base64 of each entry name's bytes
as stored in the archive, matched byte for byte, with digests under
`digests.sha256`.)

## Output

Written to `<work_dir>/report.json`, alongside the extracted payloads:

```jsonc
{
  "generated": "ISO-8601", "count": N, "disabled_skipped": N, "work_dir": "/.../vsix-supply-chain-scan-<ts>",
  "results": [{
    "id", "installed", "channel": "stable|pre-release", "latest",
    "update": bool | null,  // null: the Marketplace lookup failed, status unknown
    "audited": bool, "verdict": "CRITICAL|FLAGGED|CLEAR",
    "marketplace": {available,latest,verified,publisher_id,error},
    "openvsx":     {available,latest,verified,publisher_id,error},
    "findings": [{check,severity,title,detail?,path?,source?}],
    "artifacts": {installed_dir, marketplace{vsix,extracted},
                  openvsx{vsix,extracted,changed_files[]?},  // changed_files: Open VSX build vs installed
                  github_repo, github_release_url, github_release{vsix,extracted},
                  github_tag{tag,sha,url},  // a tag without a release
                  changed_files[]},  // every file type, binaries included; vs the registry copy:
                                     // modified files and executable files only on disk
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
permission gate; TLS uses the OpenSSL CA bundle. urllib sends
`Connection: close` with every request, so the server closes the connection
right after the response, and some paths (the sandbox proxy among them) then
drop the tail of the response (an `IncompleteRead`). The engine leaves the
header out and uses HTTP/1.1 persistent connections, which end each response
by its length instead. Transient failures are retried with capped backoff, and
package downloads resume from the received offset with HTTP Range requests (the
Marketplace CDN, Open VSX, and GitHub release hosts all answer them).

GitHub is unauthenticated (60 API requests per hour): a version costs one
request when its release is on the first releases page, and up to three when
the engine falls back to the tag list. Reading release asset identities goes to
the release asset host and costs no API quota. When the quota runs out, each
affected extension gets `github_unchecked` with the reset time, and the summary
line says how many extensions skipped the cross-check. The `gh` commands in
`hints` use gh's own login and quota.

The engine saves and extracts downloaded packages under `<work_dir>`
(sandbox-writable; `zipfile` blocks zip-slip); `~/.vscode/extensions` is
read-only.
