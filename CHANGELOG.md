# Changelog

## [1.2.0] - 2026-10-01

- Report a failed fetch as `fetch_failed` instead of mistaking it for absence:
  a signature that could not be downloaded is no longer `unsigned`, a failed
  checksum or Open VSX version lookup is no longer silent, and a failed
  Marketplace lookup leaves the update status unknown (`"update": null`)
  instead of "no update" (it no longer reads as "side-loaded" either).
- Take update status from the Marketplace only, as VS Code does; the Open VSX
  fallback read the `latest` / `pre-release` alias keys as versions.
- Never substitute another version: an unlisted version yields no package
  instead of the registry's latest, which compared e.g. Marketplace 1.14.0
  against Open VSX 1.6.6. A version the Marketplace no longer lists is flagged
  (`version_unlisted`).
- Never substitute another platform's build either: with no build for the
  installed platform (nor a platform-neutral one), the Marketplace no longer
  falls back to its first entry and Open VSX no longer accepts the arbitrary
  platform's build its plain endpoint serves; the Marketplace case is reported
  as `version_unlisted` (info).
- Audit Open VSX as a package of its own: content-scan its build whenever its
  payload differs from the Marketplace build (findings prefixed `Open VSX:`),
  fall back to its own newest build on the installed channel when it lacks the
  candidate version, and flag a version only Open VSX lists
  (`openvsx_only_version`).
- Compare what VS Code actually installs: every file type (binaries were
  excluded from `changed_files`, `local_modified`, and `release_mismatch`),
  entries matching `^extension` as VS Code extracts them (`.vsixmanifest`,
  `extensionX/...`), and the root `package.json` without VS Code's
  `__metadata`.
- Detect native binaries by Mach-O / ELF / PE / WebAssembly header as well as
  extension, add `.wasm`, and list changed binaries.
- Stop responses from being cut off: urllib sends `Connection: close`, and
  on some paths (a sandbox proxy among them) the tail of the response was
  then dropped; requests now use HTTP/1.1 persistent connections. Transient
  failures are retried up to 3 times with capped backoff, and package
  downloads resume with HTTP Range requests.
- Match Marketplace signature manifest keys to archive entries by their stored
  name bytes. A name with a non-printable character (U+202F in macOS
  screenshot names) was reported missing, a false `integrity_mismatch`.
- Choose the GitHub release asset by the extension ID, version, and target
  platform in its `extension.vsixmanifest`, read with HTTP Range requests,
  instead of by file name. A release of another extension with the same
  version number (cpptools for the C/C++ extension pack) is reported as
  such rather than as `release_mismatch`.
- Report files only on disk as `local_extra`, grouped by the directory the
  registry copy lacks, instead of as `local_modified`: executable ones (a
  runtime an extension downloads and unpacks, or a dropped payload) warn as
  unsigned code, and others (caches an extension writes into its own
  directory) are info. `local_modified` now covers modified and missing files.
- Look GitHub versions up as a release, else a bare tag (repositories that tag
  without releasing). A GitHub cross-check that cannot finish, such as on an
  exhausted API quota, is `github_unchecked` (info) with the reset time
  instead of a `fetch_failed` warning, and the summary counts the extensions
  that skipped it.

## [1.1.0] - 2026-07-10

- Fetch registry packages for the installed target platform (e.g.
  `darwin-arm64`). Platform-specific extensions publish one package per
  platform under the same version; comparing the installed build against a
  foreign platform's package produced false `local_modified` and cross-source
  findings. The engine now selects the Marketplace version entry, the Open VSX
  endpoint, and the GitHub release asset for the installed platform.
- Accept multiple extension ids on the command line
  (`vsix-supply-chain-scan a.b c.d ...`) and deep-audit each one.

## [1.0.0] - 2026-06-18

Initial public release.
