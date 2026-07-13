# Changelog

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
