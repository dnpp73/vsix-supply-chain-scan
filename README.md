English | [日本語](README.ja.md)

# vsix-supply-chain-scan

<p align="center">
  <a href="img/demo1_en.png"><img src="img/demo1_en.png" alt="Auditing extensions and investigating the findings it flags" width="49%"></a>
  <a href="img/demo2_en.png"><img src="img/demo2_en.png" alt="The triage report with per-extension verdicts" width="49%"></a>
</p>

A Claude Code skill that triages installed VS Code extensions for supply-chain
tampering and hands you a dossier to investigate.

## Why

A wave of attacks hit VS Code extensions and Open VSX in 2024-2026:
**GlassWorm** (invisible-Unicode payloads, native-binary droppers, a self-
propagating worm), **WhiteCobra**, **ETHcode** (a malicious dependency via PR),
**Shai-Hulud** (a `postinstall` worm), leaked Open VSX tokens, and the
demonstration that a "verified" badge is not an integrity proof.

## What it does

Checks each installed extension for an update that VS Code would offer (on its
stable or pre-release channel, compatible with the installed VS Code version)
and skips disabled extensions. For an extension with an update, it downloads and
extracts the candidate package and builds a dossier:

- **integrity**: recomputes every file's SHA-256 against the signed manifest
  (Marketplace and Open VSX) and checks the published checksum;
- **provenance**: publisher-GUID change, repository change, delisting, a pulled
  version, a version only Open VSX lists, and VS Code's malicious-extensions
  blocklist;
- **consistency**: Marketplace vs Open VSX vs the GitHub release;
- **content**: hidden-Unicode payloads, native binaries, install hooks,
  obfuscation, new dependencies, and a diff against the installed version.

It flags broadly and reports a priority verdict (`CRITICAL`, `FLAGGED`, or
`CLEAR`) with the extracted paths, changed files, and investigation hints
(including prompts to web-search the version for reported issues and current
attack techniques). It never updates or installs anything; the verdict ranks
priority and does not certify safety.

## Install

```sh
# personal (all projects)
git clone https://github.com/dnpp73/vsix-supply-chain-scan ~/.claude/skills/vsix-supply-chain-scan

# or per-project
git clone https://github.com/dnpp73/vsix-supply-chain-scan <project>/.claude/skills/vsix-supply-chain-scan
```

The directory name is the repository name `vsix-supply-chain-scan`; the slash
command is `/vsix-supply-chain-scan` (the `name` field in `SKILL.md`).

## Use

```
# audit extensions that have an update
/vsix-supply-chain-scan

# audit specific extensions
/vsix-supply-chain-scan ms-python.python eamodio.gitlens

# audit every installed extension (slow; checks local tampering)
/vsix-supply-chain-scan --all
```

`-v` adds finding details and progress. The engine writes
`<work_dir>/report.json` and extracts the downloaded packages under `<work_dir>`
for inspection (path printed on the last line).

## Requirements

`uv` (Python 3.11+, standard library only, no third-party dependencies) and,
optionally, `openssl` for the signer name. HTTP uses Python's `urllib`, so it
works under the Claude Code sandbox without a `curl` prompt.

## How it works

See **[reference.md](reference.md)** / **[reference.ja.md](reference.ja.md)** for
the checks, verdicts, output schema, and the honest scope of signature
verification: it checks manifest digests, not the full X.509 chain.

## Development

```sh
./tests/run.sh    # offline unit tests (no network)
```

Layout:

```
vsix-supply-chain-scan/
├── SKILL.md
├── vsix-supply-chain-scan.sh   # preflight checks, then runs the engine
├── README.md / README.ja.md
├── reference.md / reference.ja.md
├── scripts/
│   ├── cli.py                # entry point: argparse, modes, rendering
│   ├── audit.py              # per-extension orchestration + sweep
│   ├── checks.py             # content scanners
│   ├── package.py            # VSIX download / extract / hash / signature
│   ├── registry.py           # Marketplace / Open VSX / GitHub
│   ├── inventory.py          # installed extensions
│   └── models.py             # Finding / verdict / Result
└── tests/                    # offline unit tests
```
