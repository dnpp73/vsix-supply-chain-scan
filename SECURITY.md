# Security Policy

## Reporting a vulnerability

Report security issues through GitHub's **Report a vulnerability** (the
repository's Security → Advisories tab), not a public issue.

## Scope and honest limits

This skill is a triage aid, not a scanner of record. Treat its output that way:

- A `CLEAR` verdict is a low-priority signal, not a safety guarantee. Static
  checks are limited; a `verified` badge or registry presence earns no trust.
  Investigate the emitted dossier before trusting an extension or update.
- `signature_ok` means the package bytes match the signed manifest. It does not
  prove the signer's identity: full X.509 chain validation up to the
  Microsoft / Open VSX roots is out of scope.
- The tool is read-only with respect to your editor: it never installs, updates,
  or removes anything. It only downloads candidate packages into a temporary
  work directory for inspection.
