# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Content scanners over an extension's files.

With a baseline (the installed version) the code scanners look only at changed
files; without one they scan everything. Absolute red flags (hidden-payload
runs, native binaries, install hooks) are reported either way.
"""

from __future__ import annotations

import json
import os
import re

import package
from models import CRITICAL, INFO, WARN, Finding

_CODE_EXT = {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
# .pyc included: replacing bytecode changes what runs while the .py stays intact.
_SCRIPT_EXT = {".py", ".pyc", ".sh", ".ps1", ".bat", ".cmd"}
_NATIVE_EXT = {".node", ".dll", ".dylib", ".so", ".exe", ".wasm"}
# Executable formats recognised by content, so an extensionless binary
# (a bundled CLI, a Mach-O helper) is not missed.
_MACHO_MAGIC = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
_ELF_MAGIC = b"\x7fELF"
_WASM_MAGIC = b"\x00asm"
_MAX_READ = 16 * 1024 * 1024

# A long consecutive run of invisible code points encodes a hidden payload;
# incidental emoji variation selectors appear singly.
_RUN_WARN = 4
_RUN_CRITICAL = 8
_HANGUL_FILLER = 0x3164
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))

_EXEC = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(")
_DECODE = re.compile(
    r"atob\s*\(|fromCharCode|fromCodePoint|charCodeAt|codePointAt"
    r"|Buffer\.from\s*\([^)]*['\"]base64"
)
_CHILD = re.compile(r"child_process|\bexec(Sync|File)?\s*\(|\bspawn(Sync)?\s*\(")
_NET = re.compile(r"\bfetch\s*\(|https?\.(request|get)\s*\(|new\s+WebSocket|net\.connect|\baxios\b")
_CRED = re.compile(
    r"\.npmrc|\.git-credentials|id_rsa|id_ed25519|\.aws/credentials"
    r"|OVSX_PAT|NPM_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET"
)
_LIFECYCLE = ("preinstall", "install", "postinstall")
_DANGEROUS_SCRIPT = re.compile(
    r"curl\s|wget\s|\bsh\s|bash\s|powershell|pwsh|node\s+-e\b|node\s+--eval\b"
    r"|child_process|base64\s+-{1,2}d|--decode|eval\(|fromCharCode|https?://"
    r"|\.ps1\b|certutil|/dev/tcp",
    re.IGNORECASE,
)
_DEP_PKG_CAP = 4000


def _ext(path: str) -> str:
    return os.path.splitext(path)[1].lower()


def _is_code(path: str) -> bool:
    return _ext(path) in _CODE_EXT


def _is_executable_format(data: bytes) -> bool:
    """Mach-O (thin or fat), ELF, PE, or WebAssembly, judged by the header."""
    if data[:4] in _MACHO_MAGIC or data[:4] in (_ELF_MAGIC, _WASM_MAGIC):
        return True
    if data[:2] == b"MZ" and len(data) >= 0x40:
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        return data[pe_offset : pe_offset + 4] == b"PE\x00\x00"
    return False


def _is_native(tree, rel: str) -> bool:
    if _ext(rel) in _NATIVE_EXT:
        return True
    try:
        return _is_executable_format(tree.read(rel))
    except (OSError, KeyError):
        return False


def can_execute(tree, rel: str) -> bool:
    """Whether a file can run: JavaScript / TypeScript, a script, a native or
    WebAssembly binary (by extension or header), or a file with a shebang."""
    if _ext(rel) in _CODE_EXT | _SCRIPT_EXT | _NATIVE_EXT:
        return True
    try:
        data = tree.read(rel)
    except (OSError, KeyError):
        return False
    return data[:2] == b"#!" or _is_executable_format(data)


def _text(tree, rel: str) -> str | None:
    try:
        data = tree.read(rel)
    except (OSError, KeyError):
        return None
    return None if len(data) > _MAX_READ else data.decode("utf-8", "replace")


def _is_hidden(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF or cp == _HANGUL_FILLER


def _longest_run(text: str) -> tuple[int, int | None, int]:
    longest = run = 0
    longest_cp = None
    line = run_line = best_line = 1
    for ch in text:
        if ch == "\n":
            line += 1
        if _is_hidden(ord(ch)):
            if run == 0:
                run_line = line
            run += 1
            if run > longest:
                longest, longest_cp, best_line = run, ord(ch), run_line
        else:
            run = 0
    return longest, longest_cp, best_line


def _obfuscated_line(text: str) -> int | None:
    for match in _EXEC.finditer(text):
        window = text[max(0, match.start() - 160) : match.end() + 160]
        if _DECODE.search(window):
            return text.count("\n", 0, match.start()) + 1
    return None


def _changed_code(tree, baseline) -> list[str]:
    new_hashes = package.payload_hashes(tree)
    base_hashes = package.payload_hashes(baseline) if baseline else {}
    return [p for p, h in new_hashes.items() if _is_code(p) and base_hashes.get(p) != h]


def _deps(manifest: dict) -> set[str]:
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        block = manifest.get(key)
        if isinstance(block, dict):
            names |= set(block)
    return names


def _hooks(manifest: dict) -> dict[str, str]:
    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict):
        return {}
    return {h: scripts[h] for h in _LIFECYCLE if isinstance(scripts.get(h), str) and scripts[h].strip()}


def _dependency_hooks(tree) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    seen = 0
    for rel in tree.members():
        if rel == "package.json" or not rel.endswith("/package.json"):
            continue
        seen += 1
        if seen > _DEP_PKG_CAP:
            break
        try:
            scripts = json.loads(tree.read(rel)).get("scripts")
        except (OSError, KeyError, ValueError):
            continue
        if not isinstance(scripts, dict):
            continue
        for hook in _LIFECYCLE:
            body = scripts.get(hook)
            if isinstance(body, str) and _DANGEROUS_SCRIPT.search(body):
                hits.append((rel, hook))
                break
    return hits


def _total_size(tree) -> int:
    total = 0
    for rel in tree.members():
        try:
            total += len(tree.read(rel))
        except (OSError, KeyError):
            continue
    return total


# --------------------------------------------------------------------------- #
# Scanners
# --------------------------------------------------------------------------- #
def hidden_payload(tree) -> list[Finding]:
    findings: list[Finding] = []
    for rel in tree.members():
        if not _is_code(rel):
            continue
        text = _text(tree, rel)
        if text is None:
            continue
        run, cp, line = _longest_run(text)
        if run >= _RUN_CRITICAL:
            findings.append(
                Finding(
                    "hidden_payload",
                    CRITICAL,
                    f"run of {run} consecutive invisible Unicode code points",
                    detail=f"U+{cp:04X} near line {line}; payloads are encoded this way",
                    path=rel,
                    source="local",
                )
            )
        elif run >= _RUN_WARN:
            findings.append(
                Finding(
                    "hidden_payload",
                    WARN,
                    f"run of {run} consecutive invisible Unicode code points",
                    detail=f"U+{cp:04X} near line {line}; unusual for source",
                    path=rel,
                    source="local",
                )
            )
        bidi = sum(1 for ch in text if ord(ch) in _BIDI)
        if bidi:
            findings.append(
                Finding("bidi_control", INFO, f"{bidi} bidirectional control character(s)", path=rel, source="local")
            )
    return findings


def native_binaries(tree, baseline=None) -> list[Finding]:
    """Native and WebAssembly binaries: newly added ones are a dropper's shape
    (warn); changed ones are routine in updates but listed for review."""
    native = sorted(r for r in tree.members() if _is_native(tree, r))
    if not native:
        return []
    if baseline is None:
        return [
            Finding(
                "native_binary",
                INFO,
                f"ships {len(native)} native binary file(s)",
                detail="sample: " + ", ".join(native[:6]),
                source="local",
            )
        ]
    base_members = set(baseline.members())
    newly = [r for r in native if r not in base_members]
    changed = [r for r in native if r in base_members and tree.read(r) != baseline.read(r)]
    findings: list[Finding] = []
    if newly:
        findings.append(
            Finding(
                "native_binary",
                WARN,
                f"{len(newly)} native binary file(s) newly added",
                detail="inspect: " + ", ".join(newly[:6]),
                source="local",
            )
        )
    if changed:
        findings.append(
            Finding(
                "native_binary",
                INFO,
                f"{len(changed)} native binary file(s) changed",
                detail="compare against the upstream build: " + ", ".join(changed[:6]),
                source="local",
            )
        )
    return findings


def code_delta(tree, baseline=None) -> list[Finding]:
    findings: list[Finding] = []
    creds: list[str] = []
    netproc: list[str] = []
    for rel in _changed_code(tree, baseline):
        text = _text(tree, rel)
        if text is None:
            continue
        line = _obfuscated_line(text)
        if line is not None:
            findings.append(
                Finding(
                    "obfuscated_code",
                    WARN,
                    "dynamic execution reconstructed from encoded data",
                    detail=f"{rel}:{line} -- eval/Function near atob/fromCharCode/codePointAt; inspect this file",
                    path=rel,
                    source="local",
                )
            )
        if _CRED.search(text):
            creds.append(rel)
        elif _CHILD.search(text) or _NET.search(text):
            netproc.append(rel)
    if creds:
        findings.append(
            Finding(
                "credential_access",
                WARN,
                f"{len(creds)} file(s) access credentials or tokens",
                detail="review: " + ", ".join(creds[:8]),
                source="local",
            )
        )
    if netproc:
        findings.append(
            Finding(
                "network_or_process",
                INFO,
                f"{len(netproc)} file(s) use network or child_process",
                detail="sample: " + ", ".join(netproc[:8]),
                source="local",
            )
        )
    return findings


def dependencies(tree, baseline=None) -> list[Finding]:
    if baseline is None:
        return []
    added = sorted(_deps(tree.manifest()) - _deps(baseline.manifest()))
    if not added:
        return []
    return [
        Finding(
            "dependency_added",
            WARN,
            f"{len(added)} new dependency(ies) in package.json",
            detail="watch for typosquats: " + ", ".join(added[:20]),
            source="local",
        )
    ]


def size(tree, baseline=None) -> list[Finding]:
    if baseline is None:
        return []
    old, new = _total_size(baseline), _total_size(tree)
    if old and new > max(old * 3, old + 1_000_000) and new > 1_000_000:
        return [Finding("size_jump", INFO, f"package grew {old} -> {new} bytes", source="local")]
    return []


def install_hooks(tree, baseline=None) -> list[Finding]:
    findings: list[Finding] = []
    own = _hooks(tree.manifest())
    old_own = _hooks(baseline.manifest()) if baseline else {}
    flagged = {
        hook: body
        for hook, body in own.items()
        if _DANGEROUS_SCRIPT.search(body) or (baseline is not None and hook not in old_own)
    }
    if flagged:
        findings.append(
            Finding(
                "install_hook",
                WARN,
                f"package.json defines install hook(s): {', '.join(sorted(flagged))}",
                detail="; ".join(f"{h}: {b[:100]}" for h, b in list(flagged.items())[:3]),
                path="package.json",
                source="local",
            )
        )
    elif own:
        findings.append(
            Finding(
                "install_hook", INFO, f"package.json defines install hook(s): {', '.join(sorted(own))}", source="local"
            )
        )
    dep_hits = _dependency_hooks(tree)
    if dep_hits:
        findings.append(
            Finding(
                "install_hook",
                WARN,
                f"{len(dep_hits)} bundled dependency install-script(s) run shell/network commands",
                detail="; ".join(f"{p} [{h}]" for p, h in dep_hits[:6]),
                source="local",
            )
        )
    return findings


def scan(tree, baseline=None) -> list[Finding]:
    """Run every content scanner. ``baseline`` is the installed version, if any."""
    return (
        hidden_payload(tree)
        + native_binaries(tree, baseline)
        + code_delta(tree, baseline)
        + dependencies(tree, baseline)
        + size(tree, baseline)
        + install_hooks(tree, baseline)
    )
