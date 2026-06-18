#!/bin/sh
#
# Entry point for the vsix-supply-chain-scan skill.
#
# Runs preflight checks (uv, the engine, the VS Code extensions directory, and
# an enumerable inventory) and prints LLM-friendly errors with a remediation for
# each, then hands off to the Python audit engine. Any argument is passed
# through as the extension id to deep-audit; with no argument every installed
# extension is audited.

set -eu

here=$(unset CDPATH; cd -- "$(dirname -- "$0")" && pwd)
engine="$here/scripts/cli.py"
ext_dir="$HOME/.vscode/extensions"

# fail <short reason> <why> <fix> -- structured, machine-readable, non-zero exit.
fail() {
  printf 'vsix-supply-chain-scan: PREREQUISITE FAILED: %s\n  Why: %s\n  Fix: %s\n' \
    "$1" "$2" "$3" >&2
  exit 1
}

# 1. uv runs the engine (the repo standard for Python; no direct python).
command -v uv >/dev/null 2>&1 || fail \
  "uv is not installed or not on PATH" \
  "the audit engine runs via 'uv run' (Python 3.11+, standard library only)" \
  "install uv (https://docs.astral.sh/uv/), then re-run /vsix-supply-chain-scan"

# 2. the engine must be present (guards a partial install).
[ -f "$engine" ] || fail \
  "audit engine not found at $engine" \
  "the skill files appear to be only partially installed" \
  "re-clone https://github.com/dnpp73/vsix-supply-chain-scan into ~/.claude/skills/vsix-supply-chain-scan, then retry"

# --help / -h only needs uv + the engine, not an installed editor.
case "${1:-}" in
  -h | --help)
    exec uv run --no-project "$engine" --help
    ;;
esac

# 3. the VS Code extensions directory must exist.
[ -d "$ext_dir" ] || fail \
  "VS Code extensions directory not found at $ext_dir" \
  "no VS Code install was detected; forks such as Cursor or VSCodium keep extensions elsewhere (~/.cursor/extensions, ~/.vscode-oss/extensions)" \
  "install VS Code and at least one extension, or point the skill at your fork's extensions directory"

# 4. an enumerable inventory: extensions.json (primary) or the 'code' CLI.
if [ ! -f "$ext_dir/extensions.json" ]; then
  command -v code >/dev/null 2>&1 || fail \
    "cannot enumerate extensions: no $ext_dir/extensions.json and no 'code' command" \
    "the engine reads extensions.json, and otherwise falls back to 'code --list-extensions'" \
    "open VS Code once to generate extensions.json, or install the 'code' shell command (Command Palette: 'Shell Command: Install code command in PATH')"
fi

# Preflight passed -- run the engine, passing through an optional extension id.
exec uv run --no-project "$engine" "$@"
