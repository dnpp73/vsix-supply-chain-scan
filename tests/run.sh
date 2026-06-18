#!/bin/sh
# Run the offline unit tests for the vsix-supply-chain-scan skill (no network required).
set -eu

here=$(unset CDPATH; cd -- "$(dirname -- "$0")" && pwd)
skill_dir=$(dirname -- "$here")

cd -- "$skill_dir"
exec uv run --no-project python -m unittest discover -s tests -t . "$@"
