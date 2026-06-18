# Contributing

## Principles

- **Standard library only, zero third-party dependencies.** The engine runs via
  `uv run --no-project` using PEP 723 inline metadata in each script. Do not add
  runtime dependencies.
- Keep the tool read-only toward the user's editor: it must never install,
  update, or remove extensions.

## Before opening a PR

- Run the offline tests: `./tests/run.sh`
- Run the linter and formatter: `uvx ruff check .` and `uvx ruff format --check .`
- Keep docs in sync: **English is the source of truth**; mirror any change into
  the matching `*.ja.md` file.

Tests must stay offline: no network access in tests or CI.
