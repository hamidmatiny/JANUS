# ADR-0003: Python toolchain and core libraries

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

The project requires Python 3.12, reproducible dependency resolution, strict typing, linting and
≥85 % coverage enforced in CI, at zero cost.

## Options

- Dependency management: **uv** vs Poetry vs pip-tools.
- Lint/format: **ruff** (lint + format) vs flake8 + black + isort.
- Typing: **mypy --strict** vs pyright.
- CLI: **Typer** vs Click vs argparse.
- Models/validation: **Pydantic v2** vs dataclasses + manual validation vs attrs.

## Decision

- **uv** with a committed `uv.lock`, a `dev` dependency group, the hatchling build backend and a
  `src/` layout. CI runs `uv sync --locked`, so the lockfile is authoritative.
- **ruff** for both lint and format, with a broad rule set (`E,F,W,I,B,UP,N,SIM,RUF,S,PTH,ANN,C4,PT`).
- **mypy --strict** on `src/` with the Pydantic mypy plugin.
- **pytest + pytest-cov** with `--cov-fail-under=85` in `pyproject.toml`, so a plain `pytest`
  enforces coverage both locally and in CI.
- **Typer** for the CLI (type-hint driven, consistent with strict typing).
- **Pydantic v2** for every inter-stage model and for validating the rules file. Free JSON
  (de)serialisation also feeds `ScanResult` persistence and the FastAPI layer later.
- **PyYAML** (`safe_load` only) for rules and user config.
- Distribution name `janus-pqc` (the import package is `janus`). The PyPI name `janus` is
  already taken by an unrelated asyncio queue library.
- License: MIT (permissive, short, compatible with every dependency used).

## Consequences

- One fast tool for env + lock, and one for lint + format, keeps CI simple.
- Strict mypy will occasionally need `cast`/narrowing around untyped third-party libraries
  (tree-sitter, pyelftools). Isolate these behind typed adapters rather than loosening
  the global config.
- Do not install the unrelated `janus` PyPI package in the same environment, because the import
  names would collide.
