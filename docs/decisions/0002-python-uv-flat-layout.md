# 0002. Python 3.12, uv and a flat `shield` package

- Status: Accepted
- Date: 2026-12-05

## Context

AGENTS.md (A.3) mandates Python 3.12, `uv`, `pyproject.toml` as the single
source of configuration and a pinned lockfile. README section 6 lays the code
out as a top-level `shield/` package, while the distribution is called
`injection-shield`. A build backend is needed so the package installs into
the project environment and `importlib.metadata` can report its version.

## Decision

* `requires-python = ">=3.12,<3.13"` and `.python-version` pins 3.12, so
  every contributor and CI job uses the same minor version.
* `uv` (checked: 0.13.13) manages environments; `uv.lock` is committed and
  CI installs with `uv sync --locked`, which fails if the lock is stale.
* The build backend is `uv_build` (`>=0.13.13,<0.14`), configured with
  `module-name = "shield"` and `module-root = ""` to keep README's flat
  layout while publishing as `injection-shield` (published on PyPI as
  `injection-shield-proxy`; see ADR 0022).
* Development tools live in PEP 735 dependency groups: `dev` (lint, type,
  test, security tools) and `docs` (MkDocs). Both are default groups so
  `uv sync` gives a complete environment.
* Semgrep is not a project dependency. It is run with `uvx` at a pinned
  version (see ADR 0004) because its large dependency tree would constrain
  the project's own resolution.

## Alternatives considered

* **`src/` layout.** Guards against importing the working tree instead of
  the installed package, but contradicts README section 6. The flat layout
  is acceptable because tests run against the editable install that `uv`
  creates and doctests import the same module.
* **Hatchling backend.** Works, but `uv_build` is maintained with the tool
  we already depend on and needs less configuration.
* **Allowing Python 3.13+.** Some ML dependencies planned for M3 (ONNX
  Runtime, Transformers) lag new Python releases; widening the range is a
  later, deliberate decision.

## Consequences

One toolchain covers install, lock, run and build. The upper Python bound
must be raised deliberately when the ML stack supports a newer version.
