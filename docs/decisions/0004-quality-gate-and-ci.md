# 0004. Quality gate and CI design

- Status: Accepted
- Date: 2026-12-05

## Context

AGENTS.md (A.4) lists ten quality gates that must pass locally and in CI
before merge, and asks for pre-commit hooks and a GitHub Actions workflow in
M0. Gate commands drift easily when they are written twice, once for local
use and once in CI. As a security project, the CI pipeline itself must not
be an easy supply-chain target.

## Decision

* `scripts/quality_gate.sh` is the single definition of every gate. CI runs
  it once per gate in a matrix job, so failures are reported per gate while
  the commands stay identical to local runs.
* Tool versions (checked 2026-12-05): ruff 0.17.6, mypy 2.4.1, pytest 9.2.0,
  pytest-cov 7.1.0, bandit 1.9.4, pip-audit 2.10.1, deptry 0.25.1,
  pre-commit 4.7.0, semgrep 1.188.0, gitleaks 8.30.1. Python tools are
  pinned through `uv.lock`; semgrep is pinned in the script and run with
  `uvx`; gitleaks is pinned in pre-commit and through the CI action.
* **Coverage:** 85% overall and 95% on `shield/core`, with branch coverage.
* **Dependency audit:** `pip-audit` audits a hashed `uv export` of every
  dependency group with `--require-hashes --disable-pip --strict`, so it
  checks exactly what the lockfile installs.
* **Secrets:** gitleaks scans staged files in pre-commit and the full git
  history in CI (`gitleaks/gitleaks-action` v3, free for personal accounts).
* **Supply chain:** all third-party GitHub Actions are pinned to commit SHAs
  with the version in a comment; pre-commit hook revisions are frozen to
  SHAs; the workflow runs with `permissions: contents: read` and checkout
  does not persist credentials.
* `pytest` runs with `filterwarnings = error` and `--doctest-modules`, so
  docstring examples are tested and deprecations surface immediately.
* `ruff` enables pydocstyle (Google convention), annotations, bandit rules,
  McCabe complexity (max 10) and pylint's statement limit (50) to enforce
  AGENTS.md A.3. The only per-file ignores are for tests, each explained in
  `pyproject.toml`.

## Alternatives considered

* **Gate commands only in the workflow file.** Simple, but local runs would
  drift from CI.
* **A Makefile.** Equivalent, but adds a tool that is not installed on every
  machine; a bash script with `set -euo pipefail` is enough.
* **Semgrep as a dev dependency.** Its dependency pins would constrain the
  project's resolution.
* **Semgrep's container image.** Works, but the `uvx` route uses the same
  version locally and in CI with no Docker requirement.
* **Tag-pinned actions (`@v7`).** Tags are mutable; SHAs are not.

## Consequences

Contributors run one script to know whether CI will pass. The `semgrep` gate
needs network access to the Semgrep registry and the `secrets` gate needs
the gitleaks binary locally. Pinned SHAs need periodic updates (for example
`pre-commit autoupdate --freeze`, and Dependabot or manual updates for
actions).
