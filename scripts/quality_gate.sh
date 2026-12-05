#!/usr/bin/env bash
# Run the InjectionShield quality gate (AGENTS.md section A.4).
#
# Usage:
#   scripts/quality_gate.sh            # run every gate in order
#   scripts/quality_gate.sh lint types # run only the named gates
#
# Gates: format lint types tests deps-unused audit bandit semgrep secrets docs
#
# CI calls this script gate by gate, so the commands here are the single
# source of truth for what "green" means locally and in GitHub Actions.
# `semgrep` and `secrets` need network access or the gitleaks binary; see
# docs/development.md.
set -euo pipefail

cd "$(dirname "$0")/.."

SEMGREP_VERSION="1.188.0"
ALL_GATES=(format lint types tests deps-unused audit bandit semgrep secrets docs)

run_gate() {
  case "$1" in
    format) uv run --frozen ruff format --check . ;;
    lint) uv run --frozen ruff check . ;;
    types) uv run --frozen mypy --strict shield tests ;;
    tests)
      uv run --frozen pytest -q --cov --cov-report=term-missing --cov-fail-under=85
      # The detection and scoring core carries a higher bar (AGENTS.md A.4).
      uv run --frozen coverage report --include='shield/core/*' --fail-under=95
      ;;
    deps-unused) uv run --frozen deptry . ;;
    audit)
      local req
      req="$(mktemp)"
      trap 'rm -f "$req"' RETURN
      uv export --frozen --all-groups --no-emit-project --format requirements-txt -q -o "$req"
      uv run --frozen pip-audit --strict --disable-pip --require-hashes -r "$req"
      ;;
    bandit) uv run --frozen bandit -c pyproject.toml -r shield -ll ;;
    semgrep)
      uvx --from "semgrep==${SEMGREP_VERSION}" semgrep scan \
        --config p/python --error --metrics off shield tests
      ;;
    secrets) gitleaks git --redact --no-banner . ;;
    docs) uv run --frozen mkdocs build --strict ;;
    *)
      echo "unknown gate: $1 (expected one of: ${ALL_GATES[*]})" >&2
      return 2
      ;;
  esac
}

gates=("$@")
if [[ ${#gates[@]} -eq 0 ]]; then
  gates=("${ALL_GATES[@]}")
fi

for gate in "${gates[@]}"; do
  echo "==> ${gate}"
  run_gate "$gate"
done
echo "==> all requested gates passed: ${gates[*]}"
