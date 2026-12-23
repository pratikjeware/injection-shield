#!/usr/bin/env bash
# Run the InjectionShield quality gate (AGENTS.md section A.4).
#
# Usage:
#   scripts/quality_gate.sh            # run every gate in order
#   scripts/quality_gate.sh lint types # run only the named gates
#
# Gates: format lint types tests deps-unused audit bandit semgrep secrets docs
# Extra gate, not run by default or in CI: e2e (needs a local Ollama serving
# qwen3:8b; see docs/installation.md).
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
    types) uv run --frozen mypy --strict shield tests eval training ;;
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
      # On Linux the lock takes torch from PyTorch's CPU index as
      # `torch==X+cpu`, which PyPI does not list, so pip-audit --strict
      # cannot look it up. The +cpu wheel is the same torch release, so
      # audit it under its public version.
      sed -E 's/^(torch==[^ +]+)\+cpu/\1/' "$req" >"$req.pypi" && mv "$req.pypi" "$req"
      # orjson 3.13.0 (PYSEC-2026-4403 to 4406, heap overflow in dumps) has
      # no fixed release yet. It reaches the lock only through langgraph and
      # langsmith in the eval-only `agentdojo` and `demo` groups, never the
      # shield's runtime. Drop these ignores once a fixed orjson ships.
      # Pillow 13.0.0 (GHSA-rr9w-vmjp-9cg9: ImageMath INT32_MIN / -1 crash)
      # has no fixed release yet. It comes in through Streamlit and PyRIT;
      # nothing here or in Streamlit calls ImageMath. Drop the ignore when a
      # fix ships: https://github.com/pratikjeware/injection-shield/issues/16
      local ignores=(PYSEC-2026-4403 PYSEC-2026-4404 PYSEC-2026-4405 PYSEC-2026-4406
        GHSA-rr9w-vmjp-9cg9)
      uv run --frozen pip-audit --strict --disable-pip --require-hashes \
        "${ignores[@]/#/--ignore-vuln=}" -r "$req"
      ;;
    bandit) uv run --frozen bandit -c pyproject.toml -r shield eval training -ll ;;
    semgrep)
      uvx --from "semgrep==${SEMGREP_VERSION}" semgrep scan \
        --config p/python --error --metrics off shield tests eval
      ;;
    secrets) gitleaks git --redact --no-banner . ;;
    docs) uv run --frozen mkdocs build --strict ;;
    e2e) uv run --frozen pytest -q -m e2e tests/e2e ;;
    *)
      echo "unknown gate: $1 (expected one of: ${ALL_GATES[*]} e2e)" >&2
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
