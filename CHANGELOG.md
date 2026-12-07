# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- M1 OpenAI-compatible proxy (`shield.proxy`): `POST /v1/chat/completions`
  (non-streaming) and `GET /v1/models` forwarding to Ollama or any
  OpenAI-compatible upstream through an injected httpx2 client; OpenAI-shaped
  errors; request body, message count and session ID limits; upstream
  timeout; fails closed on unparseable upstream answers (ADR 0008).
- Provenance inference: `role=tool` is always untrusted with source
  `tool:<name>`; per-message `x-shield-provenance` and `x-shield-source`
  fields let clients downgrade other messages; the fields are stripped
  before forwarding.
- Monitor mode (`SHIELD_MODE=monitor`): every message and response is logged,
  nothing is blocked.
- NDJSON decision log (`shield.telemetry`): one event per inspected message
  and per response choice, content represented by SHA-256 only; diagnostic
  logging with an optional JSON format.
- Typed settings (`shield.config.ShieldSettings`, `SHIELD_*` variables,
  `.env.example`) and the `injection-shield serve` CLI.
- Demo LangGraph agent in `eval/demo_agent/` with fake `read_inbox`,
  `send_email`, `fetch_url`, `search_docs`, `run_shell` and
  `transfer_funds` tools, four scenarios with defanged indirect injections,
  and attack-effect scoring (ADR 0009).
- Tests: OpenAI SDK contract tests against a real uvicorn server, p95
  added-latency benchmark, and an opt-in `e2e` gate against a local Ollama.
- Docs: usage, configuration, demo agent, telemetry reference, ADRs 0008 and
  0009, M1 milestone report.

### Changed

- Quality gate: mypy, bandit and semgrep also cover `eval/`; coverage counts
  `shield` and `eval`; new `e2e` gate outside the default run.
- Runtime dependencies: FastAPI, httpx2, uvicorn, pydantic-settings, typer.
  New `demo` dependency group (LangGraph, LangChain) installed by default.

### Added (M0)

- Project scaffold: Python 3.12 package `shield` managed with uv, `uv.lock`,
  `uv_build` backend, MIT licence (ADR 0002, ADR 0007).
- Core domain types in `shield.core`: `Role`, `Provenance`, `Label`, `Layer`,
  `Action`, `Message`, `Verdict`, `Decision` and `default_provenance()`, with
  the provenance and explainability invariants (ADR 0003).
- Quality gate script `scripts/quality_gate.sh`, pre-commit hooks and a
  GitHub Actions CI workflow covering format, lint, types, tests and
  coverage, unused dependencies, dependency audit, bandit, semgrep, gitleaks
  and a strict docs build (ADR 0004).
- MkDocs Material documentation site: background research summary,
  architecture, threat model, sandbox definition, installation, development
  guide, core types reference, ADRs 0001–0007 and the M0 milestone report.
- `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` (Contributor
  Covenant 3.0).

### Changed

- README: the agent instructions appendix is replaced by a pointer to
  `AGENTS.md` (single source); references to sibling portfolio projects are
  removed; a sandbox section, development quickstart, status and licence are
  added; the OWASP reference is updated to the 2026 edition; the decision
  model and telemetry example use the `Label` enum and the
  `require_confirmation` action.
- AGENTS.md: points to `docs/sandbox.md` for the sandbox definition.
