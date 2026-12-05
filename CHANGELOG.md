# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
