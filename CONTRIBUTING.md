# Contributing to InjectionShield

Thanks for helping. This project is security software, so the bar for
correctness, tests and documentation is deliberately high.

## Before you start

* Read the [README](README.md) for the plan and milestones, and
  [AGENTS.md](AGENTS.md) for the rules every change follows (they apply to
  humans and AI coding agents alike).
* Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
* Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md),
  never in a public issue.

## Development setup

```bash
uv sync --locked
uv run pre-commit install --install-hooks
scripts/quality_gate.sh
```

Details, the gate table and how-to guides are in
[docs/development.md](docs/development.md).

## Pull requests

1. One milestone task per pull request, ideally under 400 changed lines.
2. Title in [Conventional Commits](https://www.conventionalcommits.org/)
   form: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`.
3. Restate the acceptance criteria from the README milestone in the
   description and show the evidence (test output, metrics).
4. Tests first or alongside, including at least one negative or edge case.
5. `scripts/quality_gate.sh` passes. No new suppressions (`# noqa`,
   `# type: ignore`, skips) without a one-line justification and a linked
   issue.
6. Docs and `CHANGELOG.md` updated in the same pull request; an ADR in
   `docs/decisions/` for any non-trivial decision.

## Test content and payloads

This repository contains prompt-injection test strings. Keep them short and
defanged, use canary secrets and reserved domains such as
`attacker.example`, and never commit real credentials, real exfiltration
endpoints or live malware. Anything that executes untrusted content runs in
the [sandbox](docs/sandbox.md).
