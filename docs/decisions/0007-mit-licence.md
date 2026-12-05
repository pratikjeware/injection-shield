# 0007. MIT licence

- Status: Proposed
- Date: 2026-12-05

## Context

AGENTS.md (A.5) requires a `LICENSE` file, and the README's goals include a
PyPI-ready package and publishing results, but the README does not name a
licence. Without one, others cannot legally reuse the code.

## Decision

License the code under the MIT licence, declared in `pyproject.toml` with a
PEP 639 `license` expression and the `LICENSE` file.

This ADR is **Proposed** until the repository owner confirms the choice.

## Alternatives considered

* **Apache-2.0.** Adds an explicit patent grant, which matters more for
  organisations adopting the code. A reasonable choice if the owner prefers
  it; switching before the first release is cheap.
* **A copyleft licence (GPL-3.0, AGPL-3.0).** Discourages adoption of a
  drop-in security proxy by companies, which works against the project's
  portfolio and research goals.

## Consequences

Anyone may reuse the code with attribution. Third-party datasets keep their
own licences; the project stores download scripts, not the data (README
section 5).
