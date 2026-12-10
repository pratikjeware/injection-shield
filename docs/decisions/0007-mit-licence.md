# 0007. MIT licence

- Status: Accepted
- Date: 2026-12-05 (proposed), 2026-12-10 (accepted)

## Context

AGENTS.md (A.5) requires a `LICENSE` file, and the README's goals include a
PyPI-ready package and publishing results, but the README does not name a
licence. Without one, others cannot legally reuse the code.

## Decision

License the code under the MIT licence, declared in `pyproject.toml` with a
PEP 639 `license` expression and the `LICENSE` file.

The repository owner confirmed the choice on 2026-12-10.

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
