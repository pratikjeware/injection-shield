# 0005. MkDocs Material for documentation

- Status: Accepted
- Date: 2026-12-05

## Context

AGENTS.md (A.5) requires a `docs/` site built with MkDocs Material and a
`mkdocs build --strict` gate. When checked on 2026-12-05, MkDocs itself was
at 1.6.1, released in 2024 and not updated since, while Material for MkDocs
was at 9.8.2. Material 9.8.2 prints a notice at build time that **Material
for MkDocs reaches end of life on 5 May 2027**, with critical fixes and
security updates until then, and names Zensical (0.1.5 on PyPI), built by the
same team, as its maintained successor. Zensical reads an existing
`mkdocs.yml`.

## Decision

* Use `mkdocs>=1.6.1,<2` and `mkdocs-material>=9.8`, pinned in `uv.lock` in
  the `docs` dependency group.
* Build with `strict: true` and all link validation options set to `warn`,
  so broken links, anchors and pages missing from navigation fail the build.
* Mermaid diagrams use the `pymdownx.superfences` custom fence that Material
  renders natively, so no extra plugin is needed.
* Links from `docs/` to files outside it (README, AGENTS.md) are absolute
  GitHub URLs.

## Alternatives considered

* **Zensical.** The intended successor, but at version 0.1.x it is too early
  to rely on for a strict build gate.
* **Sphinx.** Mature, but AGENTS.md names MkDocs Material and the project's
  docs are Markdown-first.

## Consequences

The docs build depends on packages in maintenance-only mode, with a known
end of life. `pip-audit` watches them for vulnerabilities in the meantime.
**Revisit before 5 May 2027:** evaluate Zensical against the strict build
gate and supersede this ADR with a migration decision. Keeping the site
configuration plain (no third-party MkDocs plugins) keeps that migration
cheap. The build-time notice is informational and does not fail the strict
build.
