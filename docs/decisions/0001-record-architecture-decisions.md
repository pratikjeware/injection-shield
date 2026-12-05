# 0001. Record architecture decisions

- Status: Accepted
- Date: 2026-12-05

## Context

AGENTS.md (A.5) requires an Architecture Decision Record for every
non-trivial choice, and A.1 requires design changes to the README to be
proposed through an ADR before they are implemented. Contributors include AI
coding agents that start each task without memory of earlier discussions, so
the reasons behind decisions must live in the repository.

## Decision

* ADRs live in `docs/decisions/NNNN-kebab-title.md`, numbered sequentially,
  and are listed in `docs/decisions/index.md` and the MkDocs navigation.
* Each ADR has Status, Date, Context, Decision, Alternatives considered and
  Consequences, using the template in the index.
* Accepted ADRs are not rewritten. A changed decision gets a new ADR that
  supersedes the old one, and the old one's status is updated to point at it.
* An ADR that changes the plan in README.md updates the README in the same
  pull request.

## Alternatives considered

* **Decisions in pull request descriptions only.** Hard to find later, and
  not versioned with the code they explain.
* **A single `DECISIONS.md` file.** Grows into a wall of text and invites
  silent edits to old decisions.

## Consequences

Each non-trivial PR carries a short extra document. In exchange, reviewers
and agents can check a change against recorded intent, and drift from the
README becomes visible.
