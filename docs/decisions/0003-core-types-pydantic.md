# 0003. Core types as frozen, strict Pydantic models

- Status: Accepted
- Date: 2026-12-05

## Context

M0 asks for `Message`, `Provenance`, `Verdict` and `Decision` types (README
section 9). They cross every boundary in the system: the proxy parses them
from client JSON, layers produce them, the aggregator combines them, and
telemetry serialises them. A security product needs these values to be
validated where they are created, immutable once shared between concurrent
requests, and serialisable to the README's event schema.

## Decision

* Implement the types as Pydantic v2 models (checked: pydantic 2.14.4) with
  `ConfigDict(frozen=True, strict=True, extra="forbid")`.
* Closed sets are `StrEnum`s: `Role`, `Provenance`, `Label`, `Layer` and
  `Action`, so JSON carries plain strings and Python code gets type safety.
* `Verdict.score` is constrained to `[0.0, 1.0]` and rejects NaN and
  infinities. Thresholds belong to the policy, not to the layer.
* **Provenance invariant:** a `tool` message cannot be `trusted`. Other roles
  may be downgraded to `untrusted`. Rationale: tool output is the main
  indirect-injection carrier (Greshake et al.); letting a client upgrade it
  would let an attacker-influenced client bypass L2.
* **Explainability invariant:** a `Decision` whose action is not `allow`
  must contain at least one non-benign `Verdict`.
* Two deviations from the README sketch, with the README updated to match:
  `Verdict.label` is the `Label` enum instead of a free-form `str`, and the
  confirmation action is spelled `require_confirmation` everywhere (the
  telemetry example had `confirm`).
* Message size limits are **not** enforced in the type. Request body and
  message limits belong to the proxy (M1), where the HTTP layer can reject
  oversized input before it is parsed.

## Alternatives considered

* **Frozen `dataclasses`.** No dependency, but validation and JSON
  (de)serialisation would be hand-written, and FastAPI (M1) uses Pydantic
  anyway.
* **`attrs` with validators.** Similar trade-off to dataclasses, plus a
  second modelling library next to Pydantic.
* **Lax (non-strict) Pydantic.** Would accept `"0.9"` as a score or `1` as a
  string. Silent coercion at a security boundary hides client bugs.
* **Free-form `str` labels.** Flexible but typos become new categories in
  dashboards and Sigma rules.

## Consequences

Invalid values fail loudly with `pydantic.ValidationError` at construction.
Strict mode means Python callers must pass enum members (JSON input still
accepts the string values). Adding a new label, layer or action is an
explicit code change with tests, which is intended.
