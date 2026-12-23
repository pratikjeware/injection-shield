# Architecture Decision Records

Every non-trivial choice (library, algorithm, threshold, trade-off) is
recorded here as an ADR, following [ADR 0001](0001-record-architecture-decisions.md).
ADRs are immutable once accepted: to change a decision, add a new ADR that
supersedes the old one and update the old one's status.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-python-uv-flat-layout.md) | Python 3.12, uv and a flat `shield` package | Accepted |
| [0003](0003-core-types-pydantic.md) | Core types as frozen, strict Pydantic models | Accepted |
| [0004](0004-quality-gate-and-ci.md) | Quality gate and CI design | Accepted |
| [0005](0005-mkdocs-material.md) | MkDocs Material for documentation | Accepted |
| [0006](0006-sandbox-for-untrusted-content.md) | Sandbox for untrusted content | Accepted |
| [0007](0007-mit-licence.md) | MIT licence | Accepted |
| [0008](0008-proxy-and-telemetry.md) | Proxy design, provenance fields and the telemetry schema | Accepted (streaming refusal superseded by 0017) |
| [0009](0009-demo-agent.md) | Demo agent: a hand-built LangGraph loop with in-memory fake tools | Accepted |
| [0010](0010-normaliser-and-signature-engine.md) | Normaliser views and a YAML signature engine with ReDoS checks and fail-closed timeouts | Accepted |
| [0011](0011-policy-and-enforcement.md) | YAML policies per context, per-message decisions, blocks as `content_filter` completions | Accepted |
| [0012](0012-classifier-training-data.md) | Pinned public sources, splits by source or text hash, MinHash dedupe within a label, benign BIPIA twins, SPML injections excluded | Accepted |
| [0013](0013-training-on-the-mac.md) | Train DeBERTa-v3-small with a script on the Apple GPU; safetensors only; typed numpy helpers | Accepted |
| [0014](0014-classifier-layer.md) | int8 ONNX bundle with hash check, 512-token sliding windows with max score, optional `classifier_block` threshold | Accepted |
| [0015](0015-spotlighting-and-sanitize.md) | `SHIELD_SPOTLIGHT` modes with a per-request boundary, `sanitize` for indirect content, `developer` as `system` | Accepted (datamarking amended by 0019) |
| [0016](0016-tool-call-policy.md) | Tool registry YAML, unknown tools as sinks, hashed taint fingerprints, regex PII instead of Presidio, confirmation by replaying the stored answer | Accepted |
| [0017](0017-output-guard-and-streaming.md) | Output guard that edits rather than refuses, streaming with safe-boundary buffering | Accepted |
| [0018](0018-red-team-evaluation.md) | Red-team evaluation: garak as a separate tool, tool-effect scoring for PyRIT, full AgentDojo, generated custom suite, dev/holdout adaptive loop | Accepted |
| [0019](0019-grounded-links-and-unattended-policy.md) | Links in answers must be grounded, copied identifiers split from copied text, user-named values exempt from PII, an `unattended` policy, offline AgentDojo replay | Accepted |
| [0020](0020-dashboard-and-packaging.md) | Dashboard as an optional `shield.dashboard` extra with Altair charts, one hardened image for proxy and dashboard, PyPI-ready wheel | Accepted |
| [0021](0021-trusted-tool-output.md) | `trusted_output` lets a listed tool vouch for its output; AgentDojo is evaluated with its own tool registry; the 90% utility target is recorded as not met | Accepted |
| [0022](0022-pypi-trusted-publishing.md) | Releases go to PyPI from GitHub Actions with trusted publishing; no API token anywhere | Accepted |
| [0023](0023-embedded-requests.md) | The opt-in `hardened` policy cuts sentences that ask for an action out of untrusted content | Accepted |

## Template

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context
What forces are at play, and what problem needs a decision.

## Decision
What we chose, stated so it can be checked.

## Alternatives considered
Each option and why it lost.

## Consequences
What becomes easier, what becomes harder, and what to revisit.
```
