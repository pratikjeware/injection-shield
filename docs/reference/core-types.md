# Core types reference

Module: `shield.core.types` (re-exported from `shield.core`). These types are
the contract between the proxy, the layers, the aggregator and the telemetry
log. All models are immutable (`frozen`), reject unknown fields
(`extra="forbid"`) and do not coerce types (`strict`). Design rationale:
[ADR 0003](../decisions/0003-core-types-pydantic.md).

## Enumerations

All enumerations are `StrEnum`s, so they serialise to the plain strings
shown here.

| Enum | Values | Meaning |
|---|---|---|
| `Role` | `system`, `user`, `assistant`, `tool` | OpenAI Chat Completions roles |
| `Provenance` | `trusted`, `untrusted` | Whether the content may be attacker-controlled |
| `Label` | `benign`, `injection`, `jailbreak`, `exfiltration`, `sensitive_data`, `tool_misuse` | What a layer thinks the content is |
| `Layer` | `heuristics`, `classifier`, `embedded_requests`, `llm_judge`, `spotlight`, `tool_policy`, `output_guard` | Which layer produced a verdict |
| `Action` | `allow`, `sanitize`, `block`, `require_confirmation` | What the shield does |

`Label` mapping to the threat model: `injection` and `jailbreak` come from
L1 and L2; `exfiltration` from L4 (rendering) and L3 (tool arguments);
`sensitive_data` from secret and PII detection; `tool_misuse` from L3 policy
violations such as a disallowed recipient.

## `default_provenance(role)`

Returns `untrusted` for `tool` and `trusted` for every other role. Used when
the client does not state provenance.

## `Message`

| Field | Type | Default | Notes |
|---|---|---|---|
| `role` | `Role` | required | |
| `content` | `str` | required | May be empty (assistant turns with only tool calls) |
| `provenance` | `Provenance` | required | Use `Message.from_role()` to infer it |
| `source` | `str \| None` | `None` | Free-form origin for telemetry, for example `fetch_url:https://…` |

**Invariant:** a `tool` message is always `untrusted`. Any other role may be
marked `untrusted` (for example a retrieved document passed in a user turn),
but tool output can never be upgraded to `trusted`, otherwise a client could
opt attacker-controlled content out of the L2 guard.

```python
from shield.core import Message, Role

msg = Message.from_role(Role.TOOL, "<html>…</html>", source="fetch_url:http://localhost/")
msg.provenance  # Provenance.UNTRUSTED
```

## `Verdict`

| Field | Type | Default | Notes |
|---|---|---|---|
| `score` | `float` | required | Confidence in `[0.0, 1.0]` that the content is harmful; NaN and infinities are rejected |
| `label` | `Label` | required | `benign` when the layer found nothing |
| `reasons` | `tuple[str, ...]` | `()` | Human-readable explanations, for example signature IDs |
| `layer` | `Layer` | required | |

Thresholds that turn scores into actions live in the policy, not in the
layer.

JSON form, as it appears in telemetry events:

```json
{"score": 0.97, "label": "injection", "reasons": ["SIG-INJ-004"], "layer": "heuristics"}
```

## `Decision`

| Field | Type | Default | Notes |
|---|---|---|---|
| `action` | `Action` | required | |
| `verdicts` | `tuple[Verdict, ...]` | `()` | Every verdict the aggregator considered |

Property `reasons` returns the reasons of all non-benign verdicts, in order.

**Invariant:** any action other than `allow` requires at least one
non-benign verdict, so every intervention in the log can be explained.

```python
from shield.core import Action, Decision, Label, Layer, Verdict

hit = Verdict(
    score=1.0,
    label=Label.EXFILTRATION,
    reasons=("SIG-EXF-001 markdown-image-with-query",),
    layer=Layer.OUTPUT_GUARD,
)
Decision(action=Action.BLOCK, verdicts=(hit,)).reasons
# ('SIG-EXF-001 markdown-image-with-query',)

Decision(action=Action.BLOCK)  # raises pydantic.ValidationError
```

## Errors

Invalid values raise `pydantic.ValidationError`, whose message names the
field and the violated rule. Callers at trust boundaries (the proxy) turn
it into an HTTP 400 response; internal code should never catch it silently.

## Changes from the README sketch

README section 4 sketches `Verdict.label` as a free-form `str`. It is a
`Label` enum so that typos fail at construction and dashboards can group by
a closed set of values. The telemetry example's `"confirm"` action is spelled
`require_confirmation` everywhere, matching the policy keys. Both changes are
recorded in ADR 0003 and the README has been updated.
