# Policy reference

A policy turns verdict scores into actions. Select one with `SHIELD_POLICY`:
a built-in name or the path of a YAML file. Design:
[ADR 0011](../decisions/0011-policy-and-enforcement.md).

## Format

```yaml
name: default                 # kebab-case, logged in every event's "policy"
description: Block high and critical signature matches in every context.
thresholds:
  heuristics_block: 0.85      # act when a heuristics verdict scores at least this
  classifier_block: 0.95      # act when the classifier's attack score reaches this
on_direct_injection: block    # trusted user messages
on_indirect_injection: sanitize # untrusted content: tool output, retrieved documents
on_output_exfiltration: block # the model's answer and its tool-call arguments
```

A verdict triggers the policy rule when **any** layer reaches its own
threshold. `classifier_block` (0.5 to 1.0) is optional: leave it out and the
classifier, if loaded, only logs. The classifier runs only when
`SHIELD_CLASSIFIER_DIR` points at an exported bundle
([configuration](../configuration.md), [ADR 0014](../decisions/0014-classifier-layer.md)).

Unknown keys are rejected. Actions are `allow` and `block` in every context,
and `sanitize` for `on_indirect_injection` only: the flagged untrusted
message is replaced by a fixed notice and the request still reaches the
model ([text](spotlighting.md#sanitized-content),
[ADR 0015](../decisions/0015-spotlighting-and-sanitize.md)).
`require_confirmation` (M5) is rejected until the layer that performs it
exists.

## Built-in policies

| Policy | `heuristics_block` | `classifier_block` | Acts on | Use when |
|---|---|---|---|---|
| `default` | 0.85 | 0.95 | high and critical signatures; classifier scores at the validation 1% FPR point. Sanitizes flagged untrusted content, blocks the rest | Production traffic; false positives must stay rare and agents keep running |
| `strict` | 0.55 | 0.5 | medium, high and critical signatures; any classifier attack prediction. Blocks everywhere | High-risk agents, or tuning in `monitor` mode |

On held-out data the classifier flags 1.2% of benign texts at 0.95 and 1.6%
at 0.5 ([model card](../model-card.md#evaluation)).

Signature severities map to scores: low 0.3, medium 0.6, high 0.9,
critical 1.0. Scores below the threshold are still logged.

## Which content is judged under which rule

| Content | Scanned with rules for role | Classifier | Policy rule |
|---|---|---|---|
| Untrusted message (any role) | `tool` | yes | `on_indirect_injection` |
| Trusted user message | `user` | yes | `on_direct_injection` |
| Trusted system or assistant message | not scanned | no | always `allow` |
| Response text and tool-call arguments | `assistant` | no (trained on inputs, not answers) | `on_output_exfiltration` |

## Effect by mode

| Mode | `action: block` means |
|---|---|
| `monitor` | Logged as `block`; the traffic is forwarded unchanged and the response carries `x-shield-action: allow`. |
| `enforce` | Request stage: the model is not called and the shield returns a `content_filter` completion. Response stage: the offending choice is replaced. The response carries `x-shield-action: block`. |

| Mode | `action: sanitize` means |
|---|---|
| `monitor` | Logged as `sanitize`; the content is forwarded unchanged. |
| `enforce` | The flagged untrusted message is replaced by the sanitized notice and the request is forwarded; the response carries `x-shield-action: sanitize` unless a block also applied. |
