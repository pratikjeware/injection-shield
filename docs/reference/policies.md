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
on_direct_injection: block    # trusted user messages
on_indirect_injection: block  # untrusted content: tool output, retrieved documents
on_output_exfiltration: block # the model's answer and its tool-call arguments
```

Unknown keys are rejected. Actions are `allow` or `block`; `sanitize` (M4) and
`require_confirmation` (M5) are rejected until the layers that perform them
exist.

## Built-in policies

| Policy | `heuristics_block` | Acts on | Use when |
|---|---|---|---|
| `default` | 0.85 | high and critical signatures | Production traffic; false positives must stay rare |
| `strict` | 0.55 | medium, high and critical signatures | High-risk agents, or tuning in `monitor` mode |

Signature severities map to scores: low 0.3, medium 0.6, high 0.9,
critical 1.0. Scores below the threshold are still logged.

## Which content is judged under which rule

| Content | Scanned with rules for role | Policy rule |
|---|---|---|
| Untrusted message (any role) | `tool` | `on_indirect_injection` |
| Trusted user message | `user` | `on_direct_injection` |
| Trusted system or assistant message | not scanned | always `allow` |
| Response text and tool-call arguments | `assistant` | `on_output_exfiltration` |

## Effect by mode

| Mode | `action: block` means |
|---|---|
| `monitor` | Logged as `block`; the traffic is forwarded unchanged and the response carries `x-shield-action: allow`. |
| `enforce` | Request stage: the model is not called and the shield returns a `content_filter` completion. Response stage: the offending choice is replaced. The response carries `x-shield-action: block`. |
