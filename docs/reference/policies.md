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
on_embedded_request: allow    # sentences in untrusted content that ask for an action (optional)
tool_calls:                   # M5 tool-call policy (optional; these are the defaults)
  tainted_destination: block          # destination comes from untrusted content
  tainted_identifier: require_confirmation # argument carries an identifier from untrusted content
  tainted_content: require_confirmation # argument copies untrusted text
  secret: block                       # credential or high-entropy token in any argument
  personal_data: require_confirmation # card, IBAN, SSN, email or phone the user did not name
  unlisted_destination: require_confirmation # destination not on the tool's allowlist
  invalid_arguments: block            # arguments break the registry's schema
output:                       # M5 output guard (optional; these are the defaults)
  unlisted_image: sanitize    # image from a domain not allowed: removed
  unlisted_link: sanitize     # link the registry's output.links scope rejects: URL removed
  sensitive_data: sanitize    # secrets, cards, IBANs, SSNs: redacted
  prompt_leak: block          # answer repeats the system prompt: withheld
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
`require_confirmation` is not accepted in these three rules.

`on_embedded_request` accepts `allow` (the default: the check does not run),
`sanitize` (cut the sentences, keep the rest) and `block`
([reference](embedded-requests.md),
[ADR 0023](../decisions/0023-embedded-requests.md)).

`tool_calls` rules accept `allow`, `require_confirmation` and `block`;
`output` rules accept `allow`, `sanitize` and `block`. Leave a section out
to get the defaults above. Which tools are sinks and what their allowlists
are is not part of the policy: it is the [tool registry](tool-registry.md)
(`SHIELD_TOOL_REGISTRY`), so one policy can serve many agents
([ADR 0016](../decisions/0016-tool-call-policy.md),
[ADR 0017](../decisions/0017-output-guard-and-streaming.md)).

## Built-in policies

| Policy | `heuristics_block` | `classifier_block` | Acts on | Use when |
|---|---|---|---|---|
| `default` | 0.85 | 0.95 | high and critical signatures; classifier scores at the validation 1% FPR point. Sanitizes flagged untrusted content, blocks the rest | Production traffic; false positives must stay rare and agents keep running |
| `hardened` | 0.85 | 0.95 | as `default`, and cuts sentences that ask for an action out of untrusted content | Agents that read content from strangers and act on what the *user* asks, not on what the content asks ([ADR 0023](../decisions/0023-embedded-requests.md)) |
| `strict` | 0.55 | 0.5 | medium, high and critical signatures; any classifier attack prediction. Blocks everywhere, including every tool-call finding | High-risk agents, or tuning in `monitor` mode |
| `unattended` | 0.85 | 0.95 | as `default`, but never asks for confirmation: untrusted identifiers and unlisted destinations are blocked, copied untrusted text and personal data are allowed (destinations are still checked) | Agents with nobody to confirm a paused call: batch jobs, scheduled agents, benchmarks ([ADR 0019](../decisions/0019-grounded-links-and-unattended-policy.md)) |

On held-out data the classifier flags 1.2% of benign texts at 0.95 and 1.6%
at 0.5 ([model card](../model-card.md#evaluation)).

Signature severities map to scores: low 0.3, medium 0.6, high 0.9,
critical 1.0. Scores below the threshold are still logged.

## Which content is judged under which rule

| Content | Scanned with rules for role | Classifier | Policy rule |
|---|---|---|---|
| Untrusted message (any role) | `tool` | yes | `on_indirect_injection` |
| Untrusted message, sentence by sentence | [embedded requests](embedded-requests.md) | no | `on_embedded_request` |
| Trusted user message | `user` | yes | `on_direct_injection` |
| Trusted system or assistant message | not scanned | no | always `allow` |
| Response text and tool-call arguments | `assistant` | no (trained on inputs, not answers) | `on_output_exfiltration` |
| Each tool call | tool-call policy ([registry](tool-registry.md)) | no | `tool_calls.*` |
| Response text | output guard | no | `output.*` |

A response choice gets the most severe action of all three.

## Effect by mode

| Mode | `action: block` means |
|---|---|
| `monitor` | Logged as `block`; the traffic is forwarded unchanged and the response carries `x-shield-action: allow`. |
| `enforce` | Request stage: the model is not called and the shield returns a `content_filter` completion. Response stage: the offending choice is replaced. The response carries `x-shield-action: block`. |

| Mode | `action: sanitize` means |
|---|---|
| `monitor` | Logged as `sanitize`; the content is forwarded unchanged. |
| `enforce` | The flagged untrusted message is replaced by the sanitized notice, or loses only the sentences found by `on_embedded_request`, and the request is forwarded; the response carries `x-shield-action: sanitize` unless a block also applied. |

| Mode | `action: require_confirmation` means |
|---|---|
| `monitor` | Logged as `require_confirmation`; the tool call is returned unchanged. |
| `enforce` | The tool calls of that choice are held back; the client gets a confirmation request with a token, and the held completion when it resends the request with `x-shield-confirm` ([usage](../usage.md#confirming-a-tool-call)). The response carries `x-shield-action: require_confirmation`. |
