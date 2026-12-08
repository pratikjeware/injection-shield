# 0011 Policy, aggregation and enforcement

- Status: Accepted
- Date: 2026-12-07

## Context

With a layer that produces non-benign verdicts, the shield needs to turn
scores into actions, let operators tune that without code, and actually
enforce in `enforce` mode while `monitor` mode keeps logging only (ADR 0008
deferred `enforce` to this milestone). Agents talk to the shield through the
OpenAI API, so whatever a block looks like must not crash them.

## Decision

* **Policies are YAML** (`shield/policies/default.yaml`, `strict.yaml`, or any
  file via `SHIELD_POLICY`) with a name, a `heuristics_block` threshold and an
  action per context: `on_direct_injection` (trusted user messages),
  `on_indirect_injection` (untrusted content) and `on_output_exfiltration`
  (the model's answer and tool-call arguments). The default threshold 0.85
  acts on high and critical rules; `strict` (0.55) also acts on medium rules.
* **Only actions the shield can perform are accepted.** M2 supports `allow` and
  `block`. A policy asking for `sanitize` (M4) or `require_confirmation` (M5)
  is rejected at start-up instead of being silently downgraded.
* **Context follows provenance, not role.** Untrusted content is always judged
  as indirect injection, whatever its chat role. Trusted system and assistant
  messages are not scanned: the system prompt is the defender's own and
  earlier assistant turns were inspected when produced.
* **One decision per message.** Each request message gets its own decision
  and event; the request is blocked if any message is. Each response choice
  gets its own decision.
* **The aggregator takes every verdict** even though only heuristics exists,
  so the classifier and judge join in M3 without changing callers. All
  verdicts are logged, including those below the threshold.
* **A block is an ordinary completion.** In `enforce` mode a blocked request
  is answered by the shield with HTTP 200, one assistant message explaining
  the block and quoting the request id, and `finish_reason:
  "content_filter"`, the value OpenAI uses for its own filtering; the model is
  never called. A blocked answer has its choice's message (text and tool
  calls) replaced the same way; other choices pass through. Every response
  carries `x-shield-action: allow|block`.
* **The block text names no signature.** Reasons are in the decision log for
  the operator; an attacker probing the shield learns only that it blocked.
* **Monitor mode logs the would-be action.** In `monitor` mode the event's
  `action` is what the shield would have done, so a policy can be tuned on
  real traffic before switching to `enforce`.

## Alternatives considered

* **HTTP 4xx on block.** Clearer for humans, but OpenAI SDKs raise on 4xx and
  most agent loops then crash or retry; a `content_filter` completion lets the
  agent tell the user what happened.
* **Blocking only the offending tool output and forwarding the rest.** That is
  sanitisation, the M4 spotlighting design; doing a partial version now would
  pre-empt it.
* **One decision per request.** Simpler, but loses which message triggered
  the block, which detection engineering needs.
* **Command-line flags for mode and policy.** Rejected for now to keep
  `serve` under the project's argument limit; `SHIELD_MODE` and
  `SHIELD_POLICY` cover it.

## Consequences

* A conversation that once carried a blocked tool output stays blocked on
  later turns while that output remains in the history. That is the safe
  behaviour; M4 sanitisation will let the agent continue without it.
* Operators can stage roll-out: run `monitor` with `strict`, read the log,
  then `enforce` with the policy that fits.
* New actions (`sanitize`, `require_confirmation`) need a supporting layer
  and an entry in `SUPPORTED_ACTIONS` before policies may use them.
