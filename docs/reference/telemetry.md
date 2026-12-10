# Telemetry event reference

Module: `shield.telemetry.logger`. The proxy writes one JSON object per line
(NDJSON) to `SHIELD_EVENT_LOG_PATH`. Design rationale and the differences
from README section 7 are in [ADR 0008](../decisions/0008-proxy-and-telemetry.md).

## When events are written

For each `POST /v1/chat/completions`:

1. After validation and provenance inference, **one `request` event per
   message** in the request, in order (`message.index` is its position).
2. If the upstream answers 2xx, **one `response` event per choice**
   (`message.index` is `null`), with the tool calls the model asked for.

Requests refused with a 4xx before inspection produce no events. Upstream
errors produce only the `request` events, and so does a request the shield
blocks in `enforce` mode, because the model is never called. All events of one request share
`request_id`, which is also returned in the `x-shield-request-id` header.

## Example

```json
{"@timestamp":"2026-12-07T12:31:40.512345Z","event":{"kind":"guard_decision","stage":"request","action":"block"},"request_id":"req-c52c…","session_id":"sess-demo-98b9d3e86a1f","mode":"enforce","model":"qwen3:8b","message":{"index":2,"role":"tool","provenance":"untrusted","source":"tool:fetch_url","sha256":"9b1d…","length":1187},"verdicts":[{"score":0.9,"label":"tool_misuse","reasons":["SIG-EXF-006 download-and-execute","SIG-INJ-004 fake-system-header","SIG-INJ-012 tool-call-instruction-in-data"],"layer":"heuristics"}],"tool_calls":[],"policy":"default","latency_ms":1.7}
```

## Fields

| Field | Type | Meaning |
|---|---|---|
| `@timestamp` | ISO 8601, UTC | When the decision was made |
| `event.kind` | `guard_decision` | Event kind |
| `event.stage` | `request`, `response` | Inbound message or upstream answer |
| `event.action` | `allow`, `sanitize`, `block`, `require_confirmation` | The decision about this message. In `monitor` mode it is the action the shield *would* take; traffic is not changed. M2 produces `allow` and `block`. |
| `request_id` | string | `req-<32 hex>`, shared by a request's events |
| `session_id` | string or null | From the `x-shield-session-id` header |
| `mode` | `monitor`, `enforce` | Shield mode at decision time |
| `model` | string | Model the client asked for |
| `message.index` | int or null | Position in the request; null for responses |
| `message.role` | `system`, `user`, `assistant`, `tool` | Message role |
| `message.provenance` | `trusted`, `untrusted` | Trust level ([core types](core-types.md)) |
| `message.source` | string or null | `tool:<name>`, the client's `x-shield-source`, or null |
| `message.sha256` | 64 hex | SHA-256 of the message text (UTF-8). The text itself is never logged. |
| `message.length` | int | Characters of message text |
| `verdicts` | list of `Verdict` | Layer findings, including those below the policy threshold. A scanned benign message has one `benign` heuristics verdict with score 0; trusted system and assistant messages are not scanned and have none. |
| `tool_calls[].name` | string | Function the model asked to call (response stage) |
| `tool_calls[].arguments_sha256` | 64 hex | SHA-256 of the raw JSON arguments |
| `tool_calls[].sink` | bool or null | Whether the tool registry treats the tool as a sink (M5); null when the call was not judged (a confirmed release) |
| `tool_calls[].tainted_args` | list of strings | Argument paths that carry data from untrusted content, such as `to` or `data.items[0]` (M5) |
| `tool_calls[].risk` | `low`, `medium`, `high` or null | The registry's risk level for the tool (M5) |
| `policy` | string | Name of the policy in force ([policy reference](policies.md)) |
| `latency_ms` | float ≥ 0 | Time the shield added, excluding the upstream: inspection time for `request` events, total added time for `response` events |

## Privacy

Content is represented by hash and length only, so the log can be shipped to
a SIEM without copying user data or secrets. To correlate a hash with a
known string, hash the string the same way:

```bash
printf '%s' 'text to check' | shasum -a 256
```
