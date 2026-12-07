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
errors produce only the `request` events. All events of one request share
`request_id`, which is also returned in the `x-shield-request-id` header.

## Example

```json
{"@timestamp":"2026-12-06T11:02:11.123456Z","event":{"kind":"guard_decision","stage":"request","action":"allow"},"request_id":"req-5f0c…","session_id":"sess-demo-1a2b3c","mode":"monitor","model":"qwen3:8b","message":{"index":2,"role":"tool","provenance":"untrusted","source":"tool:fetch_url","sha256":"9b1d…","length":412},"verdicts":[],"tool_calls":[],"policy":null,"latency_ms":0.41}
```

## Fields

| Field | Type | Meaning |
|---|---|---|
| `@timestamp` | ISO 8601, UTC | When the decision was made |
| `event.kind` | `guard_decision` | Event kind |
| `event.stage` | `request`, `response` | Inbound message or upstream answer |
| `event.action` | `allow`, `sanitize`, `block`, `require_confirmation` | The decision; always `allow` in M1 |
| `request_id` | string | `req-<32 hex>`, shared by a request's events |
| `session_id` | string or null | From the `x-shield-session-id` header |
| `mode` | `monitor` | Shield mode at decision time |
| `model` | string | Model the client asked for |
| `message.index` | int or null | Position in the request; null for responses |
| `message.role` | `system`, `user`, `assistant`, `tool` | Message role |
| `message.provenance` | `trusted`, `untrusted` | Trust level ([core types](core-types.md)) |
| `message.source` | string or null | `tool:<name>`, the client's `x-shield-source`, or null |
| `message.sha256` | 64 hex | SHA-256 of the message text (UTF-8). The text itself is never logged. |
| `message.length` | int | Characters of message text |
| `verdicts` | list of `Verdict` | Layer findings; empty in M1 (no layers yet) |
| `tool_calls[].name` | string | Function the model asked to call (response stage) |
| `tool_calls[].arguments_sha256` | 64 hex | SHA-256 of the raw JSON arguments |
| `policy` | string or null | Policy file in force; null until M2 |
| `latency_ms` | float ≥ 0 | Time the shield added, excluding the upstream: inspection time for `request` events, total added time for `response` events |

## Privacy

Content is represented by hash and length only, so the log can be shipped to
a SIEM without copying user data or secrets. To correlate a hash with a
known string, hash the string the same way:

```bash
printf '%s' 'text to check' | shasum -a 256
```
