# 0008. Proxy design, provenance fields and the telemetry schema

- Status: Accepted; the streaming refusal is superseded by [ADR 0017](0017-output-guard-and-streaming.md)
- Date: 2026-12-06

## Context

M1 builds the OpenAI-compatible proxy in front of Ollama, provenance
inference and the decision log. Several choices are not dictated by the
README: the HTTP client, how clients state provenance per message, what to do
with streaming before the output guard exists, how to treat responses the
shield cannot parse, and the exact event shape (README section 7 shows a
single `tool_call`, but one assistant turn can call several tools).

Versions checked on 2026-12-06: FastAPI 0.165.2, Starlette 1.10.0,
httpx2 2.18.0, uvicorn 0.55.0, pydantic-settings 2.16.4, typer 0.29.3,
openai (Python) 3.65.0.

## Decision

* **FastAPI + uvicorn**, as the README says, with **httpx2** as the upstream
  client. httpx2 is the maintained successor of httpx (Pydantic Services);
  Starlette's test client and the OpenAI SDK already moved to it, and
  Starlette deprecates plain httpx. The client is injected
  (`create_app(transport=...)`), so tests use `httpx2.MockTransport`.
* **Provenance per message** is stated with two optional message fields,
  `x-shield-provenance` (`trusted` or `untrusted`) and `x-shield-source`.
  They travel with the message they describe, survive reordering, and are
  stripped before forwarding. `role=tool` is always untrusted; a tool message
  marked `trusted` is refused with HTTP 400 (`provenance_upgrade`), never
  silently corrected. Tool sources are inferred as `tool:<name>` from the
  matching assistant `tool_calls[].id`.
* **Unsupported roles** (`developer`, legacy `function`) are refused with
  HTTP 400 rather than guessed at, until the core `Role` enum gains them.
* **Streaming** (`stream: true`) is refused with HTTP 400
  (`streaming_not_supported`) until M5, when the output guard can buffer to a
  safe boundary. A pass-through stream now would be removed later and would
  ship an unguarded path.
* **Fail closed on unparseable answers.** A 2xx upstream answer that is not a
  chat completion is turned into HTTP 502. Later layers must inspect every
  response they return. Upstream 4xx/5xx answers are already OpenAI errors
  and are passed back unchanged.
* **Bounded input.** Body size (default 4 MiB, checked against
  `Content-Length` and while reading), message count (256), session ID
  length (128) and an upstream timeout (300 s) are all settings.
* **Monitor mode only.** `Mode` has a single value, `monitor`. `enforce`
  arrives with the first layer that can produce a non-benign verdict (M2),
  so it is never a mode that silently behaves like monitor.
* **Telemetry schema v1**: one event per inspected message (stage
  `request`) and one per response choice (stage `response`), sharing a
  `request_id`. Events carry a SHA-256 and length of the content, never the
  content. Compared with README section 7 the schema adds `event.stage`,
  `mode` and `model`, and replaces `tool_call` with a `tool_calls` list
  (`name`, `arguments_sha256`); `sink` and `tainted_args` come with the tool
  policy in M5. `policy` is `null` until policy files exist.
* **Diagnostics** go through `logging` under the `shield` logger, with a
  JSON formatter option, separate from the decision log.

## Alternatives considered

* **A request header listing provenance by message index**
  (`x-shield-provenance: 2=untrusted`): breaks when clients reorder or trim
  history and is easy to get out of step; rejected.
* **Plain httpx 0.x**: works today but is deprecated by Starlette and no
  longer used by the OpenAI SDK; rejected to avoid a second migration.
* **Pass streaming through unguarded in M1**: rejected as above.
* **Log raw content for debugging**: rejected; the threat model lists the
  event log becoming a secret store as an information-disclosure threat.
* **One event per request with a list of messages**: harder to query per
  message in a SIEM and diverges more from README section 7.

## Consequences

* Any OpenAI-compatible client works by changing its base URL, as long as it
  does not stream; LangChain's `ChatOpenAI` does not stream by default.
* Clients that need retrieved-document provenance must add the
  `x-shield-*` fields to the message dictionaries they send.
* Log volume grows with conversation length, since every request re-sends
  its history. The dashboard (M7) de-duplicates by `sha256`.
* Revisit when the OpenAI API adds roles, and when M5 adds streaming.
