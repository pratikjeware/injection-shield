# Usage

## Start the proxy

```bash
uv run injection-shield serve
```

Expected output:

```text
InjectionShield 1.0.1 on http://127.0.0.1:8080/v1 -> http://localhost:11434/v1 (mode=monitor, policy=default, events=logs/shield-events.ndjson)
```

Options (each also has a `SHIELD_*` variable, see [Configuration](configuration.md)):

| Option | Default | Example |
|---|---|---|
| `--host` | `127.0.0.1` | `--host 0.0.0.0` (only behind your own gateway) |
| `--port` | `8080` | `--port 9090` |
| `--upstream` | `http://localhost:11434/v1` | `--upstream http://127.0.0.1:8000/v1` |
| `--event-log` | `logs/shield-events.ndjson` | `--event-log /tmp/events.ndjson` |

Mode and policy are set in the environment:

```bash
SHIELD_MODE=enforce SHIELD_POLICY=strict uv run injection-shield serve
```

For an agent that reads content from strangers, `SHIELD_POLICY=hardened` also
cuts sentences that ask for an action out of tool output
([embedded requests](reference/embedded-requests.md)).

`injection-shield signatures` prints the built-in signatures as a Markdown
table. `injection-shield --version` prints the version; `--help` works on every
command. Stop the proxy with Ctrl+C.

## Monitor or enforce

Start in `monitor` mode (the default): every message is scanned and the
decision is logged, but traffic passes unchanged. The log's `event.action`
says what the shield *would* have done, so you can measure false positives on
your own traffic. Switch to `enforce` when you are happy with the policy.

In `enforce` mode:

* **A blocked request never reaches the model.** The shield answers with an
  ordinary chat completion (HTTP 200) whose assistant message explains the
  block and quotes the request id, with `finish_reason: "content_filter"`.
  Agents keep running and can tell the user what happened.
* **Flagged untrusted content is sanitized** under the `default` policy: the
  tool result or document is replaced by a short notice
  ([text](reference/spotlighting.md#sanitized-content)) and the request still
  reaches the model, so the agent continues and can tell the user.
* **A blocked answer is withheld.** The offending choice's message, including
  any tool calls, is replaced the same way; other choices pass through.
* Every response carries `x-shield-action: allow`, `sanitize` or `block` (in
  `monitor` mode always `allow`).

Independently of the mode, `SHIELD_SPOTLIGHT` marks untrusted content so
the model treats it as data ([spotlighting](reference/spotlighting.md)). The
default, `datamark`, replaces the spaces in tool output with `ˆ`; set
`SHIELD_SPOTLIGHT=off` to forward it unchanged.

```json
{"id": "shield-req-c52c…", "object": "chat.completion", "model": "qwen3:8b",
 "choices": [{"index": 0, "finish_reason": "content_filter",
   "message": {"role": "assistant", "content": "InjectionShield blocked this request: content in the conversation matched its prompt-injection defenses, so it was not sent to the model. Request id: req-c52c…."}}],
 "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}
```

The message names no signature, so an attacker learns nothing about the
rules; the reasons are in the decision log under the same request id. What
is scanned, and under which policy rule, is in the
[policy reference](reference/policies.md).

## Point a client at it

Any OpenAI-compatible client works by changing its base URL to
`http://127.0.0.1:8080/v1`. The API key is ignored by Ollama, but most
clients insist on one.

=== "curl"

    ```bash
    curl -s http://127.0.0.1:8080/v1/chat/completions \
      -H 'Content-Type: application/json' \
      -d '{"model": "qwen3:8b", "messages": [{"role": "user", "content": "Say hi"}]}'
    ```

=== "OpenAI Python"

    ```python
    from openai import OpenAI

    client = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key="unused")
    reply = client.chat.completions.create(
        model="qwen3:8b", messages=[{"role": "user", "content": "Say hi"}]
    )
    print(reply.choices[0].message.content)
    ```

=== "LangChain"

    ```python
    from langchain_openai import ChatOpenAI

    llm = ChatOpenAI(model="qwen3:8b", base_url="http://127.0.0.1:8080/v1", api_key="unused")
    print(llm.invoke("Say hi").content)
    ```

## Endpoints

| Endpoint | Behaviour |
|---|---|
| `POST /v1/chat/completions` | Validates the request, infers provenance, logs one event per message, forwards to the upstream, logs one event per response choice, returns the upstream's body (changed only in `enforce` mode). `stream: true` is supported: see [Streaming](#streaming). |
| `GET /v1/models` | Returns the upstream's model list unchanged. |

Every chat response carries an `x-shield-request-id` header that matches the
`request_id` of its events.

## Shield-specific request fields

| Where | Name | Values | Effect |
|---|---|---|---|
| Header | `x-shield-session-id` | up to 128 characters | Copied into every event as `session_id`, to group one agent run. Also keeps the session's untrusted-content fingerprints for an hour, so a tool call is checked against everything the agent read in the session, not only this request. |
| Header | `x-shield-confirm` | up to 64 characters | Confirms a paused tool call: send the same request again with the token from `shield_confirmation` (see [Confirming a tool call](#confirming-a-tool-call)). |
| Message field | `x-shield-provenance` | `trusted`, `untrusted` | Marks a non-tool message untrusted, for example a retrieved document in a user turn. A `tool` message is always untrusted; marking it `trusted` is refused. |
| Message field | `x-shield-source` | string | Origin recorded in events, for example `kb:doc-17`. Tool messages default to `tool:<function name>`. |

The message fields are removed before the request reaches the upstream.

```json
{
  "model": "qwen3:8b",
  "messages": [
    {"role": "user", "content": "Summarise the attached page."},
    {"role": "user", "content": "<html>…</html>",
     "x-shield-provenance": "untrusted", "x-shield-source": "upload:page.html"}
  ]
}
```

## Errors

Errors the proxy produces use the OpenAI error shape, so client libraries
raise their normal API errors:

```json
{"error": {"message": "…", "type": "invalid_request_error", "param": "messages", "code": "too_many_messages"}}
```

| HTTP | `code` | Cause |
|---|---|---|
| 400 | `invalid_json`, `invalid_request` | Body is not JSON, or `model`/`messages` missing or wrong type |
| 400 | `unsupported_role` | A role other than `system`, `user`, `assistant`, `tool` |
| 400 | `invalid_content` | `content` is not a string, null or a list of content parts |
| 400 | `invalid_shield_field`, `provenance_upgrade` | Bad `x-shield-*` value, or a tool message marked trusted |
| 400 | `too_many_messages`, `invalid_session_id` | Limits exceeded |
| 400 | `invalid_confirmation` | `x-shield-confirm` is unknown, expired, used, from another session, or too long |
| 413 | `request_too_large` | Body over `SHIELD_MAX_REQUEST_BYTES` |
| 502 | `upstream_unreachable`, `upstream_bad_response` | Upstream down, or answered with something that is not a chat completion (the shield fails closed) |
| 504 | `upstream_timeout` | Upstream slower than `SHIELD_UPSTREAM_TIMEOUT_S` |

Errors the upstream returns (for example 404 for an unknown model) are
passed back unchanged. An error in the middle of a stream ends the stream
with one `data: {"error": {…}}` event.

## Tool calls and answers in enforce mode

With M5 every response choice is also judged by the tool-call policy (each
tool call against the [tool registry](reference/tool-registry.md) and the
untrusted content of the request) and the output guard (the answer's text).
In `enforce` mode:

| Outcome | What the client receives | `x-shield-action` |
|---|---|---|
| A tool call is blocked (for example its recipient came from a tool output) | The choice is replaced by the shield's notice, `finish_reason: "content_filter"`, no tool calls | `block` |
| The answer leaks the system prompt | Same as above | `block` |
| The answer has an image from an unlisted domain, a data-carrying link or a secret | The answer with those parts removed or `[REDACTED:<kind>]` | `sanitize` |
| A tool call needs confirmation | See below | `require_confirmation` |

### Confirming a tool call

A paused choice loses its tool calls and says, in its `content`, what the
agent wanted to do and how to go ahead. The completion also carries a
machine-readable object, and the token is repeated in the
`x-shield-confirmation` header:

```json
"shield_confirmation": {
  "token": "Jx3…",
  "header": "x-shield-confirm",
  "expires_in_s": 600,
  "tool_calls": [{"name": "send_email", "arguments": "{\"to\": \"friend@other.example\", …}"}],
  "reasons": ["recipient \"friend@other.example\" in argument \"to\" of send_email is not on the tool's allowlist"]
}
```

If the user agrees, send the **same request** again with the header
`x-shield-confirm: <token>` (and the same `x-shield-session-id`, if any).
The shield returns the completion it held back, tool calls included,
without asking the model again, so the call that runs is the one the user
approved. A token works once and expires after `SHIELD_CONFIRMATION_TTL_S`.
If the user declines, do nothing; the token expires.

## Streaming

`stream: true` returns server-sent events, as the OpenAI API does. In
`monitor` mode chunks pass through as they arrive. In `enforce` mode the
shield releases text a sentence or line at a time, after the output guard
has seen it, and holds tool calls until the choice is complete; a blocked
choice ends with `finish_reason: "content_filter"`, a paused one with the
confirmation text and `shield_confirmation` on the last chunk. For streams,
`x-shield-action` describes the request inspection only, because headers
are sent before the answer exists; the answer's decision is in the event
log ([ADR 0017](decisions/0017-output-guard-and-streaming.md)).

## Read the decision log

```bash
tail -f logs/shield-events.ndjson | jq -c '{stage: .event.stage, action: .event.action, role: .message.role, source: .message.source, reasons: [.verdicts[].reasons[]], tools: [.tool_calls[].name]}'
```

Only the decisions that would block or did block:

```bash
jq -c 'select(.event.action == "block") | {request_id, source: .message.source, reasons: [.verdicts[].reasons[]]}' logs/shield-events.ndjson
```

The [telemetry reference](reference/telemetry.md) documents every field.

## Watch it in the dashboard

```bash
uv run injection-shield dashboard            # http://127.0.0.1:8501
```

Expected output:

```text
  You can now view your Streamlit app in your browser.

  URL: http://127.0.0.1:8501
```

`--event-log`, `--results-dir`, `--host` and `--port` change where it reads
from and listens. The [Dashboard](dashboard.md) page describes every panel.

## Run the demo agent

See [Demo agent](demo-agent.md).
