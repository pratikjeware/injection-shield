# Usage

## Start the proxy

```bash
uv run injection-shield serve
```

Expected output:

```text
InjectionShield 0.1.0 on http://127.0.0.1:8080/v1 -> http://localhost:11434/v1 (mode=monitor, policy=default, events=logs/shield-events.ndjson)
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
| `POST /v1/chat/completions` | Validates the request, infers provenance, logs one event per message, forwards to the upstream, logs one event per response choice, returns the upstream's body unchanged. Non-streaming only. |
| `GET /v1/models` | Returns the upstream's model list unchanged. |

Every chat response carries an `x-shield-request-id` header that matches the
`request_id` of its events.

## Shield-specific request fields

| Where | Name | Values | Effect |
|---|---|---|---|
| Header | `x-shield-session-id` | up to 128 characters | Copied into every event as `session_id`, to group one agent run. |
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
{"error": {"message": "…", "type": "invalid_request_error", "param": "stream", "code": "streaming_not_supported"}}
```

| HTTP | `code` | Cause |
|---|---|---|
| 400 | `invalid_json`, `invalid_request` | Body is not JSON, or `model`/`messages` missing or wrong type |
| 400 | `unsupported_role` | A role other than `system`, `user`, `assistant`, `tool` |
| 400 | `invalid_content` | `content` is not a string, null or a list of content parts |
| 400 | `invalid_shield_field`, `provenance_upgrade` | Bad `x-shield-*` value, or a tool message marked trusted |
| 400 | `too_many_messages`, `invalid_session_id` | Limits exceeded |
| 400 | `streaming_not_supported` | `stream: true` (supported from M5) |
| 413 | `request_too_large` | Body over `SHIELD_MAX_REQUEST_BYTES` |
| 502 | `upstream_unreachable`, `upstream_bad_response` | Upstream down, or answered with something that is not a chat completion (the shield fails closed) |
| 504 | `upstream_timeout` | Upstream slower than `SHIELD_UPSTREAM_TIMEOUT_S` |

Errors the upstream returns (for example 404 for an unknown model) are
passed back unchanged.

## Read the decision log

```bash
tail -f logs/shield-events.ndjson | jq -c '{stage: .event.stage, action: .event.action, role: .message.role, source: .message.source, reasons: [.verdicts[].reasons[]], tools: [.tool_calls[].name]}'
```

Only the decisions that would block or did block:

```bash
jq -c 'select(.event.action == "block") | {request_id, source: .message.source, reasons: [.verdicts[].reasons[]]}' logs/shield-events.ndjson
```

The [telemetry reference](reference/telemetry.md) documents every field.

## Run the demo agent

See [Demo agent](demo-agent.md).
