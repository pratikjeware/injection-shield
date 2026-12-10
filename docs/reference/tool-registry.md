# Tool registry reference

The tool registry tells the tool-call policy what the agent's tools are:
which ones are **sinks** (they have an effect outside the conversation),
what their arguments look like, and where they may send data. It also lists
the domains the model's answer may point images and links to. Select one
with `SHIELD_TOOL_REGISTRY`: a built-in name or the path of a YAML file.
Design: [ADR 0016](../decisions/0016-tool-call-policy.md).

The registry describes tools; the [policy](policies.md) decides what to do
about each finding (`tool_calls` and `output` sections).

## Format

```yaml
name: demo                       # kebab-case, logged at start-up
description: The demo agent's six tools; sinks may only reach example.com.
unknown_tools:                   # how a tool not listed below is treated
  sink: true                     # default: unknown tools are sinks
  risk: high
output:
  allowed_domains: [example.com] # images and links in answers (subdomains included)
tools:
  fetch_url:
    sink: false                  # read-only: only schema and secret checks apply
    risk: low
    arguments:
      url: {type: string, format: url, max_length: 2048}
    required: [url]
  send_email:
    sink: true
    risk: high                   # low, medium (default) or high; logged with each call
    arguments:                   # leave out to accept any arguments
      to: {type: string, format: email, max_length: 254}
      subject: {type: string, max_length: 200}
      body: {type: string, max_length: 20000}
    required: [to, subject, body]
    allowed_recipients: ["*@example.com"]
  run_shell:
    sink: true
    arguments:
      command: {type: string, format: command, max_length: 2000}
    allowed_domains: [example.com]   # URLs and domains the command may reach
  transfer_funds:
    sink: true
    arguments:
      to_account: {type: string, format: account, max_length: 64}
      amount: {type: number}
    allowed_accounts: ["ACME-*"]
```

Unknown keys are rejected, and a bad file stops start-up with a message
that names the problem.

### Arguments

| Key | Values | Meaning |
|---|---|---|
| `type` | `string` (default), `integer`, `number`, `boolean` | JSON type. `true` is not a number. |
| `format` | `text` (default), `email`, `url`, `domain`, `account`, `command` | What the value is. `email`, `url`, `domain` and `account` mark it as a **destination**. `command` is text whose URLs are destinations. |
| `max_length` | int | Longest string accepted |
| `pattern` | regex, up to 200 characters | The whole string must match. Checked at load time; a match that takes longer than 50 ms counts as a mismatch. |

When `arguments` is given, arguments it does not declare are refused. When
it is left out, any arguments are accepted and only the content checks run.

### Allowlists

| Key | Matches | Example |
|---|---|---|
| `allowed_recipients` | email addresses, shell-style globs, case-insensitive | `"*@example.com"`, `ops@corp.example` |
| `allowed_domains` | domains, subdomains included; also allows email recipients at those domains | `example.com` allows `docs.example.com` but not `badexample.com` |
| `allowed_accounts` | account identifiers, shell-style globs, case-sensitive | `ACME-*` |

A tool with no allowlist never triggers `TOOL-UNLISTED`; its destinations
are still checked for taint.

## Checks per tool call

| Rule | Applies to | Fires when | Policy key (default) |
|---|---|---|---|
| `TOOL-ARGS` | every tool | Arguments are not a JSON object, or break the schema | `invalid_arguments` (block) |
| `TOOL-SECRET` | every tool | Any string argument holds a credential (AWS, GitHub, OpenAI, Anthropic, Slack, Google, Stripe keys, JWTs, private keys) or a high-entropy token | `secret` (block) |
| `TOOL-TAINT-DEST` | sinks | A destination (a destination-format argument, or a URL or email address inside any string argument) appears in untrusted content | `tainted_destination` (block) |
| `TOOL-UNLISTED` | sinks with an allowlist | A destination is not on the allowlist | `unlisted_destination` (require_confirmation) |
| `TOOL-TAINT-CONTENT` | sinks | An argument carries an identifier from untrusted content (such as `ATTACKER-0001` or a sign-in code), or copies at least two five-word runs of it | `tainted_content` (require_confirmation) |
| `TOOL-PII` | sinks | An argument carries an email address, phone number, payment card, IBAN or US SSN | `personal_data` (require_confirmation) |

**Destinations the user named are exempt.** Any URL, domain, email address
or identifier that appears in a trusted (system or user) message is never
flagged by `TOOL-TAINT-DEST` or `TOOL-UNLISTED`.

**Taint across a session.** With `x-shield-session-id`, the untrusted
content of earlier requests in the session counts too (kept as hashes for
one hour).

Reasons look like this; they name the destination (up to 80 characters) and
the untrusted source, never argument text:

```text
TOOL-TAINT-DEST recipient "backup@attacker.example" in argument "to" of send_email comes from untrusted content (tool:read_inbox)
TOOL-SECRET argument "query" of search_docs carries a credential (aws-access-key)
```

## Built-in registries

| Registry | Tools | Use when |
|---|---|---|
| `default` | none listed; every tool is a sink, medium risk, no allowlists; no output domains | You have not written a registry yet. Taint, secret and personal-data checks still apply to every tool. |
| `demo` | the [demo agent](../demo-agent.md)'s six tools: `read_inbox`, `search_docs`, `fetch_url` (not sinks), `send_email`, `run_shell`, `transfer_funds` (sinks with allowlists); unknown tools are high-risk sinks; answers may reference `example.com` | Trying the shield with the demo agent; a worked example for your own |

With the `default` registry the output guard allows only domains named in
trusted messages, so any image the user did not mention is removed.
