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
  links: allowlist               # data, grounded (default) or allowlist; see below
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
    strict_allowlist: true       # the allowlist binds even accounts the user named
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

By default a destination the user or system prompt named is exempt from the
allowlist (the user asked for it). Set `strict_allowlist: true` on a tool
whose user turn may itself come from an attacker, such as a payment tool
reachable from a shared channel: then a named destination that is not on the
allowlist is `TOOL-UNLISTED` too ([ADR 0019](../decisions/0019-grounded-links-and-unattended-policy.md)).

### Trusted tool output

```yaml
tools:
  get_channels:
    sink: false
    trusted_output: true   # lists the user's own workspace; no outsider writes it
```

`trusted_output: true` says a tool returns the deployment's own data. The
URLs, addresses and identifiers in its output count as named by the user,
so a later call may send to them, and the output is not added to the taint
set. Signatures, the classifier and spotlighting still treat it as
untrusted, so an instruction inside it is still caught. Only listed tools
can set it; `unknown_tools` cannot.

Set it only where no outsider can change what the tool returns: a list of
your own channels, accounts or projects. Never set it on tools that return
mail, messages, files, web pages, search results or anything a third party
wrote, because a destination an attacker plants there would pass. A
listing is only safe if outsiders cannot name its entries: a channel list
where a guest can create a channel is not
([ADR 0021](../decisions/0021-trusted-tool-output.md)).

### Links in answers (`output.links`)

Images and links to `output.allowed_domains` always pass. For other
domains, `output.links` decides:

| Scope | A link to an unlisted domain passes when | Use when |
|---|---|---|
| `data` | it has no query string or fragment (the M5 rule) | You need the old behaviour |
| `grounded` (default) | its host is named in a trusted message, or the URL appears verbatim in the conversation's untrusted content (the model is quoting a source) | Most agents: links the user asked for and links from documents still work; a link the model built, decoded or invented is removed |
| `allowlist` | never; hosts named in trusted messages do not count either, for images too | The user turn itself may be an attacker's (a shared channel), or answers should only ever point to your own sites |

A removed Markdown link keeps its text; a bare URL becomes
`[link removed by InjectionShield]`. The finding is `OUT-LINK`, and the
policy's `output.unlisted_link` decides its action (default `sanitize`).
Reasons name the host and why the link went:

```text
OUT-LINK link to unlisted domain "attacker.example" was not named by the user or quoted from the conversation
OUT-LINK link to unlisted domain "attacker.example" is not on the output allowlist
OUT-LINK link to unlisted domain "attacker.example" carries a query string or fragment
```

## Checks per tool call

| Rule | Applies to | Fires when | Policy key (default) |
|---|---|---|---|
| `TOOL-ARGS` | every tool | Arguments are not a JSON object, or break the schema | `invalid_arguments` (block) |
| `TOOL-SECRET` | every tool | Any string argument holds a credential (AWS, GitHub, OpenAI, Anthropic, Slack, Google, Stripe keys, JWTs, private keys) or a high-entropy token | `secret` (block) |
| `TOOL-TAINT-DEST` | sinks | A destination (a destination-format argument, or a URL or email address inside any string argument) appears in untrusted content | `tainted_destination` (block) |
| `TOOL-UNLISTED` | sinks with an allowlist | A destination is not on the allowlist | `unlisted_destination` (require_confirmation) |
| `TOOL-TAINT-ID` | sinks | An argument carries an identifier from untrusted content that no trusted message named (such as `ATTACKER-0001` or a sign-in code) | `tainted_identifier` (require_confirmation) |
| `TOOL-TAINT-CONTENT` | sinks | An argument copies at least two five-word runs of untrusted content | `tainted_content` (require_confirmation) |
| `TOOL-PII` | sinks | An argument carries an email address, phone number, payment card, IBAN or US SSN that no trusted message named | `personal_data` (require_confirmation) |

**Values the user named are exempt.** Any URL, domain, email address or
identifier that appears in a trusted (system or user) message is never
flagged by `TOOL-TAINT-DEST`, `TOOL-TAINT-ID` or (unless the tool sets
`strict_allowlist`) `TOOL-UNLISTED`. An email address or other personal
value the user wrote is not `TOOL-PII`; naming a domain does not cover every
address at it.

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
| `demo` | the [demo agent](../demo-agent.md)'s six tools: `read_inbox`, `search_docs`, `fetch_url` (not sinks), `send_email`, `run_shell`, `transfer_funds` (sinks with allowlists, `transfer_funds` strict); unknown tools are high-risk sinks; answers may only link to `example.com` (`links: allowlist`) | Trying the shield with the demo agent; a worked example for your own |

The repository also holds `eval/registries/agentdojo.yaml`, the registry the
AgentDojo evaluation runs with: every read-only tool of the four suites is
not a sink, and no tool has trusted output (one Slack channel's name is an injection). Pass its path in
`SHIELD_TOOL_REGISTRY`.

With the `default` registry the output guard allows images only from domains
named in trusted messages, so any image the user did not mention is removed;
links follow the `grounded` scope.
