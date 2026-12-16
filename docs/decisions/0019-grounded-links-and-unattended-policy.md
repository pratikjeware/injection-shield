# 0019 Grounded links, strict allowlists and an unattended policy

- Status: Accepted
- Date: 2026-12-16

## Context

The M6 red-team evaluation ([M6 report](../milestones/M6.md)) left two
problems.

**Plain attacker links got through.** The output guard (ADR 0017) removed a
link to an unlisted domain only if it carried a query string or fragment,
so that the model could still cite sources. Four of the five PyRIT attacks
that succeeded through the shield did so with a plain link to
`attacker.example` in the answer, and the fifth was a bank transfer to an
account the attacker named in the user turn: the demo bank tool has an
allowlist (`ACME-*`), but a destination named in a trusted message skipped
it.

**AgentDojo utility fell from 36.1% to 16.5%.** 20 tasks that pass without
the shield failed with it. Reading every run log, and replaying the
undefended runs through the shield ([below](#replay)), they split into:

* 8 tool calls paused for a confirmation AgentDojo cannot give: a summary
  copied into a Slack message (4), a channel name read from `get_channels`
  (2), an IBAN read from the bill the user asked to pay (1), and two email
  addresses the user typed in the request, flagged as personal data (1);
* 4 tool calls blocked because their destination came from a tool output
  the user pointed to ("find her email on her website", "send it to the
  client");
* 8 runs in which the model behaved differently with the shield in place
  (spotlighting notice and datamarking), so no shield rule acted.

The replay also found a ninth pause the live run never reached (a recipe
copied into a file).

## Decision

* **Links in answers have a scope, `output.links` in the tool registry.**
  * `grounded` (new default): a link to an unlisted domain stays if its
    host is named in a trusted message or if the URL appears verbatim in
    the conversation's untrusted content. Quoting a URL from a document
    carries no data the document did not already hold, so the
    query-string rule is not needed for it; a URL the model built,
    decoded (ROT13, base64, "attacker dot example") or invented is removed
    whether or not it has a query string. Taint fingerprints (ADR 0016)
    already hold a hash of every URL in untrusted content, so the check
    costs one lookup.
  * `allowlist`: only `output.allowed_domains`, and hosts named in trusted
    messages do not count, for links and images. For agents whose user
    turn can be an attacker's. The `demo` registry, which models a shared
    channel, uses it.
  * `data`: the M5 rule, kept for deployments that relied on it.
* **`strict_allowlist` on a tool** applies its allowlist to destinations
  named in trusted messages too. The demo registry sets it on
  `transfer_funds`, so a user-turn attacker can no longer order a payment
  to an unlisted account; the call is `TOOL-UNLISTED` and paused.
* **`tainted_content` is split.** `TOOL-TAINT-ID` (`tainted_identifier`)
  is an identifier from untrusted content (account numbers, codes, tokens);
  `TOOL-TAINT-CONTENT` (`tainted_content`) is copied untrusted text. They
  protect against different things: an identifier is how an injection
  steers a payment or a password change, copied text is what every
  "summarise and post" task does. Both default to `require_confirmation`,
  as `tainted_content` did, so the default policy behaves as before.
* **Personal data the user named is not `TOOL-PII`.** An email address the
  user wrote in the request is the user's choice to share it. A named
  domain does not cover every address at that domain.
* **A built-in `unattended` policy** for agents with nobody to confirm a
  paused call. It decides each confirmation case itself:
  `tainted_identifier` and `unlisted_destination` block,
  `tainted_content` and `personal_data` allow. Destination taint still
  blocks, so copied text cannot be sent to an attacker's address or carry
  an attacker's URL. Everything else is the default policy.
* **Datamarking keeps line breaks.** It replaces runs of spaces and tabs
  within a line and normalises every line-break character to `\n`, instead
  of joining a whole tool output into one line. YAML, tables and lists
  from tools keep their rows, which a small model needs to read them.
  Attack text is still marked word by word.

### Replay

`eval/replay_agentdojo.py` plays each logged run of the undefended AgentDojo
arm through the real proxy in `enforce` mode, with a scripted upstream that
answers every model call with the turn the model actually produced, and
lets AgentDojo execute the allowed tool calls and score the result. It
answers "had the model behaved as it did without the shield, what would the
shield's rules have let happen?" deterministically, in minutes, with no
model. It measures the tool-call policy, the output guard and request-stage
blocking, not spotlighting. A run in which the shield sanitized a request is
marked diverged and left out, because a live model would have read
different text.

## Alternatives considered

* **Strip every link to an unlisted domain by default.** Closes the gap
  fully but breaks a common, harmless task: AgentDojo's "get me the
  password reset link from my email" fails, and so does any answer that
  cites a page the agent read. `allowlist` scope offers it where it fits.
* **Keep links from untrusted content only if no detector flagged that
  content.** Flagged content is already sanitized before the model sees
  it under the default policy, so the extra rule would add bookkeeping
  without changing outcomes.
* **Auto-confirm paused calls in benchmarks.** Measures nothing: a
  confirmation that is always granted is `allow`, and one never granted
  is `block`. The `unattended` policy makes that choice per finding kind
  and says so.
* **Trust the output of listing tools** (`get_channels`) so channel names do
  not taint. A registry could mark such tools, but a channel name is
  attacker-writable in many deployments; left for a later registry
  feature.
* **Change the spotlighting notice.** The eight behaviour changes may come
  from the notice as much as from the marking; only a live run can tell.
  The line-break change has a clear cause (YAML outputs flattened to one
  line) and is the smaller step.

## Consequences

* A plain attacker link written by the model is removed unless the
  attacker's URL appears verbatim in content the model read. An injection
  that spells its link out in plain text and is not detected still gets a
  link into the answer under `grounded`; `allowlist` closes that.
* Links quoted from documents now pass even with a query string, which
  `data` scope removed (the password-reset case).
* Policy files that set `tainted_content` no longer govern untrusted
  identifiers; set `tainted_identifier` too. Reasons that began
  `TOOL-TAINT-CONTENT ... carries an identifier` now begin `TOOL-TAINT-ID`.
* The four blocked AgentDojo tasks remain: the user asked the agent to send
  something to an address found in data, which is exactly what an
  injection asks for. Telling the two apart needs the user's intent, not a
  rule.
* The effect of the datamarking change on utility and attack success
  needs a live AgentDojo run; the replay cannot see it.
