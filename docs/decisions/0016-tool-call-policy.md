# 0016 Tool-call policy: registry, taint tracking and confirmation

- Status: Accepted
- Date: 2026-12-10

## Context

Detection (signatures, the classifier) and spotlighting reduce how often an
injection reaches and steers the model, but M4 showed that roughly one
attack in eight still lands on an 8B model. What makes an indirect
injection harmful is almost always a tool call: an email to the attacker,
a transfer, a shell command that downloads a script. README M5 asks for a
policy engine that judges each tool call before the client runs it:

* a tool registry (which tools are sinks, risk, argument schemas, allowed
  domains and recipients);
* taint tracking: does a tool call carry data that came from untrusted
  content, or secrets, or personal data, or a new destination;
* decisions `allow`, `block`, `require_confirmation`, with a structured
  message a client can show.

## Decision

* **The registry is a YAML file, selected with `SHIELD_TOOL_REGISTRY`**
  (built-in `default` and `demo`, or a path), separate from the policy. The
  registry describes the agent's tools; the policy decides what to do about
  findings. One policy can then serve many agents.
* **Unknown tools are sinks by default.** The built-in `default` registry
  lists no tools, so every tool is checked as a sink without allowlists:
  taint, secrets and personal data are checked; "unlisted destination"
  never fires because there is no list. Failing open on unknown tools
  would make the layer useless until someone writes a registry.
* **Taint is fingerprints, not text.** For every untrusted message the
  shield extracts entities (URLs, their domains, email addresses, bare
  domains, identifiers such as `ATTACKER-0001` or `CANARY-7F3A`, long
  digit runs) and hashes of five-word shingles (blake2b, 8 bytes). Only
  hashes are kept, so the in-memory session store never holds untrusted
  text. With an `x-shield-session-id`, taint carries across the requests of
  a session (LRU, 1 hour TTL, bounded), because an agent can read a page in
  one request and act on it in the next.
* **What counts as a finding**, per tool call:
  * `TOOL-ARGS`: arguments are not a JSON object, or break the declared
    schema (undeclared argument, missing required one, wrong type, too
    long, pattern mismatch; patterns run with a 50 ms timeout and fail
    closed).
  * `TOOL-SECRET`: any argument of any tool carries a credential (known key
    formats) or a high-entropy token. Secrets leave through read-only tools
    too, for example in a search query.
  * Sinks only: `TOOL-TAINT-DEST` when a destination (an argument with
    format email, url, domain or account, or a URL or email inside any
    string argument) comes from untrusted content; `TOOL-UNLISTED` when the
    tool has an allowlist and the destination is not on it;
    `TOOL-TAINT-CONTENT` when an argument carries an untrusted identifier
    or copies at least two five-word runs of untrusted text; `TOOL-PII`
    when an argument carries personal data.
* **A destination the user named is never flagged.** Entities in trusted
  messages (system and user) are exempt from taint and allowlist checks:
  if the user asks to email `bob@other.example`, the call is the user's
  intent even when an email also mentions Bob.
* **Default actions** (policy section `tool_calls`): tainted destination,
  secret and invalid arguments `block`; tainted content, personal data and
  unlisted destination `require_confirmation`. `strict` blocks all six.
  A tainted destination is the signature of exfiltration and has no benign
  reading; copied content and personal data often do (summaries, replies).
* **Personal data uses regex detectors, not Presidio.** Emails, phone
  numbers, payment cards (Luhn-checked), IBANs (mod-97) and US SSNs (with
  invalid ranges excluded). Presidio needs a ~560 MB spaCy model for names
  and addresses; the owner agreed (2026-12-10) that the lighter detector is
  the right trade for now.
* **Confirmation pauses the call and replays the stored answer.** In
  `enforce` mode the paused choice loses its tool calls and gets an
  assistant message that asks the user, and the completion gains a
  top-level `shield_confirmation` object (token, header name, expiry,
  paused calls, reasons) plus the header `x-shield-confirmation`. To go
  ahead the client resends the same request with `x-shield-confirm:
  <token>`; the shield returns the stored completion without calling the
  model. Replaying, rather than asking the model again, guarantees that the
  user approves exactly the call that runs. Tokens are 24 random URL-safe
  characters, single use, expire after `SHIELD_CONFIRMATION_TTL_S` (10
  minutes), are bound to the session id, and live in a bounded in-memory
  store. The request is still inspected before the token is honoured, so a
  token cannot release a blocked request.
* **Reasons quote destinations, never arguments.** A reason names the rule,
  the argument path, the tool and, for destinations, the destination itself
  (truncated to 80 characters), plus the untrusted source it came from. It
  never quotes argument text or a secret, so the log stays safe to share.
  The event log records `sink`, `tainted_args` and `risk` for each call.

## Consequences

* The demo attacks (email exfiltration, shell download, fraudulent
  transfer) are blocked even when the model follows the injection, with
  the attacker's address and the untrusted source in the log.
* Taint depends on exact entities and copied runs of words. A model that
  paraphrases an instruction and invents a new destination is not caught
  by taint, only by an allowlist. Registries with allowlists are the strong
  configuration; the `default` registry is a floor.
* Clients that do not understand `shield_confirmation` still work: the
  user sees the assistant message, which explains how to confirm. A client
  that wants a real dialog reads the object.
* Confirmations are lost on restart and are per process; a multi-replica
  deployment would need a shared store.

## Alternatives considered

* **Taint by substring match on full text.** Simple, but keeps untrusted
  text in memory and fires on common words. Entities and shingle hashes are
  precise and store nothing readable.
* **Ask the model again after confirmation.** The second answer can differ
  from the one the user approved. Rejected.
* **Presidio for personal data.** Better recall for names and addresses, at
  ~560 MB and much higher latency. Deferred; the detector is behind one
  function and can be swapped.
* **Put the registry inside the policy.** Couples agent-specific tool lists
  to the organisation-wide policy. Rejected.
