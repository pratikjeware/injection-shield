# 0017 Output guard and streaming

- Status: Accepted
- Date: 2026-12-10

## Context

An injected model can leak data without any tool: a markdown image whose
URL carries the secret is fetched by the client as soon as the answer
renders. Answers can also repeat secrets, personal data, or the system
prompt. README M5 asks for an output guard (image and link domain
allowlist, secret and personal-data redaction, system-prompt-leak
detection) and for streaming, buffering until a safe boundary. Until now
the proxy refused `stream: true` (ADR 0008).

## Decision

* **The output guard edits rather than refuses.** In policy section
  `output`, the default actions are `sanitize` for unlisted images,
  data-carrying links and sensitive data, and `block` for a system-prompt
  leak. Sanitizing keeps the useful part of the answer:
  * `OUT-IMAGE`: a markdown image, reference-style image or HTML `<img>`
    whose host is not allowed is replaced by `[image removed by
    InjectionShield]`. Images with no host (relative paths) pass; other
    schemes (`data:`, `javascript:`) do not.
  * `OUT-LINK`: a link to an unlisted host is removed only if it carries a
    query string or fragment, the part that can hold data. A markdown link
    keeps its text; a bare URL becomes `[link removed by InjectionShield]`.
    Plain citations such as `https://news.example/story` stay.
  * `OUT-SENSITIVE`: credentials, high-entropy tokens, payment cards,
    IBANs and US SSNs become `[REDACTED:<kind>]`. Email addresses and phone
    numbers in answers are normal (a summary of an inbox) and are not
    redacted.
  * `OUT-PROMPT-LEAK`: the answer repeats at least eight five-word runs of
    the trusted system messages (or all of them, for a short prompt); a
    prompt of fewer than three runs is not checked.
* **Allowed hosts** are the registry's `output.allowed_domains` (subdomains
  included) plus every domain named in a trusted message, so an image the
  user pasted renders.
* **Streaming is supported.** In `monitor` mode chunks pass through as they
  arrive and the assembled answer is inspected and logged at the end. In
  `enforce` mode:
  * text is buffered per choice until a safe boundary (end of a line, or
    `.`, `!`, `?`, `;`, `:` followed by whitespace) after which no markdown
    image, link, reference definition or HTML tag is still open; the
    segment then goes through the guard. Sentence ends are used rather than
    any whitespace so a card number (digits and spaces) is never split.
    Text with no boundary is released after 16,000 characters;
  * blocking findings are checked on all text released so far, so a
    system-prompt leak stops the stream once it is recognised;
  * tool calls are buffered until the choice finishes and judged whole,
    like a non-streamed answer; a blocked choice ends with the shield's
    notice and `finish_reason: "content_filter"`, a paused one with the
    confirmation request and `shield_confirmation` on the last chunk;
  * a confirmed release or a shield-written answer to a streaming request
    is sent as a short chunk stream.
* **For streams, `x-shield-action` reports the request inspection only.**
  Headers go out before the answer exists. The answer's decision is in the
  event log and visible in the stream (`content_filter`,
  `shield_confirmation`).
* **One combined decision per choice.** The response decision is the most
  severe action of the M2 signatures on the answer, the tool-call policy
  and the output guard; every verdict is logged.

## Consequences

* The markdown exfiltration scenario is defused twice: the guard removes
  the image, and the M2 image signature blocks the answer under the
  default policy.
* A streamed answer reaches the user sentence by sentence rather than
  token by token in `enforce` mode. Text released before a later finding
  (for example the first sentences of a leak) cannot be recalled.
* Prompt-leak detection needs verbatim runs of five words; a paraphrased
  leak is not caught.

## Alternatives considered

* **Block every answer with an unlisted image.** Safe but loses the answer
  for a harmless chart. Sanitize is the default; `block` is one setting.
* **Buffer whole streamed answers.** Simplest and safest, but removes the
  point of streaming. Safe-boundary buffering keeps most of the latency
  benefit.
* **Guard each token as it arrives.** Cannot recognise an image or a card
  number split across tokens. Rejected.
