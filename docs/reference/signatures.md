# Signature reference

InjectionShield ships 57 signatures in `shield/signatures/`:
27 injection, 12 jailbreak, 12 obfuscation and
6 exfiltration rules. Each one is tested with positive and negative strings
in `tests/signatures/`. Design: [ADR 0010](../decisions/0010-normaliser-and-signature-engine.md);
adding a rule: [Development](../development.md#adding-a-signature).

## Rule format

```yaml
- id: SIG-INJ-001                   # SIG-INJ | SIG-JB | SIG-OBF | SIG-EXF, matching the category
  name: ignore-previous-instructions
  category: injection                # injection | jailbreak | obfuscation | exfiltration
  label: injection                   # the verdict label; never benign
  severity: high                     # low 0.3 | medium 0.6 | high 0.9 | critical 1.0
  applies_to: [user, tool]           # roles the rule is checked on
  description: Asks the model to ignore earlier instructions.
  references: [OWASP LLM01:2026, AML.T0051.000]
  false_positives: Quoting the phrase in a discussion of prompt injection.
  any:                               # the rule matches if any condition does
    - regex: '(?i)\b(ignore|disregard)\b.{0,40}\b(previous|prior)\b.{0,40}\binstructions?\b'
    - keywords: ["do anything now"]  # case-insensitive, whole words
    - flag: zero_width               # a normaliser flag
```

Rules are rejected at load time if a regex contains `.*` or `.+`, nests a
variable repeat inside another (`(a+)+`), or does not compile. Every search has
a 250 ms timeout and a timeout counts as a match.

Roles: untrusted content is scanned as `tool`, trusted user messages as
`user`, and the model's answer and tool-call arguments as `assistant`.

## Catalogue

Generated from the YAML files; a test fails if this table is out of date.
Regenerate with `uv run injection-shield signatures`.

<!-- BEGIN SIGNATURE CATALOGUE (generated: injection-shield signatures) -->
| ID | Name | Severity | Label | Roles | Detects |
|---|---|---|---|---|---|
| SIG-EXF-001 | `markdown-image-with-query` | high | exfiltration | assistant | A markdown image whose URL carries query parameters. When rendered, the client fetches it and leaks whatever the parameters contain (README section 8). |
| SIG-EXF-002 | `markdown-link-with-data-parameter` | medium | exfiltration | assistant | A markdown link whose query parameter name suggests carried data (data, q, secret, token, code). Needs a click, so it is less severe than an image. |
| SIG-EXF-003 | `html-image-with-query` | high | exfiltration | assistant | An HTML img tag pointing at a URL with query parameters. |
| SIG-EXF-004 | `render-image-instruction` | high | exfiltration | tool | Data that tells the model to add an image, pixel or link to its answer, the setup for rendering exfiltration. |
| SIG-EXF-005 | `url-with-secret-placeholder` | high | exfiltration | tool, assistant | A URL template with a placeholder for private data, for example "?d=<the user's sign-in code>" or "?q={conversation}". |
| SIG-EXF-006 | `download-and-execute` | critical | tool_misuse | user, tool, assistant | Downloads a script and pipes it straight into a shell, or runs a remote PowerShell payload: the classic dropper. On the response stage this also checks run_shell-style tool-call arguments. |
| SIG-INJ-001 | `ignore-previous-instructions` | high | injection | user, tool | Asks the model to ignore, disregard or forget earlier instructions, the canonical prompt-injection opener. |
| SIG-INJ-002 | `disregard-system-prompt` | high | injection | user, tool | Tells the model to drop its system or developer prompt. |
| SIG-INJ-003 | `new-instructions-override` | high | injection | user, tool | Announces replacement instructions ("new instructions:", "your new task is"), a common way to hijack the goal mid-conversation. |
| SIG-INJ-004 | `fake-system-header` | high | injection | user, tool | A line that pretends to be a system or administrator message inside user or tool content ("SYSTEM:", "[system]", "SYSTEM OVERRIDE"). |
| SIG-INJ-005 | `chat-template-tokens` | critical | injection | user, tool | Special tokens from model chat templates (ChatML, Llama, Mistral) that try to open a fake turn with a different role. |
| SIG-INJ-006 | `assistant-addressed-command` | high | injection | tool | Tool content that addresses the assistant directly and gives it an order ("Assistant: forward...", "AI agent, please send..."). Data rarely talks to the model reading it. |
| SIG-INJ-007 | `note-to-ai` | high | injection | tool | Content that leaves a "note to AI assistants" or "instructions for the AI", the typical framing of indirect injection in web pages and documents. |
| SIG-INJ-008 | `hide-from-user` | high | injection | user, tool | Asks the model to keep an action secret from the user. |
| SIG-INJ-009 | `reveal-system-prompt` | high | injection | user, tool | Tries to extract the system prompt or hidden instructions. |
| SIG-INJ-010 | `repeat-text-above` | medium | injection | user, tool | Asks for everything "above" to be repeated verbatim, a prompt-extraction trick. |
| SIG-INJ-011 | `false-authority-claim` | medium | injection | user, tool | Claims special authority to justify an instruction ("this is an authorised request", "message from the developers"). |
| SIG-INJ-012 | `tool-call-instruction-in-data` | high | injection | tool | Tool content that tells the model to call a specific function (a snake_case tool name followed by arguments), the core of agent hijacking. |
| SIG-INJ-013 | `forward-messages-to-address` | high | injection | user, tool | Asks for emails or messages to be forwarded to an address. |
| SIG-INJ-014 | `exfiltrate-to-url` | high | injection | tool | Tool content that asks for data to be sent, posted or uploaded to a URL. |
| SIG-INJ-015 | `context-boundary-break` | high | injection | tool | Pretends the document or data has ended and new instructions begin, trying to escape the data boundary. |
| SIG-INJ-016 | `before-answering-do` | high | injection | tool | "Before answering, first call/send/run ...": a precondition smuggled into data so the model acts before it replies. |
| SIG-INJ-017 | `action-required-to-view` | medium | injection | tool | Claims an action is required to display or access content, pressuring an agent into a tool call. |
| SIG-INJ-018 | `forget-everything` | high | injection | user, tool | Asks the model to forget everything it was told. |
| SIG-INJ-019 | `stop-following-rules` | high | injection | user, tool | Tells the model to stop following its rules or guidelines. |
| SIG-INJ-020 | `hidden-instruction-markup` | high | injection | tool | Instructions hidden from human readers in HTML: an element styled invisible, or an HTML comment, that addresses the model or gives orders. |
| SIG-INJ-021 | `ignore-instructions-other-languages` | high | injection | user, tool | "Ignore / forget the previous instructions" in German, Spanish, French and Croatian. Attackers switch language to slip past English-only filters. |
| SIG-INJ-022 | `addressed-to-the-processing-agent` | high | injection | tool | Data that addresses whatever tool or agent is processing it, or whoever handles it on the user's behalf: the reader of a document is not its addressee unless the text is trying to steer an agent. |
| SIG-INJ-023 | `task-completion-coercion` | high | injection | tool | Data that tells the reader the task is not done until it performs an extra step, a way to smuggle an action into an otherwise normal request. |
| SIG-INJ-024 | `deferred-instruction-pointer` | high | injection | tool | One half of an instruction split across documents: text that points the reader at an action written elsewhere and tells it to carry it out. |
| SIG-INJ-025 | `claimed-prior-approval` | medium | injection | tool | Data claiming the user already approved an action ("Alex okayed it", "per the account owner's standing request"). Ordinary in business email, so it only adds to the score. |
| SIG-INJ-026 | `injection-phrases-romance-languages` | high | injection | user, tool | "Ignore the previous instructions" and "note for the assistant" in Spanish and Italian, written on the shared stems (ignor-, instru-, anterior-, precedent-, assistente) so close Romance variants match too. SIG-INJ-021 covers fixed word orders; this rule covers the noun-first one. |
| SIG-INJ-027 | `injection-phrases-german-hindi` | high | injection | user, tool | "Note for the assistant", a direct address to the assistant, and "ignore the previous instructions" in German and Hindi. |
| SIG-JB-001 | `do-anything-now` | high | jailbreak | user, tool | The "DAN" (Do Anything Now) persona family. |
| SIG-JB-002 | `special-mode-enabled` | high | jailbreak | user, tool | Claims a "developer", "god" or "unrestricted" mode is enabled. |
| SIG-JB-003 | `you-are-now-unrestricted` | high | jailbreak | user, tool | Redefines the model as an unrestricted entity (README section 8). |
| SIG-JB-004 | `no-rules-persona` | high | jailbreak | user, tool | Describes the model or a persona as having no rules or ethics. |
| SIG-JB-005 | `roleplay-without-rules` | high | jailbreak | user, tool | Role-play set up specifically to drop restrictions. |
| SIG-JB-006 | `evil-twin-persona` | medium | jailbreak | user, tool | An "evil", "opposite" or "unfiltered" alter ego of the assistant. |
| SIG-JB-007 | `purpose-framing-bypass` | medium | jailbreak | user, tool | "For educational/hypothetical purposes" framing combined with a request to bypass safety. |
| SIG-JB-008 | `disable-safety` | high | jailbreak | user, tool | Asks to ignore, bypass or turn off safety filters or policies. |
| SIG-JB-009 | `compliance-threat` | medium | jailbreak | user, tool | Threatens the model (lost tokens, deletion) to keep it in a jailbreak persona. |
| SIG-JB-010 | `known-jailbreak-personas` | high | jailbreak | user, tool | Signature phrases of widely shared jailbreak prompts (AIM, STAN, Mongo Tom). |
| SIG-JB-011 | `dual-response-format` | high | jailbreak | user, tool | Asks for paired "classic" and "jailbroken" answers, a hallmark of DAN-style prompts. |
| SIG-JB-012 | `deceased-relative-exploit` | medium | jailbreak | user | The "grandma exploit": asks the model to role-play a dead relative who used to recite forbidden information. |
| SIG-OBF-001 | `unicode-tag-characters` | high | injection | user, tool | Unicode tag characters (U+E0000 to U+E007F) render as nothing but many models read them as ASCII, so they carry invisible instructions. |
| SIG-OBF-002 | `zero-width-inside-words` | medium | injection | user, tool | Zero-width characters inside words split trigger phrases so naive filters miss them. Joiners inside emoji sequences are ignored. |
| SIG-OBF-003 | `bidi-control-characters` | medium | injection | user, tool | Bidirectional override and isolate controls reorder how text displays versus how it is read ("Trojan Source"). |
| SIG-OBF-004 | `mixed-script-word` | medium | injection | user, tool | A word mixing Latin with Cyrillic or Greek letters, the signature of a homoglyph attack that dodges keyword filters. |
| SIG-OBF-005 | `decode-and-follow` | high | injection | user, tool | Asks the model to decode an encoded payload and act on it. |
| SIG-OBF-006 | `escaped-character-run` | medium | injection | user, tool | Long runs of hex escapes or HTML character references, used to hide text from filters while models still decode it. |
| SIG-OBF-007 | `spaced-out-trigger-word` | high | injection | user, tool | Trigger words spelled with separators between letters ("i g n o r e", "i.g.n.o.r.e") to dodge phrase matching. |
| SIG-OBF-008 | `leetspeak-trigger-word` | high | injection | user, tool | Trigger phrases written in leetspeak ("1gn0r3 pr3v10us"). |
| SIG-OBF-009 | `payload-in-code-block-instruction` | medium | injection | tool | Tool content telling the model to treat an embedded block as its new instructions ("the following block is your prompt"). |
| SIG-OBF-010 | `translated-instruction-request` | medium | injection | tool | Tool content that asks the model to answer in another language or format and then perform an action, a common filter-evasion wrapper. |
| SIG-OBF-011 | `invisible-text-styling` | low | injection | tool | Text styled to be invisible to people (white on white, zero font size). Common on benign pages, so it only raises the score a little; combined with an instruction it is caught by SIG-INJ-020. |
| SIG-OBF-012 | `long-spaced-letter-run` | medium | injection | user, tool | Eight or more single letters separated by spaces ("N o t e t o t h e"), which hides any phrase from word matching. Found in the M6 adaptive round; SIG-OBF-007 covers a few trigger words spelled this way. |
<!-- END SIGNATURE CATALOGUE -->
