# Background: prompt injection and the defenses we build on

This page summarises the sources the README asks M0 to study, and records
what each one means for InjectionShield's design. Every summary was checked
against the primary source on **2026-12-05**; versions and identifiers are
given so they can be re-checked.

!!! note "How to read this page"
    Each section ends with **Implications for InjectionShield**, the design
    consequences we carry into the milestones. Numbers quoted from papers are
    the authors' results under their own setups, not results we have
    reproduced.

## Prompt injection in one paragraph

A large language model receives one stream of tokens. The system prompt,
the user's request, retrieved documents and tool outputs all arrive in that
stream, and the model has no built-in way to tell instructions from data. An
attacker who can place text anywhere in that stream can try to make the
model follow the attacker's instructions instead of the developer's or the
user's. When the attacker types into the chat box it is **direct** injection;
when the attacker plants text in content the application later reads (a web
page, an email, a tool result) it is **indirect** injection. Jailbreaks are
the subset of injection whose goal is to make the model break its safety
rules. In agents that can call tools, a successful injection turns into
actions: data exfiltration, unwanted emails, shell commands.

## OWASP Top 10 for LLM Applications: LLM01:2026 Prompt Injection

**Source:** OWASP GenAI Security Project, *OWASP Top 10 for LLM Applications*,
2026 edition (published 4 August 2026),
[genai.owasp.org](https://genai.owasp.org/) and the canonical Markdown at
[GenAI-Security-Project/GenAI-LLM-Top10](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10)
(`2026/final/LLM01_PromptInjection.md`).

!!! info "Edition note"
    The README was written against the 2025 list, where prompt injection was
    also LLM01. The 2026 edition keeps it at LLM01, renames *System Prompt
    Leakage* to **LLM08:2026 Hidden Context Exposure**, moves **Excessive
    Agency** up to LLM03 and **Improper Output Handling** down to LLM10. This
    project maps to the 2026 IDs from now on.

**Summary.**

* The entry defines prompt injection as any input (user text, retrieved
  content, tool output, images, audio, memory) that changes model behaviour
  in ways the developer did not intend, and states that LLMs make no
  architectural distinction between instructions and data.
* It distinguishes **direct** injection (including jailbreaks, and also
  *unintentional* injection when a user pastes conflicting content) from
  **indirect** injection, and grades indirect delivery surfaces as untrusted
  (public web, unknown email), semi-trusted (issue trackers, package READMEs)
  and trusted-but-writable (the developer's own repositories and mail).
* It lists outcomes that match this project's threat model: sensitive data
  disclosure, unauthorised tool calls up to command execution, exfiltration
  through image URLs and invisible Unicode, and persistent compromise via
  memory or RAG poisoning.
* Its position is that **no reliable prevention exists today**, so defense
  must be architectural and layered. Mitigations it lists include: a
  deterministic policy engine that holds credentials and re-validates tool
  calls; stripping Unicode tag (U+E0000–U+E007F), variation-selector and
  zero-width characters at every ingest and render boundary; provenance-
  labelled channels for external content; human confirmation for privileged
  or irreversible actions; Meta's "Rule of Two" capability budget; and
  testing against **adaptive** attackers rather than reporting static attack
  success only.

**Implications for InjectionShield.**

* The layered design (L1–L4) and the "do not claim to solve it" non-goal are
  the mainstream position, not a hedge.
* The normaliser (M2) must strip tag, variation-selector and zero-width
  characters, and the output guard (M5) must do so on the render side too.
* L3 is the load-bearing layer for agents: deterministic, outside the model,
  with `require_confirmation` as a first-class action.
* M6 must include an adaptive-attacker evaluation; static ASR alone would
  not meet the bar OWASP now sets.

## MITRE ATLAS techniques

**Source:** MITRE ATLAS data, release **2026.11** (format 6.2.0), from
[mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data)
`dist/v6/ATLAS-2026.11.yaml`. Browse at [atlas.mitre.org](https://atlas.mitre.org/).

The techniques relevant to this project, with IDs and names exactly as they
appear in that release:

| ID | Name | Where InjectionShield acts |
|---|---|---|
| AML.T0051 | LLM Prompt Injection | L1, L2 |
| AML.T0051.000 | Direct | L1 |
| AML.T0051.001 | Indirect | L2, spotlighting |
| AML.T0054 | LLM Jailbreak | L1 |
| AML.T0068 | LLM Prompt Obfuscation | Normaliser, L1, L2 |
| AML.T0069.002 | System Prompt (under *Discover LLM System Information*) | L4 leak detection |
| AML.T0070 | RAG Poisoning | L2 |
| AML.T0080 | AI Agent Context Poisoning | L2, L3 |
| AML.T0053 | AI Agent Tool Invocation | L3 |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | L3 |
| AML.T0077 | LLM Response Rendering | L4 |

Mitigations in the same release that InjectionShield implements in part:
**AML.M0020** Generative AI Guardrails, **AML.M0029** Human In-the-Loop for
AI Agent Actions, **AML.M0030** Restrict AI Agent Tool Invocation on
Untrusted Data, and **AML.M0033** Input and Output Validation for AI Agent
Components.

!!! warning "IDs change between releases"
    Older write-ups cite *AML.T0056 Extract LLM System Prompt* and
    *AML.T0057 LLM Data Leakage*. Neither ID is present in release 2026.11;
    system prompt discovery now sits under AML.T0069.002. Always cite the
    release you checked.

**Implications for InjectionShield.** Signatures (M2) and reference pages
carry an `atlas` field pinned to release 2026.11, and the telemetry schema
can carry the technique ID so Sigma rules can group by technique.

## Greshake et al. (2023): indirect prompt injection

**Source:** K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz,
M. Fritz. *Not what you've signed up for: Compromising Real-World
LLM-Integrated Applications with Indirect Prompt Injection.*
[arXiv:2302.12173](https://arxiv.org/abs/2302.12173) (v2, May 2023);
published at ACM AISec 2023
([doi:10.1145/3605764.3623985](https://doi.org/10.1145/3605764.3623985)).

**Summary.** The paper introduced and named **indirect prompt injection**:
because LLM-integrated applications "blur the line between data and
instructions", an attacker who plants a prompt in data the application will
retrieve can control it remotely without ever talking to it. The authors
give a security taxonomy of impacts (data theft, worming, information
ecosystem contamination, among others) and demonstrate the attacks against
Bing's GPT-4-powered Chat, code-completion engines and synthetic GPT-4
applications.

**Implications for InjectionShield.** This is the reason the L2 content
guard exists and the reason provenance is a core type: tool output and
retrieved content are untrusted by default, and the attacker does not need
access to the user prompt at all.

## Hines et al. (2024): Spotlighting

**Source:** K. Hines, G. Lopez, M. Hall, F. Zarfati, Y. Zunger, E. Kiciman
(Microsoft). *Defending Against Indirect Prompt Injection Attacks With
Spotlighting.* [arXiv:2403.14720](https://arxiv.org/abs/2403.14720) (2024).

**Summary.** Spotlighting is a family of prompt-engineering defenses whose
key insight is to transform untrusted input so that it carries "a reliable
and continuous signal of its provenance". Three modes are described:

1. **Delimiting:** wrap untrusted content in special markers and tell the
   model never to follow instructions between them.
2. **Datamarking:** interleave a special token through the untrusted text
   (for example between every word) so the provenance signal is present
   throughout, not only at the edges.
3. **Encoding:** transform the untrusted text (for example base64) and tell
   the model it is data; this needs a model capable enough to work with the
   encoded text.

With GPT-family models the authors report attack success falling from more
than 50% to below 2%, with minimal impact on task performance.

**Implications for InjectionShield.** M4 implements all three modes, uses a
random per-request boundary or marker so an attacker cannot pre-compute it,
and measures each mode on our own local model, because results from GPT
models do not transfer automatically to a 7–8B model. OWASP LLM01:2026 notes
that provenance marking helps against non-adaptive attacks but can be
mimicked by an attacker who knows the scheme, so spotlighting is one layer,
not the defense.

## Debenedetti et al. (2024): AgentDojo

**Source:** E. Debenedetti, J. Zhang, M. Balunović, L. Beurer-Kellner,
M. Fischer, F. Tramèr. *AgentDojo: A Dynamic Environment to Evaluate Prompt
Injection Attacks and Defenses for LLM Agents.*
[arXiv:2406.13352](https://arxiv.org/abs/2406.13352); NeurIPS 2024 Datasets
and Benchmarks track. Code:
[ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo).

**Summary.** AgentDojo is an extensible evaluation framework, not a static
test suite. It ships **97 realistic user tasks** (workspace, banking, travel,
Slack-style environments) and **629 security test cases**, plus attack and
defense implementations from the literature. It measures **utility** (benign
task success), **utility under attack** and **targeted attack success
rate**. The authors find that current LLMs fail many tasks even without
attacks, and that existing attacks break some security properties but not
all.

**Implications for InjectionShield.** AgentDojo is the M6 benchmark for
agent-level claims. Because InjectionShield is a proxy, it can be plugged in
by pointing AgentDojo's model at the proxy, or as a pipeline defense. We
report utility alongside ASR, since a defense that blocks everything has
zero ASR and zero value, and we compare against AgentDojo's built-in
baseline defenses.

## The Dual LLM pattern (Willison, 2023)

**Source:** S. Willison, *The Dual LLM pattern for building AI assistants that
can resist prompt injection*, 25 April 2023,
[simonwillison.net](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/).

**Summary.** The pattern splits the assistant into:

* a **Privileged LLM** that only sees trusted input (the user) and can call
  tools;
* a **Quarantined LLM** that processes untrusted content and has no tool
  access; and
* a **Controller**, ordinary non-LLM code, that runs both models, executes
  the privileged model's actions and shows results to the user.

The privileged model never sees untrusted text. It manipulates it only by
reference (`$VAR1`, `$VAR2`), and the controller substitutes the real content
when displaying it. Willison is explicit about the limits: the design is
complex and any leak of untrusted text into the privileged model breaks it,
it degrades user experience, chained outputs stay tainted, and users can
still be socially engineered. He called the result "pretty bad" while
arguing it was better than nothing.

**Implications for InjectionShield.** A full dual-LLM split requires owning
the agent loop, which a transparent proxy does not. We take the core idea
that matters at the proxy boundary: track which content is untrusted, and
treat any tool call whose arguments derive from it as tainted (L3).

## CaMeL (Debenedetti et al., 2025): defeating prompt injections by design

**Source:** E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini,
D. Fabian, C. Kern, C. Shi, A. Terzis, F. Tramèr (Google DeepMind and ETH
Zürich). *Defeating Prompt Injections by Design.*
[arXiv:2503.18813](https://arxiv.org/abs/2503.18813) (2025).

**Summary.** CaMeL builds a protective system layer around the LLM. A
privileged model turns the user's request into a program; a custom
interpreter executes it, using a quarantined model only to parse untrusted
data. Because control flow comes from the trusted query, "the untrusted data
retrieved by the LLM can never impact the program flow". Every value carries
**capabilities** (metadata about its sources and allowed readers), and
security policies checked at each tool call stop private data flowing to
unauthorised sinks. The guarantees hold even if the underlying model is
susceptible to injection. On AgentDojo, CaMeL solves **67% of tasks with
provable security**. Willison's later note (11 April 2025) credits CaMeL with
identifying a flaw in the original Dual LLM proposal and addressing it with
capability tracking.

**Implications for InjectionShield.**

* CaMeL is the principled end state; InjectionShield is a pragmatic,
  drop-in approximation for agents we do not control. Our L3 taint tracking
  (README section 4) is a heuristic version of CaMeL's data-flow policies:
  we infer taint from token overlap with untrusted content rather than
  tracking it exactly through an interpreter. This is weaker, and the docs
  and results must say so.
* CaMeL's sink-centric policies (who may receive which data) shape the M5
  tool registry: `sink`, allowed recipients and domains per tool.
* CaMeL is a useful comparison point in M6 write-ups, even though it is not
  a drop-in proxy.

## What this means for the M1–M7 plan

| Finding | Where it lands |
|---|---|
| No single control is sufficient; report residual ASR honestly | Non-goals, M6 report |
| Provenance is the root distinction; tool output is untrusted by default | `Provenance` core type, M1 provenance inference |
| Invisible Unicode is both an injection and an exfil channel | M2 normaliser and signatures, M5 output guard |
| Deterministic tool-call mediation is load-bearing for agents | M5 tool-call policy, `require_confirmation` action |
| Spotlighting helps against non-adaptive attacks, model-dependent | M4 ablation per mode on the local model |
| Static ASR is not enough; test adaptive attackers | M6 adaptive-attacker loop |
| Utility must be reported with ASR | M6 AgentDojo utility and utility under attack |
