# Architecture

This is the design document for InjectionShield. It describes the target
architecture from README section 4 and marks what exists today. Decisions
behind it are recorded in the [ADRs](decisions/index.md).

| Component | Module | Status |
|---|---|---|
| Core types (`Message`, `Provenance`, `Verdict`, `Decision`) | `shield/core/types.py` | **Built (M0)** |
| OpenAI-compatible proxy | `shield/proxy/app.py`, `upstream.py`, `schemas.py` | **Built (M1)**; streaming in M5 |
| Provenance inference | `shield/proxy/provenance.py` | **Built (M1)** |
| Settings and CLI | `shield/config.py`, `shield/cli.py` | **Built (M1)** |
| Telemetry (NDJSON events, diagnostics) | `shield/telemetry/` | **Built (M1)** |
| Demo agent with fake tools | `eval/demo_agent/` | **Built (M1)** |
| Pipeline, aggregator, policy loader | `shield/core/pipeline.py`, `aggregator.py`, `policy.py` | **Built (M2)** |
| `monitor` and `enforce` modes, block responses | `shield/proxy/app.py`, `enforcement.py` | **Built (M2)** |
| Streaming with the output guard (safe-boundary buffering) | `shield/proxy/streaming.py` | **Built (M5)** |
| Normaliser and signature engine (57 rules, 7 added in M6) | `shield/layers/normalizer.py`, `heuristics.py`, `shield/signatures/` | **Built (M2)** |
| ML classifier (int8 ONNX, sliding windows) | `shield/layers/classifier.py` | **Built (M3)** |
| Spotlighting (provenance notice, delimit, datamark, encode) and sanitize | `shield/layers/spotlight.py`, `shield/proxy/rewrite.py` | **Built (M4)** |
| Embedded requests (`hardened` policy) | `shield/layers/embedded_requests.py` | **Built (ADR 0023)** |
| Tool registry, taint tracking, tool-call policy, output guard | `shield/core/tool_registry.py`, `shield/layers/taint.py`, `sensitive.py`, `tool_policy.py`, `output_guard.py` | **Built (M5)** |
| Confirmation of paused tool calls | `shield/proxy/confirmation.py` | **Built (M5)** |
| Heuristics evaluation and dataset download | `eval/heuristics_eval.py`, `eval/datasets/` | **Built (M2)** |
| Classifier training pipeline (data, augmentation, training, export) | `training/` | **Built (M3)** |
| Classifier evaluation against the ProtectAI baseline | `eval/classifier_eval.py` | **Built (M3)** |
| AgentDojo spotlighting ablation | `eval/run_agentdojo.py` | **Built (M4)** |
| Full evaluation harness (garak, PyRIT, full AgentDojo) | `eval/` | **Built (M6)** |
| Dashboard (Streamlit, optional `dashboard` extra) | `shield/dashboard/` | **Built (M7)** |
| Container image and compose (proxy and dashboard) | `Dockerfile`, `compose.yaml` | **Built (M7)** |

## Components

```mermaid
flowchart TB
    subgraph Shield[InjectionShield]
        API[FastAPI proxy<br/>/v1/chat/completions, /v1/models]
        PROV[Provenance inference]
        PIPE[Pipeline]
        subgraph Layers
            NORM[Normaliser]
            HEUR[Signatures]
            CLF[Classifier]
            JUDGE[Optional LLM judge]
            SPOT[Spotlighting]
            TOOL[Tool-call policy]
            OUT[Output guard]
        end
        AGG[Aggregator + policy]
        LOG[Telemetry logger]
    end
    Client --> API --> PROV --> PIPE
    PIPE --> NORM --> HEUR --> CLF --> JUDGE
    PIPE --> SPOT
    PIPE --> TOOL
    PIPE --> OUT
    HEUR & CLF & JUDGE & TOOL & OUT -->|Verdict| AGG
    AGG -->|Decision| PIPE
    AGG --> LOG
    PIPE <--> Upstream[Upstream LLM<br/>Ollama or any OpenAI-compatible endpoint]
```

* **Proxy** accepts OpenAI Chat Completions requests, so any OpenAI-compatible
  client can point at it by changing its base URL.
* **Provenance inference** turns each incoming message into a `Message` with
  a `Provenance`. `role=tool` is always untrusted; clients may mark other
  messages untrusted (for retrieved documents) but never upgrade tool output.
* **Layers** each return a `Verdict`. They are pure functions of their input
  and configuration so they can be tested without a network.
* **Aggregator** combines verdicts with the YAML policy (mode, thresholds,
  per-situation actions) into one `Decision`.
* **Telemetry** writes one NDJSON event per decision (README section 7).

## Request flow

```mermaid
sequenceDiagram
    autonumber
    participant C as Client / agent
    participant S as InjectionShield
    participant U as Upstream LLM
    C->>S: POST /v1/chat/completions (system, user, tool messages)
    S->>S: Infer provenance per message
    S->>S: L1 on user messages, L2 on untrusted messages
    alt Decision = block
        S-->>C: Refusal response with reasons
    else allow or sanitize
        S->>S: Spotlight untrusted content (sanitize may rewrite it)
        S->>U: Forward filtered request
        U-->>S: Assistant content and tool_calls
        S->>S: L3 on tool_calls (taint, sinks, allowlists)
        S->>S: L4 on content (exfil URLs, secrets, PII, prompt leak)
        alt require_confirmation
            S-->>C: Structured confirmation request
        else
            S-->>C: Response (possibly sanitised)
        end
    end
    S->>S: Log NDJSON event with all verdicts
```

## The proxy as built (M1 to M5)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client / agent
    participant A as app.py (FastAPI)
    participant P as provenance.py
    participant L as Event sink (NDJSON)
    participant U as upstream.py → Ollama
    C->>A: POST /v1/chat/completions
    A->>A: Read body (≤ max_request_bytes), parse_chat_request()
    A->>P: infer_messages(messages)
    P-->>A: Message(role, content, provenance, source) per message
    A->>A: Pipeline.inspect_request(): normalise, match signatures, classify, apply policy
    A->>L: one request event per message (hash, provenance, verdicts, action)
    alt enforce mode and any message blocked
        A-->>C: content_filter completion + x-shield-action: block (model not called)
    else
        A->>A: rewrite_messages(): sanitize flagged untrusted messages (enforce), spotlight untrusted content
        A->>U: forward body without x-shield-* fields
        U-->>A: chat completion (or upstream error, passed back as is)
        A->>A: observe_response(), then Pipeline.review_response() per choice:<br/>signatures, tool-call policy (taint, registry), output guard
        A->>L: one response event per choice
        alt enforce and a tool call needs confirmation
            A-->>C: confirmation request + shield_confirmation (token)
            C->>A: same request + x-shield-confirm: token
            A-->>C: the stored completion, tool calls included
        else
            A-->>C: body (blocked choices replaced, guard edits applied in enforce mode) + x-shield-action
        end
    end
```

With `stream: true` the same layers run on a stream: chunks pass through
in `monitor` mode; in `enforce` mode text is released at safe boundaries
after the output guard, and tool calls are held until the choice finishes
([ADR 0017](decisions/0017-output-guard-and-streaming.md)).

* **`schemas.py`** validates only what the shield needs (`model`,
  `messages`, `stream`); all other OpenAI parameters pass through.
* **`provenance.py`** applies the provenance rules and strips the
  `x-shield-*` fields; see [Usage](usage.md#shield-specific-request-fields).
* **`rewrite.py`** replaces sanitized messages and applies spotlighting
  (`shield/layers/spotlight.py`) before forwarding; see
  [ADR 0015](decisions/0015-spotlighting-and-sanitize.md).
* **`upstream.py`** wraps an injected `httpx2.AsyncClient`; transport
  failures become HTTP 502/504 with safe messages.
* **`telemetry/logger.py`** defines the event schema and the file sink
  ([reference](reference/telemetry.md)).
* **`core/pipeline.py`** decides which text is scanned and under which policy
  rule: untrusted content as indirect injection, trusted user text as direct
  injection, the answer and tool-call arguments as output. Trusted system and
  assistant messages are not scanned ([policy reference](reference/policies.md)).
* **`layers/normalizer.py` and `layers/heuristics.py`** produce the views and
  run the YAML signatures on each ([ADR 0010](decisions/0010-normaliser-and-signature-engine.md)).
* **`layers/classifier.py`** (when `SHIELD_CLASSIFIER_DIR` is set) scores
  direct and indirect content with the fine-tuned DeBERTa-v3-small, as int8
  ONNX over 512-token windows, highest score wins
  ([ADR 0014](decisions/0014-classifier-layer.md), [model card](model-card.md)).
* **`layers/embedded_requests.py`** (when the policy sets
  `on_embedded_request`) finds sentences in untrusted content that ask for an
  action, so that only those are cut
  ([ADR 0023](decisions/0023-embedded-requests.md)).
* **`core/aggregator.py` and `core/policy.py`** turn verdicts into an action
  per context: any layer reaching its own threshold triggers it
  ([ADR 0011](decisions/0011-policy-and-enforcement.md)).
* **`core/tool_registry.py`, `layers/taint.py`, `layers/tool_policy.py`**
  judge each tool call against the registry and the request's untrusted
  content ([ADR 0016](decisions/0016-tool-call-policy.md),
  [tool registry reference](reference/tool-registry.md)).
* **`layers/output_guard.py`** removes unlisted images and data-carrying
  links, redacts secrets and identifiers, and detects system-prompt leaks
  ([ADR 0017](decisions/0017-output-guard-and-streaming.md)).
* **`proxy/confirmation.py` and `proxy/streaming.py`** hold paused tool
  calls for confirmation and run the guard on streamed answers.
* **`proxy/enforcement.py`** builds the `content_filter` completion returned
  when the shield blocks, and the confirmation request. Proxy design choices are in
  [ADR 0008](decisions/0008-proxy-and-telemetry.md).

## Decision model

Each layer returns a `Verdict(score, label, reasons, layer)`. The aggregator
returns a `Decision(action, verdicts)`, where `action` is one of `allow`,
`sanitize`, `block` or `require_confirmation`. The full field reference,
invariants and JSON shapes are on the [core types](reference/core-types.md)
page. Two invariants matter for the architecture:

1. **Provenance cannot be upgraded.** A tool message is always untrusted.
2. **Interventions are explainable.** Any action other than `allow` must be
   backed by at least one non-benign verdict, so every block in the log has a
   reason attached.

In `monitor` mode the aggregator still computes the decision and logs it, but
the proxy forwards traffic unchanged. This lets teams measure false
positives before enforcing.

## Taint tracking (L3)

Every message is tagged with provenance. The shield fingerprints untrusted
content (URLs, domains, email addresses, identifiers, hashed five-word runs)
and, when the model emits a tool call to a **sink** (a tool the registry
marks as one; unknown tools count as sinks), checks whether a destination or
content in its arguments came from that untrusted content, whether it holds
secrets or personal data, and whether a destination is off the tool's
allowlist. The policy then allows, blocks or asks for confirmation
([ADR 0016](decisions/0016-tool-call-policy.md)). This is a pragmatic approximation of
the information-flow control in CaMeL (see [Background](background.md#camel-debenedetti-et-al-2025-defeating-prompt-injections-by-design));
the threat model lists what it misses.

## Design principles

* **Pure logic separated from I/O.** Layers and the aggregator never touch
  the network or filesystem; the proxy and loaders do, and are injected.
* **Deterministic and reproducible evaluation.** Seeds everywhere,
  `temperature=0`, cached LLM responses keyed by model and prompt hash.
* **Everything measurable.** Each layer's contribution is visible in the
  verdict list, so ablations need no code changes.
