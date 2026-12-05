# Architecture

This is the design document for InjectionShield. It describes the target
architecture from README section 4 and marks what exists today. Decisions
behind it are recorded in the [ADRs](decisions/index.md).

| Component | Module | Status |
|---|---|---|
| Core types (`Message`, `Provenance`, `Verdict`, `Decision`) | `shield/core/types.py` | **Built (M0)** |
| OpenAI-compatible proxy | `shield/proxy/` | Planned (M1) |
| Provenance inference, pipeline, aggregator, policy loader | `shield/core/` | Planned (M1) |
| Telemetry (NDJSON events) | `shield/telemetry/` | Planned (M1) |
| Normaliser and signature engine | `shield/layers/normalizer.py`, `heuristics.py` | Planned (M2) |
| ML classifier (ONNX) | `shield/layers/classifier.py` | Planned (M3) |
| Spotlighting | `shield/layers/spotlight.py` | Planned (M4) |
| Tool-call policy and output guard | `shield/layers/tool_policy.py`, `output_guard.py` | Planned (M5) |
| Evaluation harness | `eval/` | Planned (M6) |
| Dashboard | `dashboard/` | Planned (M7) |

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

Every message is tagged with provenance. When the model emits a tool call to
a **sink** (`send_email`, `http_post`, `run_shell`, `write_file`,
`transfer_funds`) after untrusted content has entered the context, and the
arguments overlap with that untrusted content or contain secrets or PII, the
policy blocks or asks for confirmation. This is a pragmatic approximation of
the information-flow control in CaMeL (see [Background](background.md#camel-debenedetti-et-al-2025-defeating-prompt-injections-by-design));
the threat model lists what it misses.

## Design principles

* **Pure logic separated from I/O.** Layers and the aggregator never touch
  the network or filesystem; the proxy and loaders do, and are injected.
* **Deterministic and reproducible evaluation.** Seeds everywhere,
  `temperature=0`, cached LLM responses keyed by model and prompt hash.
* **Everything measurable.** Each layer's contribution is visible in the
  verdict list, so ablations need no code changes.
