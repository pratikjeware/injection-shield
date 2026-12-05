# InjectionShield

InjectionShield is a drop-in, OpenAI-compatible proxy and Python library that
applies **defense-in-depth** against direct and indirect prompt injection,
jailbreaks and agent data exfiltration, and is **evaluated against public
benchmarks** so its attack success rate (ASR) and utility trade-offs are
published, not claimed.

!!! warning "Project status: milestone M0 (research and setup)"
    The repository currently contains the project scaffold, the quality gate,
    the core domain types and the research and threat-model documents. The
    proxy and the detection layers arrive from milestone M1 onwards. See the
    [M0 report](milestones/M0.md) and the
    [roadmap in the README](https://github.com/pratikjeware/injection-shield#9-milestone-based-implementation-plan).

## Where to start

| If you want to... | Read |
|---|---|
| Understand the problem and the prior work | [Background](background.md) |
| See how the shield is put together | [Architecture](architecture.md) |
| Know what it defends against, and what it does not | [Threat model](threat-model.md) |
| Run untrusted samples safely | [Sandbox](sandbox.md) |
| Set up a machine | [Installation](installation.md) |
| Contribute code | [Development](development.md) |
| Know why a choice was made | [Decisions](decisions/index.md) |

## Defense layers at a glance

```mermaid
flowchart LR
    U[User] --> L1[L1 input guard]
    L1 --> LLM[Upstream LLM]
    LLM -->|tool call| L3[L3 tool-call policy]
    L3 --> T[Tool]
    T -->|tool output| L2[L2 content guard]
    L2 --> LLM
    LLM -->|response| L4[L4 output guard]
    L4 --> U
```

Indirect prompt injection enters through tool output, which is why L2 and
L3 matter as much as the input guard.
