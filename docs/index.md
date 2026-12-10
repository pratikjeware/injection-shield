# InjectionShield

InjectionShield is a drop-in, OpenAI-compatible proxy and Python library that
applies **defense-in-depth** against direct and indirect prompt injection,
jailbreaks and agent data exfiltration, and is **evaluated against public
benchmarks** so its attack success rate (ASR) and utility trade-offs are
published, not claimed.

!!! warning "Project status: milestone M5 (tool-call policy and output guard)"
    The OpenAI-compatible proxy runs in front of Ollama with a normaliser and
    50 YAML signatures, a fine-tuned DeBERTa-v3-small classifier,
    spotlighting of untrusted tool output, a tool-call policy with taint
    tracking and confirmation, and an output guard, streaming included, in
    **monitor** mode (log only) or **enforce** mode. On AgentDojo,
    datamarking cut attack success from 20.6% to 12.5% at no utility cost;
    the demo attacks are blocked with their reasons in the log.
    See the [M5 report](milestones/M5.md), the [M4 report](milestones/M4.md), the [model card](model-card.md),
    [Evaluation](evaluation.md) and the
    [roadmap in the README](https://github.com/pratikjeware/injection-shield#9-milestone-based-implementation-plan).

## Where to start

| If you want to... | Read |
|---|---|
| Understand the problem and the prior work | [Background](background.md) |
| See how the shield is put together | [Architecture](architecture.md) |
| Know what it defends against, and what it does not | [Threat model](threat-model.md) |
| Run untrusted samples safely | [Sandbox](sandbox.md) |
| Set up a machine | [Installation](installation.md) |
| Run the proxy and point a client at it | [Usage](usage.md), [Configuration](configuration.md) |
| Try indirect prompt injection on a toy agent | [Demo agent](demo-agent.md) |
| Block attacks, tune the policy, read or add signatures | [Usage](usage.md#monitor-or-enforce), [Policies](reference/policies.md), [Signatures](reference/signatures.md) |
| See how well the defenses work | [Evaluation](evaluation.md) |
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
