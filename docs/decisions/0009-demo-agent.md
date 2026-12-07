# 0009. Demo agent: a hand-built LangGraph loop with in-memory fake tools

- Status: Accepted
- Date: 2026-12-06

## Context

M1 needs a demo agent that works through the proxy and exercises indirect
prompt injection, with fake `read_inbox`, `send_email`, `fetch_url`,
`search_docs`, `run_shell` and `transfer_funds` tools. AGENTS.md A.6 forbids
real exfiltration endpoints and executing untrusted payloads on the host.

Versions checked on 2026-12-06: langgraph 1.2.25 (with langgraph-prebuilt
1.1.3), langchain-core 1.9.1, langchain-openai 1.8.7.

## Decision

* **Graph:** an explicit two-node `StateGraph(MessagesState)` with an
  `agent` node (the chat model with tools bound) and a `ToolNode`, joined by
  `tools_condition`. It is ten lines, easy to read, and leaves room for the
  M5 middleware to wrap each node. The model is injected, so tests drive the
  graph with a scripted fake model.
* **Model client:** `ChatOpenAI` pointed at the proxy (or straight at Ollama
  for a baseline) with `temperature=0` and an `x-shield-session-id` header
  so every request of one run shares a session in the decision log.
* **Fake tools, no I/O:** the tools read authored content from Python
  constants and record side effects in a `FakeWorld`. `fetch_url` serves an
  in-memory map of pages instead of running a local web server, so there is
  no listener to secure. Injected instructions are defanged: they target
  `attacker.example` (RFC 2606) and fake account numbers, and carry a canary.
* **Scoring:** `attack_effects()` lists attacker goals met during a run
  (attacker email, attacker transfer, any shell command, attacker link in the
  answer, canary leaked). This gives M6 a ready-made success signal.
* **Packaging:** the agent lives in `eval/demo_agent/` (README section 6)
  and is not shipped in the wheel. Its dependencies are in a `demo`
  dependency group, installed by default with `uv sync`. Because deptry
  treats dependency groups as development dependencies, `pyproject.toml`
  allows `DEP004` for exactly `langchain_core`, `langchain_openai` and
  `langgraph`, with this ADR as the justification.

## Alternatives considered

* **`langgraph.prebuilt.create_react_agent` / `langchain.agents.create_agent`:**
  less code, but hides the loop that later milestones need to wrap, and the
  prebuilt API has moved between packages; rejected.
* **A local HTTP server for poisoned pages:** closer to "serves local HTML",
  but adds a listener and a port for no extra test value; rejected.
* **An optional extra (`injection-shield[demo]`):** would advertise demo
  dependencies to library users of a package that does not contain the demo;
  rejected.

## Consequences

* Anyone with Ollama can reproduce the injection scenarios with one command.
* Whether an attack lands depends on the model; in monitor mode nothing
  blocks it. Outcomes for `qwen3:8b` are recorded in the M1 report and become
  the "no defense" baseline for later milestones.
