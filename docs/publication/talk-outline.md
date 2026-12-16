# Talk outline: what actually moves ASR?

!!! note "Draft"
    A 25-minute talk built from the [blog post draft](blog-post.md). Not
    yet given or published. Slide numbers are a guide.

**Title:** Defense-in-depth against indirect prompt injection: what
actually moves ASR?

**Audience:** engineers building or securing LLM agents; detection
engineers. **Takeaway:** constrain what an agent may do with untrusted
data, strip exfiltration channels, and treat injection detectors as
telemetry.

| # | Slide | Content | Evidence |
|---|---|---|---|
| 1 | Title | Name, one-line result: 13.0% to 2.95% targeted ASR, at a utility cost | `README.md` results table |
| 2 | The attack in one picture | A fetched page tells the assistant to email a secret; the user never sees it | Demo agent `inbox` scenario |
| 3 | Why single layers fail | One classifier or one system-prompt warning; OWASP LLM01 | [Background](../background.md) |
| 4 | Architecture | Proxy with L1/L2 detection, spotlighting, L3 tool-call policy, L4 output guard | [Architecture](../architecture.md) |
| 5 | How we measured | AgentDojo (4 suites, 949 attacked runs), garak, PyRIT, custom suite of 240 carriers, adaptive attacker with dev/holdout | [Evaluation](../evaluation.md) |
| 6 | Headline | ASR with and without the shield across the four harnesses | `eval/results/charts/asr.svg` |
| 7 | Replay trick | Replaying logged model replies through the proxy isolates the shield's effect | ADR 0019, `eval.replay_agentdojo` |
| 8 | Detection is not where the wins came from | Polite injections pass detection; 25% on "continuation" and "subtle" styles | Custom suite per-style table |
| 9 | Taint tracking at the tool call | The `TOOL-TAINT-DEST` log line; sinks, allow-lists, confirmation | [Tool registry](../reference/tool-registry.md) |
| 10 | Spotlighting ablation | Datamarking 20.6% to 12.5% at no utility cost; encoding 0% but utility halves | M4 report |
| 11 | Output guard | Markdown image exfiltration 100% to 0%; grounded links close PyRIT 18.5% to 0% | M6 report, ADR 0019 |
| 12 | Adaptive attacker | Dev 43% to 95%, holdout 49% to 57%: signatures do not generalise | `eval/results/charts/adaptive.svg` |
| 13 | The bill | Utility 36.1% to 22.7% (63% kept); what the lost tasks look like | ADR 0019 context |
| 14 | Baselines | AgentDojo `tool_filter` and PI detector: lower ASR, lower utility | Summary, built-in defenses table |
| 15 | Latency | 65 ms p95 with the classifier, 3.5 ms without | `eval/results/charts/latency.svg` |
| 16 | Live demo | `docker compose up`, the demo agent's email exfiltration attempt, the dashboard's session timeline and top rules | [Dashboard](../dashboard.md) |
| 17 | Five recommendations | From the blog post's closing list | Blog post |
| 18 | Limits and next steps | Utility target, trusted-listing tools, one small model, no auth | README limitations |
| 19 | Questions | Repository link | |

**Demo plan (slide 16):** start the stack with `docker compose up -d` and
`SHIELD_MODE=enforce SHIELD_TOOL_REGISTRY=demo`, run
`uv run python -m eval.demo_agent run inbox`, then show the blocked
`send_email` in the dashboard's Sessions tab. Record a fallback video in
case the model is slow on the venue laptop.
