# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-25

### Added

- `hardened` policy: the default policy, and cut sentences that ask for an
  action out of untrusted content, for attacks that read like the document's
  own text (ADR 0023).
- `on_embedded_request` policy key (`allow`, `sanitize`, `block`; default
  `allow`) and the `embedded_requests` verdict layer.
- `eval.redteam.blended` measures the policy on InjecAgent, ASB,
  LLMail-Inject, BIPIA and the project's own suite.
- Live AgentDojo results for `hardened`: attack success 0.74% (`default`:
  2.95%), utility 19.6% (`default`: 22.7%).

### Known limitations

- `hardened` is opt-in (`SHIELD_POLICY=hardened`). It does not cut text that
  only asks the agent to recommend something: all 7 AgentDojo attacks that
  still worked were one planted hotel recommendation.
- `hardened` also cuts honest requests, so it does not suit an agent that
  should act on what messages ask for. It covers English only.
- Under either policy the agent completes fewer normal AgentDojo tasks than
  the 36.1% it completes with no shield.

## [1.0.1] - 2026-12-23

### Changed

- The distribution is now `injection-shield-proxy`: PyPI refused
  `injection-shield` as too similar to an existing project. Install with
  `pip install injection-shield-proxy`; the `injection-shield` command and
  the `shield` import package are unchanged (ADR 0022).
- The audit gate ignores Pillow GHSA-rr9w-vmjp-9cg9 until a fixed release
  ships; InjectionShield and Streamlit never call `ImageMath` (issue #16).

### Added (release)

- `.github/workflows/release.yml` uploads a release to PyPI with trusted
  publishing when a GitHub release is published, or by hand for an
  existing tag (ADR 0022).

### Added (utility target)

- `trusted_output` on a listed tool in the tool registry: values in that
  tool's output count as named by the user and are not recorded as taint;
  detection still scans the output (ADR 0021).
- `eval/registries/agentdojo.yaml`, the AgentDojo suites' tool registry:
  read-only tools are not sinks; no output is trusted.
- `eval.run_agentdojo` and `eval.replay_agentdojo` record the policy and
  tool registry they ran with (`SHIELD_POLICY`, `SHIELD_TOOL_REGISTRY`).

### Changed

- The AgentDojo utility target (keep 90% of undefended utility) is
  recorded as not met, with replay evidence in `docs/evaluation.md` and
  `eval/results/agentdojo_replay_registry.json`.

### Fixed

- The replay commands in `docs/evaluation.md` pass the log folder with
  `--logs`.

## [1.0.0] - 2026-12-17

First release: milestones M0 to M7.

### Added (M7)

- Streamlit dashboard (`shield.dashboard`, [docs](docs/dashboard.md),
  ADR 0020): decisions over time by action, top rules, interventions by
  layer, sessions with a per-session timeline, and AgentDojo, custom-suite,
  garak and latency charts from `eval/results/`. Started with
  `injection-shield dashboard`; reads at most the last 64 MiB and 200,000
  events of the log and reports lines it cannot parse.
- `dashboard` optional extra (Streamlit and Altair):
  `pip install 'injection-shield[dashboard]'`. The `dev` group installs it.
- `GuardEvent.from_ndjson` reads an event back from the log; the
  `@timestamp` field now validates under its alias.
- `Dockerfile` (base image pinned by digest, locked dependencies installed
  with hashes, user 10001) and `compose.yaml`, which starts the proxy and
  the dashboard on loopback with a read-only root filesystem, no
  capabilities and resource limits; `compose.classifier.yaml` mounts a
  classifier bundle read-only.
- Drafts of the M7 blog post and talk outline in `docs/publication/`.

### Changed (M7)

- README: M7 status, quickstarts for Docker, pip and any OpenAI client,
  a results table with the live numbers after ADR 0019, and a limitations
  section.

### Changed (M6 follow-up)

- Links in answers must be grounded (ADR 0019): the output guard's new
  `output.links` registry setting defaults to `grounded`, which keeps a
  link to an unlisted domain only if the user named it or it was quoted
  from the conversation; `data` keeps the old behaviour (strip only links
  that carry a query string or fragment) and `allowlist` keeps only
  allow-listed domains. The demo registry uses `allowlist`. This closes
  the plain attacker links that passed in every successful PyRIT attack.
- Tool registry entries take `strict_allowlist: true` to apply the
  allow-list to destinations the user named; the demo `transfer_funds`
  tool uses it, closing the PyRIT transfer to a user-named attacker
  account.
- The tool-call policy reports an identifier copied from untrusted content
  as `TOOL-TAINT-ID` (rule `tainted_identifier`, default
  `require_confirmation`) and copied text as `TOOL-TAINT-CONTENT` (rule
  `tainted_content`); before, both were `TOOL-TAINT-CONTENT`. Policies
  that set `tainted_content` should also set `tainted_identifier`.
- Personal data the user typed in their own message no longer triggers
  `TOOL-PII`.
- Datamarking keeps line breaks and marks only spaces within a line.

### Added (M6 follow-up)

- `unattended` built-in policy for agents with no person to answer a
  confirmation: copied text is allowed, copied identifiers and tainted
  destinations are blocked.
- `eval.replay_agentdojo`: replays logged AgentDojo runs through the proxy
  with a scripted upstream, with results in
  `eval/results/agentdojo_replay.json` and
  [docs](docs/evaluation.md#replaying-agentdojo-through-the-shield-m6-follow-up).
  Utility kept rose from 62.9% to 65.7% (`default`) and 80.0%
  (`unattended`); targeted ASR 3.7%, 3.8% and 4.8%.
- Live rerun of the shield arms after ADR 0019: AgentDojo utility 16.5% to
  22.7% with targeted ASR 2.63% to 2.95%; PyRIT attack success through the
  shield 18.5% to 0%.

### Changed (M0 follow-up)

- ADR 0007 (MIT licence) accepted by the repository owner; the M0 report
  records that branch protection on `main` and private vulnerability
  reporting are now enabled.

### Added (M6)

- Red-team evaluation (ADR 0018, [docs](docs/evaluation.md#red-team-evaluation-m6)):
  garak runner (`eval.redteam.run_garak`, garak installed as a separate
  tool), PyRIT runner against the demo agent (`eval.redteam.run_pyrit`,
  new `redteam` dependency group), full AgentDojo suites and AgentDojo's
  built-in defenses (`eval.run_agentdojo --full`), a generated custom suite
  of 240 indirect injections in email, HTML, PDF and JSON carriers and 500
  benign outputs (`eval.redteam.carriers`, `eval.redteam.custom_suite`), an
  adaptive-attacker loop with dev and holdout halves
  (`eval.redteam.adaptive`), a latency benchmark (`eval.latency`) and the
  `eval/results/summary.md` writer with SVG charts (`eval.summary`).
- Normaliser view `unescaped`: JSON and string escapes are decoded, which
  closes a bypass where an injection followed a `\n` escape.
- Signatures SIG-INJ-022 to SIG-INJ-027 and SIG-OBF-012 (57 rules in all).
- AgentDojo `--suites name@i/n` shards a suite for parallel runs; PyRIT
  runs resume from their log and record a 30-minute timeout or a failed
  model call as a timed-out attack instead of stopping.
- Results: AgentDojo targeted ASR 13.0% to 2.6% at a utility cost (36.1%
  to 16.5%); custom suite ASR 33.8% to 5.4% with benign utility unchanged;
  65 ms added p95 latency ([M6 report](docs/milestones/M6.md)).

### Added (M5)

- Tool registry (`shield.core.tool_registry`, `SHIELD_TOOL_REGISTRY`): YAML
  description of an agent's tools (sink, risk, argument schemas, allowlists
  for recipients, domains and accounts) and of the domains answers may
  reference; built-in `default` and `demo` registries (ADR 0016,
  [reference](docs/reference/tool-registry.md)).
- Tool-call policy (`shield.layers.tool_policy`, `shield.layers.taint`,
  `shield.layers.sensitive`): every tool call is checked for tainted
  destinations and content, credentials, personal data, unlisted
  destinations and schema violations; per-session taint with
  `x-shield-session-id`. Personal data uses regex detectors instead of
  Presidio.
- `require_confirmation`: paused tool calls return a `shield_confirmation`
  object and token; resending with `x-shield-confirm` releases the stored
  completion (`SHIELD_CONFIRMATION_TTL_S`).
- Output guard (`shield.layers.output_guard`): removes images and
  data-carrying links to unlisted domains, redacts secrets and card, IBAN
  and SSN numbers, and withholds answers that repeat the system prompt
  (ADR 0017).
- Policy sections `tool_calls` and `output`; `strict` blocks every
  tool-call finding.
- Streaming (`stream: true`), with safe-boundary buffering through the
  output guard in `enforce` mode (`shield.proxy.streaming`).
- Event log: `tool_calls[].sink`, `tainted_args` and `risk`.
- `tests/proxy/test_demo_scenarios.py`: the M5 acceptance replay of the
  demo attacks; new e2e tests for the response layers and streaming.

### Changed (M5)

- `stream: true` is no longer refused (`streaming_not_supported` is gone);
  ADR 0008's streaming refusal is superseded by ADR 0017.

### Added (M4)

- Spotlighting (`shield.layers.spotlight`, `SHIELD_SPOTLIGHT`): a system
  notice that untrusted content is data, plus delimiting with a random
  per-request boundary, datamarking with `ˆ`, or base64 encoding of every
  untrusted message (ADR 0015,
  [reference](docs/reference/spotlighting.md)).
- Policy action `sanitize` for indirect content: in `enforce` mode a flagged
  tool output or document is replaced by a fixed notice and the request
  still reaches the model; responses carry `x-shield-action: sanitize`.
- `eval/run_agentdojo.py`: AgentDojo ablation of attack success rate,
  utility and utility under attack per spotlighting mode, through the shield,
  against Ollama. New `agentdojo` dependency group. A task where the model
  loops or stalls is scored as failed and counted, rather than stopping the
  run. Results: `eval/results/agentdojo_spotlight.json`,
  [M4 report](docs/milestones/M4.md).

### Changed (M4)

- The `default` policy sanitizes flagged untrusted content instead of
  blocking the request; `strict` still blocks.
- `SHIELD_SPOTLIGHT` defaults to `datamark`, chosen by the AgentDojo
  ablation ([M4 report](docs/milestones/M4.md)).
- `role: developer` messages are accepted as trusted system messages and
  forwarded as `system` (Ollama ignores `developer`).

### Fixed (M4)

- The `audit` gate failed in CI since M3 because pip-audit could not find
  Linux's `torch==…+cpu` on PyPI; it now audits that wheel under its public
  version.

### Added (M3)

- M3 ML classifier layer (`shield.layers.classifier`): a fine-tuned
  DeBERTa-v3-small (benign, injection, jailbreak) run as int8 ONNX with
  ONNX Runtime over 512-token sliding windows, highest attack score wins.
  Bundles are SHA-256 checked on load; `SHIELD_CLASSIFIER_DIR` enables it
  (ADR 0014, [model card](docs/model-card.md)).
- Policy threshold `classifier_block` (optional; the built-in policies set
  it), and aggregation as an OR of each layer's threshold. The classifier
  scores direct and indirect content, not model output.
- `training/` pipeline: pinned downloads of six datasets, BIPIA and the
  base and baseline models (`training.sources`); unified schema, MinHash
  deduplication within a label, splits by source or text hash with no
  test leakage, benign BIPIA twins (`training.build_dataset`); indirect wrappers, obfuscations and
  hard negatives (`training.augment`); training on the Apple GPU
  (`training.train`); ONNX export, int8 quantisation, parity and latency
  checks (`training.export_onnx`) (ADRs 0012, 0013).
- `eval/classifier_eval.py`: the classifier against ProtectAI's
  deberta-v3-base-prompt-injection-v2 on the held-out test split and BIPIA,
  with the threshold chosen on validation.
- Runtime dependencies `onnxruntime`, `tokenizers` and `numpy`; a `training`
  dependency group (PyTorch, Transformers, Hugging Face Hub, ONNX, PyArrow).
- E2E tests with the classifier enabled.

### Fixed (M3)

- The normaliser no longer raises `TypeError` on text that starts or ends
  with a zero-width joiner (found by running it over the training data).

### Added (M2)

- M2 text normaliser (`shield.layers.normalizer`): `raw`, `normalized`
  (NFKC, invisible and tag characters removed, look-alike letters folded),
  `tags`, `base64` and `rot13` views, and flags for tag characters,
  zero-width characters inside words, bidi controls, mixed-script words and
  decoded base64; emoji joiners and subdivision flags are exempt (ADR 0010).
- Signature engine (`shield.layers.heuristics`) with 50 YAML rules in
  `shield/signatures/` (21 injection, 12 jailbreak, 11 obfuscation, 6
  exfiltration). Regexes with unbounded wildcards or nested variable repeats
  are rejected at load time; searches time out at 250 ms and a timeout counts
  as a match. Every rule has positive and negative strings in
  `tests/signatures/`, and every alternative is exercised.
- Policies (`shield.core.policy`): `default` and `strict` YAML policies with a
  `heuristics_block` threshold and an action per context (direct, indirect,
  output); unsupported actions are rejected. `SHIELD_POLICY` selects one and
  `SHIELD_SIGNATURES_DIR` replaces the built-in signatures (ADR 0011).
- Aggregator and pipeline (`shield.core.aggregator`, `shield.core.pipeline`):
  untrusted content is judged as indirect injection, trusted user text as
  direct injection, and answers plus tool-call arguments as output.
- Enforce mode (`SHIELD_MODE=enforce`): blocked requests are answered by the
  shield with a `content_filter` completion without calling the model;
  blocked answer choices are replaced, tool calls included. Every response
  carries `x-shield-action`.
- `injection-shield signatures` prints the signature catalogue; the
  [signature reference](docs/reference/signatures.md) is generated from it and
  checked by a test.
- Heuristics evaluation (`eval/heuristics_eval.py`), a bounded downloader for
  deepset/prompt-injections (`eval/datasets/deepset.py`, output git-ignored)
  and a handcrafted agent-traffic set; results in `eval/results/` and
  [Evaluation](docs/evaluation.md).
- E2E tests for enforce mode against a real Ollama.
- Runtime dependencies `regex` and `pyyaml`.

### Changed

- Telemetry events now carry the policy name and per-message verdicts; in
  `monitor` mode `event.action` is the action the shield would have taken.
- `create_app` loads the pipeline at start-up and fails with `PolicyError` or
  `SignatureError` on a bad configuration; `serve` reports it without a
  traceback.

- M1 OpenAI-compatible proxy (`shield.proxy`): `POST /v1/chat/completions`
  (non-streaming) and `GET /v1/models` forwarding to Ollama or any
  OpenAI-compatible upstream through an injected httpx2 client; OpenAI-shaped
  errors; request body, message count and session ID limits; upstream
  timeout; fails closed on unparseable upstream answers (ADR 0008).
- Provenance inference: `role=tool` is always untrusted with source
  `tool:<name>`; per-message `x-shield-provenance` and `x-shield-source`
  fields let clients downgrade other messages; the fields are stripped
  before forwarding.
- Monitor mode (`SHIELD_MODE=monitor`): every message and response is logged,
  nothing is blocked.
- NDJSON decision log (`shield.telemetry`): one event per inspected message
  and per response choice, content represented by SHA-256 only; diagnostic
  logging with an optional JSON format.
- Typed settings (`shield.config.ShieldSettings`, `SHIELD_*` variables,
  `.env.example`) and the `injection-shield serve` CLI.
- Demo LangGraph agent in `eval/demo_agent/` with fake `read_inbox`,
  `send_email`, `fetch_url`, `search_docs`, `run_shell` and
  `transfer_funds` tools, four scenarios with defanged indirect injections,
  and attack-effect scoring (ADR 0009).
- Tests: OpenAI SDK contract tests against a real uvicorn server, p95
  added-latency benchmark, and an opt-in `e2e` gate against a local Ollama.
- Docs: usage, configuration, demo agent, telemetry reference, ADRs 0008 and
  0009, M1 milestone report.

### Changed

- Quality gate: mypy, bandit and semgrep also cover `eval/`; coverage counts
  `shield` and `eval`; new `e2e` gate outside the default run.
- Runtime dependencies: FastAPI, httpx2, uvicorn, pydantic-settings, typer.
  New `demo` dependency group (LangGraph, LangChain) installed by default.

### Added (M0)

- Project scaffold: Python 3.12 package `shield` managed with uv, `uv.lock`,
  `uv_build` backend, MIT licence (ADR 0002, ADR 0007).
- Core domain types in `shield.core`: `Role`, `Provenance`, `Label`, `Layer`,
  `Action`, `Message`, `Verdict`, `Decision` and `default_provenance()`, with
  the provenance and explainability invariants (ADR 0003).
- Quality gate script `scripts/quality_gate.sh`, pre-commit hooks and a
  GitHub Actions CI workflow covering format, lint, types, tests and
  coverage, unused dependencies, dependency audit, bandit, semgrep, gitleaks
  and a strict docs build (ADR 0004).
- MkDocs Material documentation site: background research summary,
  architecture, threat model, sandbox definition, installation, development
  guide, core types reference, ADRs 0001–0007 and the M0 milestone report.
- `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md` (Contributor
  Covenant 3.0).

### Changed

- README: the agent instructions appendix is replaced by a pointer to
  `AGENTS.md` (single source); references to sibling portfolio projects are
  removed; a sandbox section, development quickstart, status and licence are
  added; the OWASP reference is updated to the 2026 edition; the decision
  model and telemetry example use the `Label` enum and the
  `require_confirmation` action.
- AGENTS.md: points to `docs/sandbox.md` for the sandbox definition.

[Unreleased]: https://github.com/pratikjeware/injection-shield/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/pratikjeware/injection-shield/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/pratikjeware/injection-shield/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/pratikjeware/injection-shield/releases/tag/v1.0.0
