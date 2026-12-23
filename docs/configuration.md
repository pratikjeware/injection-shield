# Configuration

The proxy reads typed settings (`shield.config.ShieldSettings`, built on
pydantic-settings) from environment variables prefixed `SHIELD_`, or from a
git-ignored `.env` file in the working directory. Command-line options of
`injection-shield serve` override both. Unknown `SHIELD_*` keys in `.env` are
rejected, so typos fail loudly. [`.env.example`](https://github.com/pratikjeware/injection-shield/blob/main/.env.example)
lists every setting with its default; a test keeps it in step with the code.

| Setting (env var) | Type | Default | Effect |
|---|---|---|---|
| `SHIELD_UPSTREAM_BASE_URL` | URL string | `http://localhost:11434/v1` | OpenAI-compatible upstream. `/v1/chat/completions` is forwarded to `{base}/chat/completions`, `/v1/models` to `{base}/models`. CLI: `--upstream` |
| `SHIELD_UPSTREAM_API_KEY` | secret string | unset | Sent upstream as `Authorization: Bearer …`. Never logged. Client `Authorization` headers are never forwarded. |
| `SHIELD_UPSTREAM_TIMEOUT_S` | float > 0 | `300` | Seconds to wait for one upstream answer before returning HTTP 504. |
| `SHIELD_HOST` | string | `127.0.0.1` | Interface to bind. Loopback only by default: the proxy has no client authentication. CLI: `--host` |
| `SHIELD_PORT` | int 1–65535 | `8080` | Port to listen on. CLI: `--port` |
| `SHIELD_MODE` | `monitor`, `enforce` | `monitor` | `monitor` logs every decision, including the action the shield *would* take, and forwards traffic unchanged. `enforce` carries the action out: blocked requests never reach the model and blocked answers are replaced ([ADR 0011](decisions/0011-policy-and-enforcement.md)). |
| `SHIELD_POLICY` | built-in name or path | `default` | Policy that turns verdict scores into actions: `default`, `hardened`, `strict`, `unattended`, or a YAML file ([policy reference](reference/policies.md)). An unknown name or invalid file stops start-up with an error. |
| `SHIELD_SIGNATURES_DIR` | directory path | unset | Directory of signature YAML files that **replaces** the built-in set ([signature reference](reference/signatures.md)). Unset uses the built-in signatures. |
| `SHIELD_CLASSIFIER_DIR` | directory path | unset | Classifier bundle (`model.onnx`, `tokenizer.json`, `classifier.json`) that adds the ML classifier layer ([model card](model-card.md)). Unset runs heuristics only. A missing or corrupt bundle stops start-up. |
| `SHIELD_TOOL_REGISTRY` | built-in name or path | `default` | Tool registry for the tool-call policy and the output guard: `default` (every tool is a sink, no allowlists), `demo` (the demo agent's tools), or a YAML file ([tool registry reference](reference/tool-registry.md)). An unknown name or invalid file stops start-up. |
| `SHIELD_CONFIRMATION_TTL_S` | float, 0 < x ≤ 86400 | `600` | Seconds a paused tool call waits for `x-shield-confirm` before its token expires ([ADR 0016](decisions/0016-tool-call-policy.md)). |
| `SHIELD_SPOTLIGHT` | `off`, `provenance`, `delimit`, `datamark`, `encode` | `datamark` | How untrusted content is shown to the model ([spotlighting](reference/spotlighting.md)). Applies in both modes. `datamark` cut attack success from 20.6% to 12.5% on AgentDojo with no utility cost ([M4 report](milestones/M4.md)). |
| `SHIELD_MAX_REQUEST_BYTES` | int > 0 | `4194304` (4 MiB) | Largest request body. Larger bodies get HTTP 413 before they are fully read. |
| `SHIELD_MAX_MESSAGES` | int > 0 | `256` | Most messages per chat request; more gets HTTP 400 `too_many_messages`. |
| `SHIELD_EVENT_LOG_PATH` | path | `logs/shield-events.ndjson` | NDJSON decision log ([schema](reference/telemetry.md)). Parent directories are created. CLI: `--event-log` |
| `SHIELD_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR` | `INFO` | Level of diagnostic logs (`shield` logger) on stderr. |
| `SHIELD_LOG_FORMAT` | `text`, `json` | `text` | `json` writes one JSON object per diagnostic line for log shippers. |

## Dashboard

`injection-shield dashboard` takes command-line options only; it reads
`SHIELD_EVENT_LOG_PATH` as the default for `--event-log`, so it finds the
log the proxy writes. See [Dashboard](dashboard.md#options).

| Option | Type | Default | Effect |
|---|---|---|---|
| `--event-log` | path | `SHIELD_EVENT_LOG_PATH` | Decision log to read (the last 64 MiB, newest 200,000 events). |
| `--results-dir` | directory path | `eval/results` | Evaluation results to chart. |
| `--host` | string | `127.0.0.1` | Interface to bind. The dashboard has no authentication. |
| `--port` | int 1–65535 | `8501` | Port to listen on. |

## Docker Compose

`compose.yaml` passes `SHIELD_UPSTREAM_BASE_URL`, `SHIELD_MODE`,
`SHIELD_POLICY`, `SHIELD_TOOL_REGISTRY`, `SHIELD_SPOTLIGHT` and
`SHIELD_LOG_FORMAT` to the proxy, and uses `SHIELD_PORT`,
`DASHBOARD_HOST_PORT` and `CLASSIFIER_HOST_DIR` for host ports and mounts.
Inside the containers, `SHIELD_HOST=0.0.0.0` and
`SHIELD_EVENT_LOG_PATH=/data/logs/shield-events.ndjson` are set by the
image. See [Installation](installation.md#docker).

## Notes

Mode and policy have no command-line flags; set them in the environment, for
example `SHIELD_MODE=enforce SHIELD_POLICY=strict injection-shield serve`.
Policy files are described in the [policy reference](reference/policies.md).
