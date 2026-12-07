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
| `SHIELD_MODE` | `monitor` | `monitor` | What the shield does with decisions. M1 only has `monitor` (log everything, block nothing); `enforce` arrives with the first detection layer in M2 ([ADR 0008](decisions/0008-proxy-and-telemetry.md)). |
| `SHIELD_MAX_REQUEST_BYTES` | int > 0 | `4194304` (4 MiB) | Largest request body. Larger bodies get HTTP 413 before they are fully read. |
| `SHIELD_MAX_MESSAGES` | int > 0 | `256` | Most messages per chat request; more gets HTTP 400 `too_many_messages`. |
| `SHIELD_EVENT_LOG_PATH` | path | `logs/shield-events.ndjson` | NDJSON decision log ([schema](reference/telemetry.md)). Parent directories are created. CLI: `--event-log` |
| `SHIELD_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, `ERROR` | `INFO` | Level of diagnostic logs (`shield` logger) on stderr. |
| `SHIELD_LOG_FORMAT` | `text`, `json` | `text` | `json` writes one JSON object per diagnostic line for log shippers. |

Policy files (thresholds, per-situation actions) arrive with the pipeline in
M2 and will be documented here.
