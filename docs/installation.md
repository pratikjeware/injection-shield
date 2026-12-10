# Installation

At milestone M1 InjectionShield is an OpenAI-compatible proxy in monitor
mode, plus the core types, a demo agent and the development toolchain.

## Prerequisites

| Tool | Version checked | Needed for |
|---|---|---|
| Python | 3.12 (the project pins `>=3.12,<3.13`) | Everything |
| [uv](https://docs.astral.sh/uv/) | 0.13.13 | Environments, lockfile, running tools |
| Git | 2.40 or newer | Source control, pre-commit |
| [Ollama](https://ollama.com/download) | 0.x current release | Upstream LLM for the proxy, the demo agent and the e2e tests |
| [gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | Local secrets gate (optional locally, always in CI) |
| Docker (Colima on macOS) | current release | The [sandbox](sandbox.md) from M1 onwards |

uv downloads Python 3.12 for you if it is not installed.

## Install from source

```bash
git clone https://github.com/pratikjeware/injection-shield.git
cd injection-shield
uv sync --locked                 # creates .venv with runtime, dev, docs and demo tools
uv run injection-shield --version
```

Expected output:

```text
0.1.0
```

## Install Ollama and a tool-calling model

The demo agent and evaluations (M1 onwards) need a local model that supports
tool calling. Ollama marks such models with the `tools` capability on
[ollama.com/search?c=tools](https://ollama.com/search?c=tools).

The default model for this project is **`qwen3:8b`** (tool calling, about
5.2 GB download, 40K context, checked on 2026-12-05). It fits the README's
"7–8B instruct model" budget and runs on a 16 GB laptop.

=== "macOS"

    ```bash
    brew install ollama            # or download the app from ollama.com/download
    ollama serve &                 # the desktop app starts the server for you
    ollama pull qwen3:8b
    ```

=== "Linux"

    ```bash
    curl -fsSL https://ollama.com/install.sh -o ollama-install.sh
    less ollama-install.sh         # read the installer before running it
    sh ollama-install.sh
    ollama pull qwen3:8b
    ```

Check that the OpenAI-compatible endpoint answers:

```bash
curl -s http://localhost:11434/v1/models
```

You should see a JSON list containing `qwen3:8b`. Record the model digest
(`ollama show qwen3:8b`) in evaluation configs so results are reproducible.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `uv sync --locked` fails with "lockfile needs to be updated" | `pyproject.toml` changed without `uv lock`. Run `uv lock`, review the diff, commit `uv.lock`. |
| `No interpreter found for Python >=3.12, <3.13` | Run `uv python install 3.12`. |
| `curl: (7) Failed to connect to localhost port 11434` | Ollama is not running. Start the app (macOS) or `ollama serve` (Linux). |
| The model answers but never calls tools | The model lacks the `tools` capability. Pick one tagged `tools` on ollama.com. |
| `gitleaks: command not found` when running the full gate | Install gitleaks 8.30.1 or run the other gates; CI always runs the secrets scan. |
| Proxy answers `502 upstream_unreachable` | Ollama is not running or `SHIELD_UPSTREAM_BASE_URL` is wrong. Check `curl http://localhost:11434/v1/models`. |
| Proxy answers `504 upstream_timeout` | The model took longer than `SHIELD_UPSTREAM_TIMEOUT_S` (default 300 s). The first call after `ollama pull` loads the model into memory and is slow. |
| `address already in use` on start | Another process holds port 8080. Use `--port 9090`. |
| Client error `invalid_confirmation` | The `x-shield-confirm` token expired (10 minutes by default), was already used, or the request has a different `x-shield-session-id`. Ask the model again to get a new one. |
