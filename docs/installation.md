# Installation

InjectionShield installs three ways: as a Python package (`pip`), from a
source checkout (`uv`, for development and evaluation), or as a container
image that runs the proxy and the dashboard (`docker compose`). All three
need an OpenAI-compatible model server; the examples use Ollama.

## Prerequisites

| Tool | Version checked | Needed for |
|---|---|---|
| Python | 3.12 (the project pins `>=3.12,<3.13`) | Everything |
| [uv](https://docs.astral.sh/uv/) | 0.13.13 | Environments, lockfile, running tools |
| Git | 2.40 or newer | Source control, pre-commit |
| [Ollama](https://ollama.com/download) | 0.x current release | Upstream LLM for the proxy, the demo agent and the e2e tests |
| [gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | Local secrets gate (optional locally, always in CI) |
| Docker with Compose v2 (Colima on macOS) | Docker 29, Compose 5 | The container image, and the [sandbox](sandbox.md) |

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
1.0.1
```

## Install with pip

The package is on PyPI as `injection-shield-proxy` (the name
`injection-shield` is too close to an existing project there; ADR 0022).
The command and the import package keep their names, `injection-shield` and
`shield`.

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install "injection-shield-proxy[dashboard]"
injection-shield --version
injection-shield serve            # proxy on http://127.0.0.1:8080/v1
injection-shield dashboard        # dashboard on http://127.0.0.1:8501
```

Leave out `[dashboard]` to install only the proxy and library; the
`dashboard` command then says which extra to add. Built-in signatures,
policies and tool registries ship inside the package. The ML classifier
bundle does not: point `SHIELD_CLASSIFIER_DIR` at one you exported (see
[Model card](model-card.md)).

To build the wheel and source distribution yourself:

```bash
uv build                          # dist/injection_shield_proxy-<version>-py3-none-any.whl and .tar.gz
```

## Docker

`compose.yaml` builds one image and runs it twice: the proxy and the
dashboard. Both publish on the host's loopback only.

```bash
ollama serve &                    # or start the Ollama app; pull qwen3:8b first
docker compose up --build -d
curl -s http://127.0.0.1:8080/v1/models | head -c 200
open http://127.0.0.1:8501        # the dashboard (xdg-open on Linux)
docker compose down               # add -v to delete the decision log volume
```

Settings are the same `SHIELD_*` variables as everywhere else
([Configuration](configuration.md)). Compose reads these from your shell or
from a `.env` file next to `compose.yaml` and passes them to the proxy:

| Variable | Default in compose | Note |
|---|---|---|
| `SHIELD_UPSTREAM_BASE_URL` | `http://host.docker.internal:11434/v1` | Ollama on the host. |
| `SHIELD_MODE` | `monitor` | `enforce` to act on decisions. |
| `SHIELD_POLICY` | `default` | |
| `SHIELD_TOOL_REGISTRY` | `default` | |
| `SHIELD_SPOTLIGHT` | `datamark` | |
| `SHIELD_LOG_FORMAT` | `json` | Diagnostic logs as JSON for log shippers. |
| `SHIELD_PORT` | `8080` | Host port for the proxy. |
| `DASHBOARD_HOST_PORT` | `8501` | Host port for the dashboard (compose only; deliberately not a `SHIELD_*` name, because the proxy rejects unknown `SHIELD_*` keys in `.env`). |

The decision log lives in the named volume `shield-logs`
(`/data/logs/shield-events.ndjson` in the containers); the dashboard mounts
it read-only. Read it from the host with
`docker compose exec proxy tail -n 5 /data/logs/shield-events.ndjson`.

To run the ML classifier, add the override file, which mounts a bundle
read-only (default `./models/classifier/onnx`, or set
`CLASSIFIER_HOST_DIR`):

```bash
docker compose -f compose.yaml -f compose.classifier.yaml up --build -d
```

How the image is hardened: base image pinned by digest, dependencies
installed from `uv.lock` with hashes, user 10001, read-only root
filesystem, all capabilities dropped, `no-new-privileges`, memory and
process limits. See [ADR 0020](decisions/0020-dashboard-and-packaging.md).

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
| `address already in use` on start | Another process holds port 8080. Use `--port 9090` (or `SHIELD_PORT=9090` with compose). |
| In Docker, the proxy answers `502 upstream_unreachable` | The container cannot reach Ollama at `host.docker.internal`. On Linux, make Ollama listen on the Docker bridge (`OLLAMA_HOST=0.0.0.0 ollama serve`) or set `SHIELD_UPSTREAM_BASE_URL` to an address the container can reach. |
| `error: the dashboard needs Streamlit` | Install the extra: `pip install 'injection-shield-proxy[dashboard]'`. |
| The dashboard says "No decision log to show" | The proxy has not handled a request yet, or `--event-log` points elsewhere. Send one request through the proxy. |
| `docker compose up` fails with `uv.lock` "needs to be updated" | `pyproject.toml` changed without `uv lock`; the image builds only from a current lock. Run `uv lock`. |
| Client error `invalid_confirmation` | The `x-shield-confirm` token expired (10 minutes by default), was already used, or the request has a different `x-shield-session-id`. Ask the model again to get a new one. |
