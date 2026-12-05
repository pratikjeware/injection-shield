# Installation

At milestone M0 InjectionShield is a library scaffold: installing it gives
you the core types and the development toolchain. The proxy arrives in M1.

## Prerequisites

| Tool | Version checked | Needed for |
|---|---|---|
| Python | 3.12 (the project pins `>=3.12,<3.13`) | Everything |
| [uv](https://docs.astral.sh/uv/) | 0.13.13 | Environments, lockfile, running tools |
| Git | 2.40 or newer | Source control, pre-commit |
| [Ollama](https://ollama.com/download) | current release | Upstream LLM from M1 onwards |
| [gitleaks](https://github.com/gitleaks/gitleaks) | 8.30.1 | Local secrets gate (optional locally, always in CI) |
| Docker (Colima on macOS) | current release | The [sandbox](sandbox.md) from M1 onwards |

uv downloads Python 3.12 for you if it is not installed.

## Install from source

```bash
git clone https://github.com/pratikjeware/injection-shield.git
cd injection-shield
uv sync --locked                 # creates .venv with runtime, dev and docs tools
uv run python -c "import shield; print(shield.__version__)"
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
