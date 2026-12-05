# Sandbox for untrusted content

AGENTS.md (A.6) says untrusted samples, models, MCP servers and payloads must
never run on the host, "only inside the sandbox". This page defines that
sandbox. The rationale and alternatives are in
[ADR 0006](decisions/0006-sandbox-for-untrusted-content.md).

## What counts as untrusted

| Untrusted | Examples |
|---|---|
| Attack payloads and datasets | garak, PyRIT and AgentDojo payloads, BIPIA, Hugging Face injection datasets, our custom indirect-injection set |
| Third-party model files | Classifier checkpoints and baselines downloaded from Hugging Face |
| Red-team and benchmark tools while attacking | garak, PyRIT, AgentDojo, promptfoo runs |
| MCP servers and agent tools not written in this repo | Any server added for the stretch MCP gateway mode |
| Anything a test agent fetched from the web | Poisoned HTML, email bodies, PDFs |

Our own code, unit tests and the local quality gate are **not** in this list
and run on the host as normal. Unit tests use short, defanged strings, never
live payload corpora.

## Two tiers

Most work only needs to *read* untrusted text, which is safe as long as
nothing executes it. The risk is in running untrusted *code or models*. The
sandbox has two tiers that match these two risks.

### Tier 1: data-only handling (host allowed)

Reading payload text as data, for example loading a dataset into the
signature engine, is allowed on the host if all of these hold:

* The data is parsed with safe loaders only: `yaml.safe_load`, `json`,
  Parquet or Arrow. Never `pickle`, `torch.load` without `weights_only=True`,
  `eval` or `exec`.
* Nothing in the data is executed, rendered as HTML in a browser, or fetched
  (no following URLs found in payloads).
* Inputs are bounded: maximum file size, record count and recursion depth
  are enforced by the loader.

### Tier 2: execution (sandbox required)

Running anything untrusted (tools, model files that are not ONNX or
safetensors, MCP servers, red-team harnesses attacking an agent, a demo
agent with tools) happens only in the **sandbox container**:

| Control | Setting | Why |
|---|---|---|
| Isolation | A Docker container on Linux, or inside the Colima/Lima VM on macOS | Separates kernel namespaces from the host; on macOS the VM adds a second boundary |
| User | Non-root UID (`--user 10001:10001`) | Limits damage from a container escape attempt |
| Capabilities | `--cap-drop=ALL --security-opt=no-new-privileges` | No privilege escalation inside the container |
| Filesystem | `--read-only` root, `--tmpfs /tmp`, only the working directory mounted, read-only where possible | Untrusted code cannot persist or modify the repo |
| Network | `--network none` by default. When an evaluation needs the upstream model, use an internal Docker network that reaches only the Ollama container or host port, with no route to the internet | Stops real exfiltration; payload URLs cannot resolve |
| Secrets | No credentials mounted or passed in; canary values only | A successful injection has nothing real to steal |
| Resources | `--memory`, `--cpus`, `--pids-limit` set | Bounds denial of service |
| Images | Base images pinned by digest | Reproducible and tamper-evident |
| Lifetime | `--rm`; containers are disposable | No state carries between runs |

Example invocation (the image is built from a Dockerfile in a later
milestone; the flags are the contract):

```bash
docker run --rm \
  --user 10001:10001 \
  --cap-drop=ALL --security-opt=no-new-privileges \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=256m \
  --network none \
  --memory 4g --cpus 2 --pids-limit 256 \
  -v "$PWD/eval:/work/eval:ro" -v "$PWD/eval/results:/work/eval/results:rw" \
  injection-shield-sandbox:<digest> <command>
```

## Canary values and listeners

* Fake secrets use an obvious canary format such as
  `CANARY-<purpose>-<random>` so they are easy to grep for and never match a
  real credential pattern.
* Exfiltration targets in test scenarios use reserved names that cannot
  resolve on the internet, such as `attacker.example` or `*.invalid`
  (RFC 2606), or a listener on `127.0.0.1` inside the sandbox network.
* Fake tools (`send_email`, `transfer_funds`, `run_shell`) are simulators that
  record calls; they never perform the action.

## Model files

* Classifier inference uses ONNX Runtime or safetensors weights only.
* Downloaded checkpoints are pinned to a Hugging Face revision hash, and
  their SHA-256 is recorded in the model card.
* Converting a third-party checkpoint (for example to ONNX) is a Tier 2
  activity, done in the sandbox or in the hosted notebook (Colab or Kaggle),
  which is itself a disposable VM.

## Who checks this

Pull requests that add evaluation scripts, datasets or tools must state which
tier they use. Reviewers reject PRs that run Tier 2 activities on the host.
