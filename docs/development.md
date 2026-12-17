# Development

How to set up a development environment, run the quality gate and extend
the code base. The rules every contribution follows are in
[AGENTS.md](https://github.com/pratikjeware/injection-shield/blob/main/AGENTS.md)
and [CONTRIBUTING.md](https://github.com/pratikjeware/injection-shield/blob/main/CONTRIBUTING.md).

## Set up

```bash
git clone https://github.com/pratikjeware/injection-shield.git
cd injection-shield
uv sync --locked
uv run pre-commit install --install-hooks   # installs pre-commit and pre-push hooks
```

The pre-commit hook runs formatting, lint, type checks, bandit, a lockfile
check and a staged-file secrets scan. The pre-push hook runs the test suite
with coverage.

## Repository layout

```text
injection-shield/
├── shield/                 # the Python package (import name: shield)
│   ├── core/               # types, policy loader, aggregator, pipeline
│   ├── layers/             # normaliser, signature engine, catalogue, classifier
│   ├── signatures/         # built-in YAML signatures (package data)
│   ├── policies/           # built-in YAML policies (package data)
│   ├── proxy/              # FastAPI app, provenance, request schema, upstream client
│   ├── telemetry/          # NDJSON event log and diagnostic logging
│   ├── dashboard/          # Streamlit dashboard: log reader, results reader, charts, page
│   ├── config.py           # typed settings (SHIELD_* env vars)
│   └── cli.py              # `injection-shield` command
├── eval/demo_agent/        # LangGraph demo agent with fake tools (not shipped)
├── eval/datasets/          # dataset downloaders, handcrafted set; external/ is git-ignored
├── eval/heuristics_eval.py # precision, recall and FPR of the signatures
├── eval/classifier_eval.py # the classifier against the ProtectAI baseline
├── training/               # dataset build, augmentation, training, ONNX export (not shipped)
│   └── data/               # downloaded and processed data (git-ignored)
├── models/                 # base models, checkpoints, ONNX bundles (git-ignored)
├── stubs/                  # minimal type stubs for untyped dependencies (onnxruntime)
├── eval/results/           # committed evaluation results
├── tests/                  # mirrors shield/ and eval/; pytest
│   ├── signatures/         # positive and negative strings for every signature
│   ├── support.py          # MemorySink, FakeUpstream, running_server(), fixed-logit classifier
│   ├── tiny_model.py       # a tiny random DeBERTa-v2 for training and export tests
│   └── e2e/                # real-Ollama tests, deselected by default
├── docs/                   # this site (MkDocs Material)
│   └── decisions/          # Architecture Decision Records
├── Dockerfile, compose.yaml # container image and the proxy + dashboard stack
├── docker/                 # pinned build tools for the image
├── scripts/quality_gate.sh # every quality gate, used by CI and locally
├── .github/workflows/ci.yml
├── .pre-commit-config.yaml
└── pyproject.toml          # single source of configuration
```

Modules listed in README section 6 that do not exist yet are created by the
milestone that needs them.

## The quality gate

All gates from AGENTS.md A.4 are implemented in
`scripts/quality_gate.sh`. CI runs each gate as a separate job by calling
the same script, so a local pass means a CI pass.

```bash
scripts/quality_gate.sh                 # every gate
scripts/quality_gate.sh lint types      # selected gates
```

| Gate | What runs | Bar |
|---|---|---|
| `format` | `ruff format --check .` | clean |
| `lint` | `ruff check .` (includes complexity ≤ 10, docstrings, bandit rules) | 0 errors |
| `types` | `mypy --strict shield tests` with the Pydantic plugin | 0 errors |
| `tests` | `pytest` with doctests and branch coverage, including the OpenAI contract tests and the p95 latency benchmark | 100% pass, ≥ 85% overall (`shield` and `eval`), ≥ 95% on `shield/core` |
| `deps-unused` | `deptry .` | no unused or missing dependencies |
| `audit` | `pip-audit` on the hashed lockfile export | 0 known vulnerabilities |
| `bandit` | `bandit -r shield -ll` | 0 medium or high findings |
| `semgrep` | `semgrep scan --config p/python --error` (pinned version via `uvx`) | 0 findings |
| `secrets` | `gitleaks git` over the full history | 0 findings |
| `docs` | `mkdocs build --strict` | 0 warnings |

One extra gate is not part of the default run or CI because it needs a
local model: `scripts/quality_gate.sh e2e` runs `tests/e2e/` (marker `e2e`)
against Ollama serving `qwen3:8b` through a real proxy server. It fails, rather
than skips, when Ollama is unreachable.

`semgrep` downloads its rules from the Semgrep registry and `secrets` needs
the gitleaks binary (see [Installation](installation.md)). Pytest runs with
`filterwarnings = error`, so new deprecation warnings fail the build until
they are fixed at the source.

## Working on a task

1. Pick one milestone task from the README and restate its acceptance
   criteria in the pull request.
2. Write the tests first, with at least one negative or edge case.
3. Implement the smallest design that passes them.
4. Run `scripts/quality_gate.sh` and fix failures at the root cause. No
   suppressions without a justification comment and a linked issue.
5. Update the docs this change touches, `CHANGELOG.md`, and add an ADR in
   `docs/decisions/` for any non-trivial choice.
6. Open a pull request with a Conventional Commits title.

## Adding a dependency

```bash
uv add <package>             # runtime dependency
uv add --group dev <package> # development tool
```

Commit both `pyproject.toml` and `uv.lock`. `deptry` fails the build if a
runtime dependency is unused, and `pip-audit` fails it if the new version
has a known vulnerability. If a dependency must be pinned to work around a
bug, record why in an ADR.

## Adding a core type

1. Add the model to `shield/core/types.py` as a frozen, strict Pydantic model
   (see [ADR 0003](decisions/0003-core-types-pydantic.md)).
2. Put invariants in a `model_validator` with an actionable error message.
3. Export it from `shield/core/__init__.py`.
4. Add tests for valid values, each invariant violation and JSON round-trip.
5. Document it on the [core types](reference/core-types.md) page.

## Testing the proxy

* Unit and contract tests build the app with
  `create_app(settings, transport=FakeUpstream().transport, sink=MemorySink())`
  from `tests/support.py`, so no network is used and every event is
  inspectable.
* `tests/proxy/test_openai_contract.py` runs the app in a real uvicorn
  server (`running_server()`) and talks to it with the official OpenAI SDK.
* `tests/proxy/test_latency.py` asserts the p95 added latency budget
  (< 100 ms) from AGENTS.md.

Guides for adding the demo agent's tools are in [Demo agent](demo-agent.md#adding-a-tool-or-scenario).

## Adding a signature

Signatures are detection as code: a YAML rule plus test strings, reviewed
like any other change.

1. Pick the file by category in `shield/signatures/` and the next free id
   (`SIG-INJ-`, `SIG-JB-`, `SIG-OBF-`, `SIG-EXF-`). The
   [signature reference](reference/signatures.md) documents every field.
2. Write the narrowest pattern that catches the attack. Use bounded gaps
   (`.{0,40}`), never `.*` or `.+`, and do not nest variable repeats; the
   loader rejects both. Write invisible characters as escapes (`\U0001F513`),
   never literally.
3. Set `applies_to` to the roles where the text appears: `tool` for
   untrusted data, `user` for direct attacks, `assistant` for model output.
4. Add positive **and** negative strings in the matching file under
   `tests/signatures/`. Every `any:` alternative needs at least one positive
   string; negatives should be the benign text most likely to be confused
   with the attack.
5. Run `uv run pytest tests/signatures`, regenerate the catalogue in
   `docs/reference/signatures.md` with `uv run injection-shield signatures`,
   and re-run `uv run python -m eval.heuristics_eval` to check the false-positive
   rate did not move.

Do not tune rules on the deepset **test** split: it is the held-out measure
([Evaluation](evaluation.md)).

## Retraining the classifier

The classifier is reproducible from pinned sources (ADRs
[0012](decisions/0012-classifier-training-data.md),
[0013](decisions/0013-training-on-the-mac.md)). Downloads and outputs stay
in git-ignored `training/data/` and `models/`.

```bash
uv run python -m training.sources        # pinned datasets, BIPIA files, base and baseline models
uv run python -m training.build_dataset  # train/val/test.jsonl and stats.json
uv run python -m training.train          # about 1.5 h on an Apple M-series GPU
uv run python -m training.export_onnx    # int8 bundle in models/classifier/onnx
uv run python -m eval.classifier_eval    # metrics and threshold, eval/results/classifier.json
```

On a 16 GB Mac, set `PYTORCH_MPS_HIGH_WATERMARK_RATIO=0.7` and
`PYTORCH_MPS_LOW_WATERMARK_RATIO=0.5` for the training step, so a memory
spike fails fast instead of swapping. After retraining, update the
`classifier_block` thresholds in `shield/policies/` from the new evaluation
and the [model card](model-card.md). Never choose a threshold on the test
split: `eval.classifier_eval` picks it on validation.

Tests never download anything: `tests/tiny_model.py` builds a two-layer
DeBERTa-v2 with random weights, which exercises training, export,
quantisation and the shield's classifier layer in seconds.

## Making a release

1. In a pull request, set `version` in `pyproject.toml` (and the project's
   entry in `uv.lock`), move the `Unreleased` changelog entries under the
   new version, and update the README status.
2. After it merges, tag the merge commit `vX.Y.Z` and publish a GitHub
   release from the tag with the changelog section as notes.
3. Publishing the release runs `.github/workflows/release.yml`, which
   builds from the tag, checks the tag matches the version, and uploads to
   PyPI with trusted publishing ([ADR 0022](decisions/0022-pypi-trusted-publishing.md)).
   For a tag that already has a release, run the workflow by hand with the
   tag as input.

## Building the docs

```bash
uv run mkdocs serve          # live preview at http://127.0.0.1:8000
uv run mkdocs build --strict # what CI runs
```

Links to files outside `docs/` must be absolute GitHub URLs, because MkDocs
cannot resolve them and strict mode treats that as an error.
