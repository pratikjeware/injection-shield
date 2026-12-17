# 0020 Dashboard, container image and pip packaging

- Status: Accepted
- Date: 2026-12-16

## Context

Milestone M7 asks for three things around the existing proxy:

1. a Streamlit dashboard showing decisions over time, top signatures, layer
   attribution, per-session timelines and benchmark charts;
2. `docker compose up` bringing up the proxy and the dashboard;
3. `pip install injection-shield` giving the library and CLI.

Constraints from earlier decisions: the decision log holds hashes and
lengths, never content (ADR 0008); signatures and policies ship inside the
package (ADR 0010); containers run non-root with least privilege and base
images pinned by digest (AGENTS.md A.6); the proxy must keep its small
runtime footprint, since it sits in front of every model call.

README section 5 named Plotly for charts and section 6 placed the
dashboard at a top-level `dashboard/app.py`.

## Decision

**The dashboard is a subpackage, `shield.dashboard`, behind an optional
extra.** `pip install 'injection-shield[dashboard]'` adds Streamlit and
Altair; a plain install does not, so the proxy does not carry a web UI
framework it never imports. `injection-shield dashboard` starts it, and
says which extra to install when Streamlit is missing. It moves from the
README's `dashboard/app.py` into the package so the wheel and the
container ship it and the CLI can find it.

**Most of the dashboard is plain Python.** `events.py` reads the NDJSON
log with the same `GuardEvent` model that writes it (the `@timestamp` field
now reads back under its alias), with bounds: at most 64 MiB from the end
of the file and 200,000 events. Lines that do not parse are counted and
shown, not dropped silently. `benchmarks.py` reads `eval/results/*.json`
with shape checks that name the file and field. `charts.py` builds charts
and `app.py` is a thin Streamlit page. Rule identifiers come from the first
word of each verdict reason, which every layer already writes
(`SIG-INJ-004 …`, `TOOL-TAINT-DEST …`, `OUT-LINK …`).

**Altair instead of Plotly.** Altair ships with Streamlit (no extra
dependency), is typed (`mypy --strict` passes without local stubs, while
Plotly 7 ships no type information), and produces Vega-Lite specs that
tests can inspect as plain dictionaries.

**Streamlit is started as `python -m streamlit run` in a child process.**
That is the documented way to run a Streamlit app; Streamlit's in-process
bootstrap API is internal. The command is a fixed argument list, so the
`S603` lint is ignored for `shield/dashboard/launch.py` only, with this
reason in `pyproject.toml`. Streamlit's anonymous usage statistics are
switched off on the command line.

**One image runs both services.** The `Dockerfile` has a build stage that
exports the locked runtime dependencies (package plus `dashboard` extra,
no development groups) from `uv.lock` with hashes and builds the wheel,
and a runtime stage that installs them with `pip --require-hashes` into a
virtual environment, as user 10001. The base image is
`python:3.12-slim-trixie` pinned by digest. `compose.yaml` runs the image
twice (proxy and dashboard) with a read-only root filesystem, all
capabilities dropped, `no-new-privileges`, memory and process limits, and
ports published on the host's loopback only. The dashboard mounts the
log volume read-only. The classifier bundle is never baked into the image;
`compose.classifier.yaml` mounts it read-only.

**PyPI-ready, not yet published.** The wheel builds with `uv build` and
installs into a clean environment; publishing to PyPI is a release step
for the owner, together with the `v1.0.0` tag.

## Alternatives considered

- **Plotly**, as README section 5 planned: richer interactions, but an
  extra dependency without type information, which would need hand-written
  stubs to keep `mypy --strict` green.
- **Top-level `dashboard/` directory outside the package**: matches the
  original layout, but the wheel would not ship it and the CLI and the
  container would need a second install path.
- **Two images (proxy without Streamlit, dashboard with it)**: about
  100 MB smaller for the proxy, but two builds and two digests to keep in
  step. Revisit if the image is deployed somewhere size matters.
- **SQLite or OpenSearch between the log and the dashboard** (README
  section 4): not needed at the volumes a single proxy writes; the bounded
  NDJSON reader keeps the dashboard stateless. Revisit if logs outgrow
  64 MiB windows.
- **Calling `streamlit.web.bootstrap.run` in-process**: avoids a child
  process but depends on an internal API.

## Consequences

- The dashboard has no authentication of its own. It binds to
  `127.0.0.1` by default and compose publishes it on loopback only;
  exposing it further needs a reverse proxy with authentication (see the
  [threat model](../threat-model.md)).
- Verdict reasons can quote values from untrusted content, such as an
  attacker's address. The dashboard shows them as table cells and chart
  tooltips, never as Markdown or HTML.
- `uv sync` installs Streamlit for development (the `dev` group depends on
  `injection-shield[dashboard]`), so the dashboard is tested and
  type-checked in CI.
- The image is built and checked by hand (CI has no container runtime);
  `tests/test_container.py` checks the hardening settings as text.
