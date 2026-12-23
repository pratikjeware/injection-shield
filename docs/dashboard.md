# Dashboard

The dashboard is a Streamlit page over two sources:

* the proxy's **decision log** (`SHIELD_EVENT_LOG_PATH`, one NDJSON event
  per decision, see [Telemetry events](reference/telemetry.md)), and
* the **evaluation results** in `eval/results/` (see
  [Evaluation](evaluation.md)).

It reads both; it never writes, and it never talks to the proxy or the
model. Design and trade-offs: [ADR 0020](decisions/0020-dashboard-and-packaging.md).

## Start it

From a source checkout (`uv sync` installs the dashboard extra):

```bash
uv run injection-shield serve &                 # the proxy writes logs/shield-events.ndjson
uv run injection-shield dashboard               # http://127.0.0.1:8501
```

From a pip install:

```bash
pip install 'injection-shield-proxy[dashboard]'
injection-shield dashboard --event-log logs/shield-events.ndjson --results-dir eval/results
```

With Docker, `docker compose up --build` starts the proxy and the dashboard
together (see [Installation](installation.md#docker)).

Without the extra, the command stops with:

```text
error: the dashboard needs Streamlit: pip install 'injection-shield-proxy[dashboard]'
```

### Options

| Option | Default | Effect |
|---|---|---|
| `--event-log PATH` | `SHIELD_EVENT_LOG_PATH` (`logs/shield-events.ndjson`) | Decision log to read. |
| `--results-dir PATH` | `eval/results` | Directory of evaluation results to chart. |
| `--host HOST` | `127.0.0.1` | Interface to bind. The dashboard has no login; keep it on loopback. |
| `--port PORT` | `8501` | Port to listen on. |

Streamlit runs headless, with its anonymous usage statistics turned off and
its developer toolbar hidden.

## What it shows

The headline row counts decisions, interventions (any action other than
`allow`), blocks and sessions, and gives the 95th percentile of the latency
the shield added. In monitor mode, an intervention is the action the
shield *would* have taken. The sidebar picks a time window (last hour,
24 hours, 7 days, or everything loaded), measured back from the newest
event.

### Decisions

Decisions per time bucket, stacked by action. Bucket width (1, 5 or 15
minutes, 1 or 6 hours, a day or a week) is chosen so the chart has at
most 120 bars. Actions use the status colours: green `allow`, yellow
`sanitize`, orange `require_confirmation`, red `block`, and are always
named in the legend and tooltips.

### Rules and layers

**Top rules** ranks the rules behind non-benign verdicts by the number of
events they fired in, with one example reason each. The rule is the first
word of the reason: a signature ID (`SIG-INJ-004`), a tool-policy rule
(`TOOL-TAINT-DEST`, `TOOL-UNLISTED`, …), an output-guard rule (`OUT-LINK`,
`OUT-SENSITIVE`, …) or `classifier`. A rule counts once per event however
many views it matched. *Interventions* counts the events where the
decision was not `allow`: signatures such as `SIG-OBF-004` often fire on
benign text without changing the action.

**Interventions by layer** credits each intervention to every layer that
flagged it ("flagged (with others)") and separately counts the
interventions that only one layer flagged ("flagged alone"). A layer with
a high "alone" count is the one that would be missed most if it were
turned off.

### Sessions

Every session in the window, most recently active first, with its number
of requests, decisions and interventions. Events without a client session
ID are grouped as `(no session)`. Pick a session to see its timeline: a
strip chart with one lane per stage and role (for example `request: tool`
or `response: assistant`) and a table with each decision's action, the
rules that fired, the tool calls the model asked for, and the latency.

The timeline holds no message content: the log records only a SHA-256 and
a length for each message (ADR 0008).

### Benchmarks

Charts and tables from `eval/results/`:

| Section | File | Produced by |
|---|---|---|
| AgentDojo, full suites: utility and targeted ASR | `agentdojo_full.json` | `python -m eval.run_agentdojo --full --arms none,shield` |
| Custom suite: attack success per attacker goal | `custom_suite.json` | `python -m eval.redteam.custom_suite --end-to-end` |
| garak: pass rate per probe and detector (pairs with a failure) | `garak.json` | `python -m eval.redteam.run_garak` |
| Latency per layer, p50 and p95 | `latency.json` | `python -m eval.latency` |

A missing file shows which command produces it; a file with the wrong
shape shows an error that names the file and field. The full tables, with
method notes, are in [`eval/results/summary.md`](evaluation.md#red-team-evaluation-m6).

The committed `agentdojo_full.json` holds the M6 run. The live rerun after
ADR 0019 (utility 22.7%, targeted ASR 2.95%) is reported in
[Evaluation](evaluation.md#replaying-agentdojo-through-the-shield-m6-follow-up);
its logs are kept outside the repository.

## Limits and failure modes

| Situation | What the dashboard does |
|---|---|
| Log file missing | Warns "No decision log to show" and still shows the benchmarks. |
| Log larger than 64 MiB | Reads the last 64 MiB and says how many events it shows. |
| More than 200,000 events | Keeps the newest 200,000. |
| A line that is not a valid event (for example, half-written) | Skips it and shows how many lines were skipped. |
| A new event arrives | Picked up on the next interaction, within 5 seconds. |

## Security notes

* **No authentication.** Streamlit has no login. The dashboard binds to
  `127.0.0.1` and compose publishes it on the host's loopback only. To
  reach it from elsewhere, put it behind a reverse proxy that
  authenticates users; do not bind it to `0.0.0.0` on a shared network.
* **Attacker-controlled text.** Verdict reasons can quote values copied
  from untrusted content, such as `"x@attacker.example"`. The dashboard
  shows them in tables and tooltips as plain text; it never renders them
  as Markdown or HTML.
* **Read-only.** In compose, the dashboard mounts the log volume
  read-only and runs as a non-root user on a read-only root filesystem.

## Extending it

The page is `shield/dashboard/app.py`; the logic it calls is in
`events.py` (log), `benchmarks.py` (results) and `charts.py` (Altair).
To add a panel, add a pure function to `events.py` or `benchmarks.py`
with tests in `tests/dashboard/`, a chart builder in `charts.py`, and a
call in `app.py`. `tests/dashboard/test_app.py` drives the page with
Streamlit's `AppTest`.
