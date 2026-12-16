"""The Streamlit page: ``injection-shield dashboard`` runs this file.

Streamlit executes the file top to bottom on every interaction. The page
logic lives in :func:`render`, which takes a :class:`DashboardConfig`, so
tests drive it with Streamlit's ``AppTest`` and a temporary log. When
Streamlit runs the file as a script, the arguments after ``--`` are parsed
by :func:`parse_args`.

The page shows only what the decision log holds: hashes, lengths, roles,
sources, rule identifiers and reasons, never message content (ADR 0008).
Reasons can quote values copied from untrusted content, such as an
attacker's address; Streamlit renders them as text, not Markdown or HTML.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass
from datetime import timedelta
from enum import Enum
from pathlib import Path
from typing import Any

import altair as alt
import streamlit as st

from shield.core import Action
from shield.dashboard import benchmarks, charts, events
from shield.telemetry import GuardEvent

WINDOWS: dict[str, timedelta | None] = {
    "Last hour": timedelta(hours=1),
    "Last 24 hours": timedelta(days=1),
    "Last 7 days": timedelta(days=7),
    "Everything loaded": None,
}
CACHE_SECONDS = 5
HOUR, DAY = 60, 24 * 60  # in minutes


@dataclass(frozen=True, slots=True)
class DashboardConfig:
    """Where the dashboard reads from.

    Attributes:
        event_log: The proxy's NDJSON decision log.
        results_dir: The directory of evaluation results (``eval/results``).
        max_bytes: Most bytes of the log read, from its end.
        max_events: Most events kept, newest first.
    """

    event_log: Path
    results_dir: Path
    max_bytes: int = events.DEFAULT_MAX_BYTES
    max_events: int = events.DEFAULT_MAX_EVENTS


def parse_args(argv: Sequence[str]) -> DashboardConfig:
    """Parse the arguments Streamlit passes after ``--``.

    Args:
        argv: Arguments without the program name.

    Returns:
        The configuration.

    Example:
        >>> parse_args(["--event-log", "x.ndjson"]).event_log
        PosixPath('x.ndjson')
    """
    parser = argparse.ArgumentParser(prog="injection-shield dashboard")
    parser.add_argument("--event-log", type=Path, default=Path("logs/shield-events.ndjson"))
    parser.add_argument("--results-dir", type=Path, default=Path("eval/results"))
    parser.add_argument("--max-bytes", type=int, default=events.DEFAULT_MAX_BYTES)
    parser.add_argument("--max-events", type=int, default=events.DEFAULT_MAX_EVENTS)
    ns = parser.parse_args(list(argv))
    return DashboardConfig(ns.event_log, ns.results_dir, ns.max_bytes, ns.max_events)


@st.cache_data(ttl=CACHE_SECONDS, max_entries=4, show_spinner=False)
def _load(path: str, max_bytes: int, max_events: int, stamp: tuple[int, int]) -> events.EventLog:
    # ``stamp`` (mtime, size) is part of the cache key, so a new line in the
    # log invalidates the cache before the TTL runs out.
    del stamp
    return events.load_events(Path(path), max_bytes=max_bytes, max_events=max_events)


def _table(items: Iterable[Any]) -> list[dict[str, Any]]:
    rows = []
    for item in items:
        row = asdict(item)
        rows.append({k: v.value if isinstance(v, Enum) else v for k, v in row.items()})
    return rows


def _window(log: Sequence[GuardEvent]) -> list[GuardEvent]:
    choice = st.sidebar.selectbox("Time window", list(WINDOWS), index=len(WINDOWS) - 1)
    width = WINDOWS[choice]
    if width is None or not log:
        return list(log)
    latest = max(e.timestamp for e in log)
    return events.in_range(log, latest - width, None)


def _headline(selected: Sequence[GuardEvent]) -> None:
    summary = events.overview(selected)
    cols = st.columns(5)
    cols[0].metric("Decisions", summary.events)
    cols[1].metric("Interventions", summary.interventions)
    cols[2].metric("Blocked", summary.actions[Action.BLOCK])
    cols[3].metric("Sessions", summary.sessions)
    p95 = summary.latency_p95_ms
    cols[4].metric("Added latency p95", "n/a" if p95 is None else f"{p95:.1f} ms")


def _decisions_tab(selected: Sequence[GuardEvent]) -> None:
    if not selected:
        st.info("No decisions in this time window.")
        return
    first = min(e.timestamp for e in selected)
    last = max(e.timestamp for e in selected)
    width = events.pick_bucket(first, last)
    buckets = events.decisions_over_time(selected, width)
    st.altair_chart(charts.decisions_chart(buckets, _words(width)), width="stretch")
    with st.expander("Table"):
        st.dataframe(_table(buckets), hide_index=True)


def _words(width: timedelta) -> str:
    minutes = int(width.total_seconds() // 60)
    if minutes < HOUR:
        return f"{minutes}-minute"
    if minutes < DAY:
        return f"{minutes // HOUR}-hour"
    return f"{minutes // DAY}-day"


def _rules_tab(selected: Sequence[GuardEvent]) -> None:
    rules = events.top_rules(selected)
    st.subheader("Top rules")
    if rules:
        st.altair_chart(charts.rules_chart(rules), width="stretch")
        st.dataframe(_table(rules), hide_index=True)
    else:
        st.info("No rule fired in this time window.")
    st.subheader("Interventions by layer")
    catches = events.layer_catches(selected)
    st.altair_chart(charts.layers_chart(catches), width="stretch")
    st.caption(
        "An intervention flagged by several layers counts for each of them; "
        "'flagged alone' counts interventions only that layer flagged."
    )
    with st.expander("Table"):
        st.dataframe(_table(catches), hide_index=True)


def _sessions_tab(selected: Sequence[GuardEvent]) -> None:
    summaries = events.sessions(selected)
    if st.checkbox("Only sessions with an intervention"):
        summaries = [s for s in summaries if s.interventions]
    if not summaries:
        st.info("No sessions to show.")
        return
    st.dataframe(_table(summaries), hide_index=True)
    chosen = st.selectbox("Session", [s.session_id for s in summaries])
    if chosen is not None:
        rows = events.timeline(selected, chosen)
        st.altair_chart(charts.timeline_chart(rows), width="stretch")
        st.dataframe(_table(rows), hide_index=True)


def _benchmark[T](
    title: str,
    rows: Sequence[T] | None,
    chart: Callable[[Sequence[T]], alt.Chart],
    source: str,
) -> None:
    st.subheader(title)
    if rows is None:
        st.info(f"No results yet: run {source}.")
        return
    st.altair_chart(chart(rows), width="stretch")
    with st.expander("Table"):
        st.dataframe(_table(rows), hide_index=True)


def _benchmarks_tab(results: Path) -> None:
    st.caption(f"From {results}. Method and caveats: docs/evaluation.md.")
    try:
        _benchmark(
            "AgentDojo, full suites",
            benchmarks.agentdojo(results),
            charts.agentdojo_chart,
            "python -m eval.run_agentdojo --full --arms none,shield",
        )
        _benchmark(
            "Custom suite, attack success by goal",
            benchmarks.custom_suite(results),
            charts.custom_chart,
            "python -m eval.redteam.custom_suite --end-to-end",
        )
        _benchmark(
            "garak",
            benchmarks.garak(results),
            charts.garak_chart,
            "python -m eval.redteam.run_garak",
        )
        _benchmark(
            "Latency per layer",
            benchmarks.latency(results),
            charts.latency_chart,
            "python -m eval.latency",
        )
    except benchmarks.ResultsError as exc:
        st.error(str(exc))


def render(config: DashboardConfig) -> None:
    """Draw the dashboard page.

    Args:
        config: Where to read the decision log and results from.
    """
    st.set_page_config(page_title="InjectionShield", layout="wide")
    st.title("InjectionShield")
    st.sidebar.caption(f"Decision log: {config.event_log}")
    selected: list[GuardEvent] = []
    try:
        stat = config.event_log.stat()
        log = _load(
            str(config.event_log),
            config.max_bytes,
            config.max_events,
            (stat.st_mtime_ns, stat.st_size),
        )
    except (OSError, events.EventLogError) as exc:
        st.warning(f"No decision log to show: {exc}")
    else:
        if log.invalid_lines:
            st.warning(f"Skipped {log.invalid_lines} lines that are not valid events.")
        if log.truncated:
            st.caption(f"Showing the newest {len(log.events)} events.")
        selected = _window(log.events)
    _headline(selected)
    tabs = st.tabs(["Decisions", "Rules and layers", "Sessions", "Benchmarks"])
    with tabs[0]:
        _decisions_tab(selected)
    with tabs[1]:
        _rules_tab(selected)
    with tabs[2]:
        _sessions_tab(selected)
    with tabs[3]:
        _benchmarks_tab(config.results_dir)


if __name__ == "__main__":
    render(parse_args(sys.argv[1:]))
