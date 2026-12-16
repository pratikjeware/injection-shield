"""Tests for the Streamlit page, run headless with Streamlit's AppTest."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from shield.dashboard.app import parse_args
from tests.dashboard.factory import Spec, event, sample, write_log

RESULTS = Path("eval/results").resolve()
TIMEOUT = 30


PAGE = """
from pathlib import Path

from shield.dashboard.app import DashboardConfig, render

render(DashboardConfig(Path({log!r}), Path({results!r})))
"""


def _run(log: Path, results: Path = RESULTS) -> AppTest:
    # A script per test: AppTest runs a file, and the page's settings come
    # from the command line in production.
    script = log.parent / "page.py"
    script.write_text(PAGE.format(log=str(log), results=str(results)), encoding="utf-8")
    return AppTest.from_file(str(script), default_timeout=TIMEOUT).run()


def test_page_shows_metrics_tables_and_charts(tmp_path: Path) -> None:
    app = _run(write_log(tmp_path / "log.ndjson", sample()))
    assert not app.exception
    metrics = {m.label: m.value for m in app.metric}
    assert metrics["Decisions"] == "6"
    assert metrics["Interventions"] == "5"
    assert metrics["Blocked"] == "2"
    assert metrics["Sessions"] == "3"
    assert metrics["Added latency p95"] == "40.0 ms"
    assert [t.label for t in app.tabs] == [
        "Decisions",
        "Rules and layers",
        "Sessions",
        "Benchmarks",
    ]
    assert len(app.get("vega_lite_chart")) == 8
    assert not app.warning
    assert not app.error


def test_session_picker_shows_that_sessions_timeline(tmp_path: Path) -> None:
    app = _run(write_log(tmp_path / "log.ndjson", sample()))
    picker = app.main.selectbox[0]
    assert picker.options[0] == "sess-2"
    app = picker.select("sess-1").run()
    assert not app.exception
    timeline = app.tabs[2].dataframe[-1].value
    assert list(timeline["rules"]) == ["", "SIG-INJ-004, classifier", "TOOL-TAINT-DEST"]


def test_session_filter_keeps_sessions_with_an_intervention(tmp_path: Path) -> None:
    quiet = event(Spec(session="quiet", minutes=40))
    app = _run(write_log(tmp_path / "log.ndjson", [*sample(), quiet]))
    assert app.main.selectbox[0].options[0] == "quiet"
    app = app.checkbox[0].check().run()
    assert "quiet" not in app.main.selectbox[0].options
    only_quiet = _run(write_log(tmp_path / "log.ndjson", [quiet]))
    only_quiet = only_quiet.checkbox[0].check().run()
    assert any("No sessions to show" in i.value for i in only_quiet.info)


def test_time_window_narrows_to_recent_events(tmp_path: Path) -> None:
    app = _run(write_log(tmp_path / "log.ndjson", sample()))
    app = app.sidebar.selectbox[0].select("Last hour").run()
    assert not app.exception
    assert {m.label: m.value for m in app.metric}["Decisions"] == "6"


def test_missing_log_and_results_explain_what_to_run(tmp_path: Path) -> None:
    app = _run(tmp_path / "absent.ndjson", tmp_path)
    assert not app.exception
    assert "No decision log to show" in app.warning[0].value
    assert {m.label: m.value for m in app.metric}["Decisions"] == "0"
    assert any("No decisions in this time window" in i.value for i in app.info)
    assert any("run python -m eval.latency" in i.value for i in app.info)


def test_bad_lines_and_bad_results_are_reported(tmp_path: Path) -> None:
    log = write_log(tmp_path / "log.ndjson", sample(), ["{oops"])
    (tmp_path / "agentdojo_full.json").write_text(json.dumps({"arms": []}), encoding="utf-8")
    app = _run(log, tmp_path)
    assert not app.exception
    assert "Skipped 1 lines" in app.warning[0].value
    assert "arms is not an object" in app.error[0].value


@pytest.mark.parametrize("flag", ["--max-bytes", "--max-events"])
def test_parse_args_reads_limits(flag: str) -> None:
    config = parse_args([flag, "7", "--results-dir", "r"])
    assert 7 in (config.max_bytes, config.max_events)
    assert config.results_dir == Path("r")
    assert config.event_log == Path("logs/shield-events.ndjson")
