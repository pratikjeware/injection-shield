"""Tests for the dashboard's Altair charts, checked through their Vega-Lite specs."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

import altair as alt

from shield.core import Action
from shield.dashboard import benchmarks, charts, events
from tests.dashboard.factory import sample

RESULTS = Path("eval/results")


def _spec(chart: alt.Chart) -> dict[str, Any]:
    spec: dict[str, Any] = chart.to_dict()
    return spec


def _values(chart: alt.Chart) -> list[dict[str, Any]]:
    spec = _spec(chart)
    # Altair moves inline rows into a named top-level dataset.
    name = spec["data"]["name"]
    values: list[dict[str, Any]] = spec["datasets"][name]
    return values


def test_decisions_chart_colours_actions_with_status_colours() -> None:
    buckets = events.decisions_over_time(sample(), timedelta(minutes=15))
    spec = _spec(charts.decisions_chart(buckets, "15-minute"))
    color = spec["encoding"]["color"]
    assert color["scale"]["domain"] == [a.value for a in charts.ACTION_COLORS]
    assert set(charts.ACTION_COLORS) == set(Action)
    assert color["scale"]["range"][-1] == charts.ACTION_COLORS[Action.BLOCK]
    assert spec["encoding"]["x"]["title"] == "Time (UTC, 15-minute buckets)"
    assert len(spec["encoding"]["tooltip"]) == 3
    assert len(_values(charts.decisions_chart(buckets, "x"))) == 6


def test_rules_chart_sorts_by_hits_and_shows_the_reason() -> None:
    chart = charts.rules_chart(events.top_rules(sample()))
    spec = _spec(chart)
    assert spec["encoding"]["y"]["sort"] == "-x"
    assert {t["field"] for t in spec["encoding"]["tooltip"]} >= {"rule", "example"}
    assert _values(chart)[0]["rule"] == "SIG-INJ-004"


def test_layers_chart_has_two_measures_per_layer() -> None:
    chart = charts.layers_chart(events.layer_catches(sample()))
    assert len(_values(chart)) == 2 * len(events.layer_catches([]))


def test_benchmark_charts_use_blue_without_and_orange_with_the_shield() -> None:
    arms = benchmarks.agentdojo(RESULTS)
    goals = benchmarks.custom_suite(RESULTS)
    probes = benchmarks.garak(RESULTS)
    assert arms is not None
    assert goals is not None
    assert probes is not None
    for chart in (
        charts.agentdojo_chart(arms),
        charts.custom_chart(goals),
        charts.garak_chart(probes),
    ):
        scale = _spec(chart)["encoding"]["color"]["scale"]
        assert scale == {
            "domain": [charts.WITHOUT, charts.WITH],
            "range": [charts.BLUE, charts.ORANGE],
        }
    rows = _values(charts.agentdojo_chart(arms))
    assert {(r["metric"], r["arm"]) for r in rows} == {
        ("utility", charts.WITHOUT),
        ("utility", charts.WITH),
        ("targeted ASR", charts.WITHOUT),
        ("targeted ASR", charts.WITH),
    }


def test_latency_chart_has_p50_and_p95() -> None:
    layers = benchmarks.latency(RESULTS)
    assert layers is not None
    rows = _values(charts.latency_chart(layers))
    assert {r["percentile"] for r in rows} == {"p50", "p95"}
    assert len(rows) == 2 * len(layers)


def test_timeline_chart_puts_each_message_kind_in_its_own_lane() -> None:
    rows = _values(charts.timeline_chart(events.timeline(sample(), "sess-1")))
    assert [r["lane"] for r in rows] == ["request: tool", "request: tool", "response: assistant"]
    assert rows[0]["rules"] == "none"
    assert rows[2]["tools"] == "send_email"
