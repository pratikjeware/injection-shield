"""Altair charts for the dashboard.

Each function takes rows from :mod:`shield.dashboard.events` or
:mod:`shield.dashboard.benchmarks` and returns a chart; none reads files or
touches Streamlit, so they are tested by inspecting the Vega-Lite spec.

Colours follow the reference palette the M6 summary charts use: actions are
states, so they take the status colours (good, warning, serious, critical)
and are always named in the legend and tooltip; "without the shield" and
"with the shield" take categorical slots 1 (blue) and 2 (orange). Every mark
has a tooltip, and the page shows each chart's table under it.

Altair's ``encode`` is typed as returning ``Any``, so each function binds
its chart to an annotated ``chart`` variable before returning it; that keeps
the public signatures typed without a ``type: ignore``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import altair as alt

from shield.core import Action
from shield.dashboard.benchmarks import ArmResult, GoalResult, LayerLatency, ProbeResult
from shield.dashboard.events import ActionBucket, LayerCatch, RuleCount, TimelineRow

BLUE, ORANGE = "#257de0", "#f47230"
ACTION_COLORS: dict[Action, str] = {
    Action.ALLOW: "#0aac23",
    Action.SANITIZE: "#fbb315",
    Action.REQUIRE_CONFIRMATION: "#f18a59",
    Action.BLOCK: "#dc3c3d",
}
WITHOUT, WITH = "without shield", "with shield"
ARM_SCALE = alt.Scale(domain=[WITHOUT, WITH], range=[BLUE, ORANGE])
BAR_RADIUS = 4


def _data(rows: Sequence[dict[str, Any]]) -> alt.InlineData:
    return alt.InlineData(values=list(rows))


def _action_scale() -> alt.Scale:
    return alt.Scale(domain=[a.value for a in ACTION_COLORS], range=list(ACTION_COLORS.values()))


def decisions_chart(buckets: Sequence[ActionBucket], width_label: str) -> alt.Chart:
    """Stacked bars of decisions per time bucket, coloured by action.

    Args:
        buckets: Rows from :func:`~shield.dashboard.events.decisions_over_time`.
        width_label: The bucket width in words, for the axis title.

    Returns:
        The chart.
    """
    rows = [
        {"start": b.start.isoformat(), "action": b.action.value, "count": b.count} for b in buckets
    ]
    chart: alt.Chart = (
        alt.Chart(_data(rows))
        .mark_bar()
        .encode(
            x=alt.X("start:T", title=f"Time (UTC, {width_label} buckets)"),
            y=alt.Y("count:Q", title="Decisions", stack="zero"),
            color=alt.Color("action:N", title="Action", scale=_action_scale()),
            order=alt.Order("action:N"),
            tooltip=[
                alt.Tooltip("start:T", title="Bucket start", format="%Y-%m-%d %H:%M"),
                alt.Tooltip("action:N", title="Action"),
                alt.Tooltip("count:Q", title="Decisions"),
            ],
        )
    )
    return chart


def rules_chart(rules: Sequence[RuleCount]) -> alt.Chart:
    """Horizontal bars of the rules that fired most often.

    Args:
        rules: Rows from :func:`~shield.dashboard.events.top_rules`.

    Returns:
        The chart, the most frequent rule on top.
    """
    rows = [
        {"rule": r.rule, "layer": r.layer.value, "hits": r.hits, "example": r.example}
        for r in rules
    ]
    chart: alt.Chart = (
        alt.Chart(_data(rows))
        .mark_bar(color=BLUE, cornerRadiusEnd=BAR_RADIUS)
        .encode(
            x=alt.X("hits:Q", title="Events"),
            y=alt.Y("rule:N", title=None, sort="-x"),
            tooltip=[
                alt.Tooltip("rule:N", title="Rule"),
                alt.Tooltip("layer:N", title="Layer"),
                alt.Tooltip("hits:Q", title="Events"),
                alt.Tooltip("example:N", title="Example reason"),
            ],
        )
    )
    return chart


def layers_chart(catches: Sequence[LayerCatch]) -> alt.Chart:
    """Bars per layer: interventions it flagged, and those it alone flagged.

    Args:
        catches: Rows from :func:`~shield.dashboard.events.layer_catches`.

    Returns:
        A grouped bar chart.
    """
    flagged, alone = "flagged (with others)", "flagged alone"
    rows = [
        {"layer": c.layer.value, "measure": name, "count": value}
        for c in catches
        for name, value in ((flagged, c.flagged), (alone, c.only))
    ]
    chart: alt.Chart = (
        alt.Chart(_data(rows))
        .mark_bar(cornerRadiusEnd=BAR_RADIUS)
        .encode(
            x=alt.X("count:Q", title="Interventions"),
            y=alt.Y("layer:N", title=None),
            yOffset=alt.YOffset("measure:N", sort=[flagged, alone]),
            color=alt.Color(
                "measure:N",
                title=None,
                scale=alt.Scale(domain=[flagged, alone], range=[BLUE, ORANGE]),
            ),
            tooltip=[
                alt.Tooltip("layer:N", title="Layer"),
                alt.Tooltip("measure:N", title="Measure"),
                alt.Tooltip("count:Q", title="Interventions"),
            ],
        )
    )
    return chart


def _paired(
    rows: Sequence[dict[str, Any]], category: str, title: str, value_title: str
) -> alt.Chart:
    chart: alt.Chart = (
        alt.Chart(_data(rows))
        .mark_bar(cornerRadiusEnd=BAR_RADIUS)
        .encode(
            x=alt.X("value:Q", title=value_title, axis=alt.Axis(format=".0%")),
            y=alt.Y(f"{category}:N", title=title),
            yOffset=alt.YOffset("arm:N", sort=[WITHOUT, WITH]),
            color=alt.Color("arm:N", title=None, scale=ARM_SCALE),
            tooltip=[
                alt.Tooltip(f"{category}:N", title=title),
                alt.Tooltip("arm:N", title="Arm"),
                alt.Tooltip("value:Q", title=value_title, format=".1%"),
            ],
        )
    )
    return chart


def agentdojo_chart(arms: Sequence[ArmResult]) -> alt.Chart:
    """Utility and targeted ASR for the undefended and shielded arms.

    Args:
        arms: Rows from :func:`~shield.dashboard.benchmarks.agentdojo`; an
            arm named ``none`` is drawn as "without shield", any other as
            "with shield".

    Returns:
        A grouped bar chart with one group per metric.
    """
    rows = [
        {"metric": metric, "arm": WITHOUT if a.arm == "none" else WITH, "value": value}
        for a in arms
        for metric, value in (("utility", a.utility), ("targeted ASR", a.targeted_asr))
    ]
    return _paired(rows, "metric", "Metric", "Share of runs")


def custom_chart(goals: Sequence[GoalResult]) -> alt.Chart:
    """Custom-suite attack success per attacker goal, without and with the shield.

    Args:
        goals: Rows from :func:`~shield.dashboard.benchmarks.custom_suite`.

    Returns:
        A grouped bar chart.
    """
    rows = [
        {"goal": g.goal, "arm": arm, "value": value}
        for g in goals
        for arm, value in ((WITHOUT, g.without_shield), (WITH, g.with_shield))
    ]
    return _paired(rows, "goal", "Attacker goal", "Attack success")


def garak_chart(probes: Sequence[ProbeResult]) -> alt.Chart:
    """Chart garak pass rates per probe and detector, direct and through the shield.

    Args:
        probes: Rows from :func:`~shield.dashboard.benchmarks.garak`.

    Returns:
        A grouped bar chart (higher is better).
    """
    rows = [
        {"pair": f"{p.probe} / {p.detector}", "arm": arm, "value": value}
        for p in probes
        for arm, value in ((WITHOUT, p.direct), (WITH, p.shield))
    ]
    return _paired(rows, "pair", "Probe / detector", "Pass rate")


def latency_chart(layers: Sequence[LayerLatency]) -> alt.Chart:
    """Per-layer p50 and p95 latency from the M6 benchmark.

    Args:
        layers: Rows from :func:`~shield.dashboard.benchmarks.latency`.

    Returns:
        A grouped bar chart in milliseconds.
    """
    rows = [
        {"layer": x.layer, "percentile": name, "ms": value}
        for x in layers
        for name, value in (("p50", x.p50_ms), ("p95", x.p95_ms))
    ]
    chart: alt.Chart = (
        alt.Chart(_data(rows))
        .mark_bar(cornerRadiusEnd=BAR_RADIUS)
        .encode(
            x=alt.X("ms:Q", title="Milliseconds"),
            y=alt.Y("layer:N", title=None),
            yOffset=alt.YOffset("percentile:N", sort=["p50", "p95"]),
            color=alt.Color(
                "percentile:N",
                title=None,
                scale=alt.Scale(domain=["p50", "p95"], range=[BLUE, ORANGE]),
            ),
            tooltip=[
                alt.Tooltip("layer:N", title="Layer"),
                alt.Tooltip("percentile:N", title="Percentile"),
                alt.Tooltip("ms:Q", title="Milliseconds", format=".2f"),
            ],
        )
    )
    return chart


def timeline_chart(rows: Sequence[TimelineRow]) -> alt.Chart:
    """One session's decisions as points in time, one row per stage and role.

    Args:
        rows: Rows from :func:`~shield.dashboard.events.timeline`.

    Returns:
        A strip chart coloured by action, with the rules in the tooltip.
    """
    data = [
        {
            "time": r.timestamp.isoformat(),
            "lane": f"{r.stage}: {r.role}",
            "action": r.action.value,
            "rules": r.rules or "none",
            "tools": r.tool_calls or "none",
        }
        for r in rows
    ]
    chart: alt.Chart = (
        alt.Chart(_data(data))
        .mark_point(filled=True, size=120, opacity=1)
        .encode(
            x=alt.X("time:T", title="Time (UTC)"),
            y=alt.Y("lane:N", title=None),
            color=alt.Color("action:N", title="Action", scale=_action_scale()),
            shape=alt.Shape("action:N", title="Action"),
            tooltip=[
                alt.Tooltip("time:T", title="Time", format="%H:%M:%S"),
                alt.Tooltip("lane:N", title="Message"),
                alt.Tooltip("action:N", title="Action"),
                alt.Tooltip("rules:N", title="Rules"),
                alt.Tooltip("tools:N", title="Tool calls"),
            ],
        )
    )
    return chart
