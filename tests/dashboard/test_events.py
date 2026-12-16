"""Tests for reading and summarising the decision log."""

from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path

import pytest

from shield.core import Action, Layer
from shield.dashboard import events
from tests.dashboard.factory import T0, Spec, event, flag, sample, write_log


def test_round_trip_reads_every_event(tmp_path: Path) -> None:
    items = sample()
    log = events.load_events(write_log(tmp_path / "log.ndjson", items))
    assert log.events == tuple(items)
    assert log.invalid_lines == 0
    assert not log.truncated


def test_invalid_and_blank_lines_are_counted_not_fatal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = write_log(tmp_path / "log.ndjson", sample()[:2], ["", "{not json", '{"a": 1}'])
    with caplog.at_level(logging.WARNING):
        log = events.load_events(path)
    assert len(log.events) == 2
    assert log.invalid_lines == 2
    assert "skipped 2 invalid lines" in caplog.text


def test_byte_limit_reads_the_tail_and_drops_the_cut_line(tmp_path: Path) -> None:
    items = sample()
    path = write_log(tmp_path / "log.ndjson", items)
    last_two = len(items[-1].to_ndjson()) + len(items[-2].to_ndjson()) + 2
    log = events.load_events(path, max_bytes=last_two + 5)
    assert log.events == tuple(items[-2:])
    assert log.invalid_lines == 0
    assert log.truncated


def test_event_limit_keeps_the_newest(tmp_path: Path) -> None:
    items = sample()
    log = events.load_events(write_log(tmp_path / "log.ndjson", items), max_events=2)
    assert log.events == tuple(items[-2:])
    assert log.truncated


def test_missing_log_is_an_actionable_error(tmp_path: Path) -> None:
    with pytest.raises(events.EventLogError, match="start the proxy"):
        events.load_events(tmp_path / "absent.ndjson")


@pytest.mark.parametrize(("max_bytes", "max_events"), [(0, 1), (1, 0)])
def test_limits_must_be_positive(tmp_path: Path, max_bytes: int, max_events: int) -> None:
    path = write_log(tmp_path / "log.ndjson", sample())
    with pytest.raises(events.EventLogError, match="positive"):
        events.load_events(path, max_bytes=max_bytes, max_events=max_events)


def test_unreadable_log_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write_log(tmp_path / "log.ndjson", sample())

    def refuse(*_: object, **__: object) -> None:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "open", refuse)
    with pytest.raises(events.EventLogError, match="cannot read"):
        events.load_events(path)


def test_in_range_uses_half_open_bounds() -> None:
    items = sample()
    start, end = T0 + timedelta(minutes=1), T0 + timedelta(minutes=30)
    assert events.in_range(items, start, end) == items[1:3]
    assert events.in_range(items, None, None) == items


def test_overview_counts_every_action() -> None:
    summary = events.overview(sample())
    assert summary.events == 6
    assert summary.interventions == 5
    assert summary.actions == {
        Action.ALLOW: 1,
        Action.SANITIZE: 2,
        Action.BLOCK: 2,
        Action.REQUIRE_CONFIRMATION: 1,
    }
    assert summary.sessions == 3
    assert summary.latency_p95_ms == 40.0
    assert summary.first == T0
    assert summary.last == T0 + timedelta(minutes=32)


def test_overview_of_nothing() -> None:
    summary = events.overview([])
    assert summary.events == 0
    assert summary.latency_p95_ms is None
    assert summary.first is None
    assert all(count == 0 for count in summary.actions.values())


@pytest.mark.parametrize(
    ("values", "share", "expected"),
    [([5.0], 0.95, 5.0), ([1.0, 2.0, 3.0, 4.0], 0.95, 4.0), ([1.0, 2.0, 3.0, 4.0], 0.25, 1.0)],
)
def test_percentile_is_nearest_rank(values: list[float], share: float, expected: float) -> None:
    assert events.percentile(values, share) == expected


@pytest.mark.parametrize(
    ("span", "width"),
    [
        (timedelta(0), timedelta(minutes=1)),
        (timedelta(hours=1), timedelta(minutes=1)),
        (timedelta(hours=1, minutes=59), timedelta(minutes=1)),
        (timedelta(hours=2), timedelta(minutes=5)),
        (timedelta(days=3), timedelta(hours=1)),
        (timedelta(days=3000), timedelta(weeks=1)),
    ],
)
def test_pick_bucket_keeps_charts_small(span: timedelta, width: timedelta) -> None:
    assert events.pick_bucket(T0, T0 + span) == width


def test_decisions_over_time_buckets_by_action() -> None:
    rows = events.decisions_over_time(sample(), timedelta(minutes=15))
    assert [(r.start - T0, r.action, r.count) for r in rows] == [
        (timedelta(0), Action.ALLOW, 1),
        (timedelta(0), Action.SANITIZE, 1),
        (timedelta(0), Action.BLOCK, 1),
        (timedelta(minutes=30), Action.SANITIZE, 1),
        (timedelta(minutes=30), Action.BLOCK, 1),
        (timedelta(minutes=30), Action.REQUIRE_CONFIRMATION, 1),
    ]


def test_decisions_over_time_rejects_an_empty_bucket() -> None:
    with pytest.raises(ValueError, match="positive"):
        events.decisions_over_time(sample(), timedelta(0))


def test_rule_id_takes_the_first_word() -> None:
    assert events.rule_id("TOOL-TAINT-DEST recipient x") == "TOOL-TAINT-DEST"
    assert events.rule_id("   ") == "(empty)"


def test_top_rules_counts_once_per_event_and_ignores_benign() -> None:
    sig = "SIG-INJ-004 ignore-previous-instructions"
    doubled = event(
        Spec(
            action=Action.BLOCK,
            verdicts=(
                flag(Layer.HEURISTICS, sig, f"{sig} [normalised]"),
                flag(Layer.HEURISTICS, sig),
            ),
        )
    )
    rules = events.top_rules([*sample(), doubled])
    assert [(r.rule, r.layer, r.hits, r.interventions) for r in rules] == [
        ("SIG-INJ-004", Layer.HEURISTICS, 3, 3),
        ("TOOL-TAINT-DEST", Layer.TOOL_POLICY, 2, 2),
        ("OUT-LINK", Layer.OUTPUT_GUARD, 1, 1),
        ("classifier", Layer.CLASSIFIER, 1, 1),
    ]
    assert rules[0].example == sig
    assert "nothing found" not in {r.example for r in rules}
    assert len(events.top_rules(sample(), limit=2)) == 2


def test_layer_catches_credits_every_layer_and_sole_catches() -> None:
    catches = {c.layer: c for c in events.layer_catches(sample())}
    assert list(catches) == list(Layer)
    assert (catches[Layer.HEURISTICS].flagged, catches[Layer.HEURISTICS].only) == (2, 1)
    assert (catches[Layer.CLASSIFIER].flagged, catches[Layer.CLASSIFIER].only) == (1, 0)
    assert (catches[Layer.TOOL_POLICY].flagged, catches[Layer.TOOL_POLICY].only) == (2, 2)
    assert (catches[Layer.OUTPUT_GUARD].flagged, catches[Layer.OUTPUT_GUARD].only) == (1, 1)
    assert catches[Layer.SPOTLIGHT].flagged == 0


def test_allowed_events_are_not_attributed() -> None:
    allowed = event(Spec(verdicts=(flag(Layer.CLASSIFIER, "classifier injection 0.7"),)))
    assert all(c.flagged == 0 for c in events.layer_catches([allowed]))


def test_sessions_newest_first_with_a_bucket_for_no_session() -> None:
    rows = events.sessions(sample())
    assert [r.session_id for r in rows] == ["sess-2", events.NO_SESSION, "sess-1"]
    first = rows[-1]
    assert (first.events, first.requests, first.interventions) == (3, 1, 2)
    assert first.first == T0
    assert first.last == T0 + timedelta(minutes=2)


def test_timeline_lists_rules_and_tool_calls_without_content() -> None:
    rows = events.timeline(list(reversed(sample())), "sess-1")
    assert [r.timestamp - T0 for r in rows] == [timedelta(minutes=m) for m in (0, 1, 2)]
    assert rows[0].rules == ""
    assert rows[1].rules == "SIG-INJ-004, classifier"
    assert rows[2].tool_calls == "send_email"
    assert (rows[2].stage, rows[2].role, rows[2].source) == ("response", "assistant", "")
    assert rows[1].source == "tool:fetch_url"
    assert events.timeline(sample(), "nobody") == []
