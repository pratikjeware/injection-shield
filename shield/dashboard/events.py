"""Read the decision log and summarise it for the dashboard.

Everything here is pure Python over :class:`~shield.telemetry.GuardEvent`, so
it is tested without Streamlit. The reader is bounded (README A.6): it reads
at most ``max_bytes`` from the end of the log and keeps at most
``max_events`` events, because the log grows without limit while the proxy
runs. Lines that do not parse, such as a line the proxy is still writing,
are counted and reported, never silently dropped.

Rule identifiers come from the first word of each verdict reason, which is
how every layer writes them: ``SIG-INJ-004 ignore-previous-instructions``,
``TOOL-TAINT-DEST recipient ...``, ``OUT-LINK link to ...``. The classifier's
reasons start with ``classifier``.
"""

from __future__ import annotations

import logging
import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from pydantic import ValidationError

from shield.core import Action, Label, Layer
from shield.telemetry import GuardEvent

_LOG = logging.getLogger(__name__)

DEFAULT_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_EVENTS = 200_000
NO_SESSION = "(no session)"

# Bucket widths for "decisions over time", smallest first. The dashboard
# picks the smallest one that keeps the chart under MAX_BUCKETS bars.
BUCKETS: tuple[timedelta, ...] = (
    timedelta(minutes=1),
    timedelta(minutes=5),
    timedelta(minutes=15),
    timedelta(hours=1),
    timedelta(hours=6),
    timedelta(days=1),
    timedelta(weeks=1),
)
MAX_BUCKETS = 120


class EventLogError(Exception):
    """The decision log cannot be read."""


@dataclass(frozen=True, slots=True)
class EventLog:
    """The events read from a log file.

    Attributes:
        events: Parsed events, oldest first, as they appear in the file.
        invalid_lines: Non-empty lines that were not a valid event.
        truncated: Whether older events were left out to stay within the
            byte or event limit.
    """

    events: tuple[GuardEvent, ...]
    invalid_lines: int
    truncated: bool


def _tail(path: Path, max_bytes: int) -> tuple[str, bool]:
    size = path.stat().st_size
    with path.open("rb") as handle:
        if size <= max_bytes:
            return handle.read().decode("utf-8", errors="replace"), False
        handle.seek(size - max_bytes)
        data = handle.read()
    # The first line is cut in the middle; drop it rather than count it as
    # invalid.
    start = data.find(b"\n") + 1
    return data[start:].decode("utf-8", errors="replace"), True


def load_events(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_events: int = DEFAULT_MAX_EVENTS,
) -> EventLog:
    """Read the newest events from an NDJSON decision log.

    Args:
        path: The log the proxy writes (``SHIELD_EVENT_LOG_PATH``).
        max_bytes: Most bytes read, from the end of the file.
        max_events: Most events kept; the newest win.

    Returns:
        The parsed events and how many lines were skipped.

    Raises:
        EventLogError: If the file does not exist or cannot be read, or a
            limit is not positive.

    Example:
        >>> load_events(Path("no/such/log.ndjson"))  # doctest: +ELLIPSIS
        Traceback (most recent call last):
        ...
        shield.dashboard.events.EventLogError: no decision log at no/such/log.ndjson; ...
    """
    if max_bytes <= 0 or max_events <= 0:
        msg = f"limits must be positive (max_bytes={max_bytes}, max_events={max_events})"
        raise EventLogError(msg)
    if not path.is_file():
        msg = f"no decision log at {path}; start the proxy or set --event-log"
        raise EventLogError(msg)
    try:
        text, truncated = _tail(path, max_bytes)
    except OSError as exc:
        msg = f"cannot read decision log {path}: {exc}"
        raise EventLogError(msg) from exc
    events: list[GuardEvent] = []
    invalid = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            events.append(GuardEvent.from_ndjson(line))
        except ValidationError:
            invalid += 1
    if invalid:
        _LOG.warning("skipped %d invalid lines in %s", invalid, path)
    if len(events) > max_events:
        events, truncated = events[-max_events:], True
    return EventLog(events=tuple(events), invalid_lines=invalid, truncated=truncated)


def in_range(
    events: Iterable[GuardEvent], start: datetime | None, end: datetime | None
) -> list[GuardEvent]:
    """Keep the events with ``start <= timestamp < end`` (open bounds allowed).

    Args:
        events: Events to filter.
        start: Earliest timestamp kept, or ``None``.
        end: Timestamp before which events are kept, or ``None``.

    Returns:
        The matching events in their original order.
    """
    return [
        e
        for e in events
        if (start is None or e.timestamp >= start) and (end is None or e.timestamp < end)
    ]


def intervenes(event: GuardEvent) -> bool:
    """Whether the decision was anything other than ``allow``.

    In monitor mode this is the action the shield *would* have taken.
    """
    return event.event.action is not Action.ALLOW


def rule_id(reason: str) -> str:
    """Return the rule identifier at the start of a verdict reason.

    Args:
        reason: A verdict reason as the layers write it.

    Returns:
        Its first word, or ``(empty)`` for an empty reason.

    Example:
        >>> rule_id("SIG-INJ-004 ignore-previous-instructions [normalised]")
        'SIG-INJ-004'
        >>> rule_id("classifier injection 0.970 (window 1 of 1)")
        'classifier'
    """
    words = reason.split(maxsplit=1)
    return words[0] if words else "(empty)"


@dataclass(frozen=True, slots=True)
class Overview:
    """Headline numbers for a set of events.

    Attributes:
        events: Number of decisions.
        interventions: Decisions other than ``allow``.
        actions: Count per action, every action listed.
        sessions: Distinct session identifiers (events without one count
            as one session).
        latency_p95_ms: 95th percentile of the latency the shield added, or
            ``None`` without events.
        first: Earliest timestamp, or ``None``.
        last: Latest timestamp, or ``None``.
    """

    events: int
    interventions: int
    actions: dict[Action, int]
    sessions: int
    latency_p95_ms: float | None
    first: datetime | None
    last: datetime | None


def percentile(values: Sequence[float], share: float) -> float | None:
    """Nearest-rank percentile of ``values``.

    Args:
        values: The sample.
        share: The percentile as a share, in ``(0, 1]``.

    Returns:
        The smallest value with at least ``share`` of the sample at or below
        it, or ``None`` for an empty sample.

    Example:
        >>> percentile([4.0, 1.0, 3.0, 2.0], 0.5)
        2.0
    """
    if not values:
        return None
    ordered = sorted(values)
    rank = min(len(ordered), max(1, math.ceil(share * len(ordered))))
    return ordered[rank - 1]


def overview(events: Sequence[GuardEvent]) -> Overview:
    """Summarise ``events`` for the dashboard's headline row."""
    actions = Counter(e.event.action for e in events)
    stamps = [e.timestamp for e in events]
    return Overview(
        events=len(events),
        interventions=sum(1 for e in events if intervenes(e)),
        actions={a: actions.get(a, 0) for a in Action},
        sessions=len({e.session_id for e in events}),
        latency_p95_ms=percentile([e.latency_ms for e in events], 0.95),
        first=min(stamps, default=None),
        last=max(stamps, default=None),
    )


def pick_bucket(first: datetime, last: datetime) -> timedelta:
    """Choose a bucket width that keeps the time chart readable.

    Args:
        first: Earliest event time.
        last: Latest event time.

    Returns:
        The smallest width in :data:`BUCKETS` giving at most
        :data:`MAX_BUCKETS` buckets, or the largest width.

    Example:
        >>> from datetime import UTC
        >>> pick_bucket(datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, 3, tzinfo=UTC))
        datetime.timedelta(seconds=300)
    """
    span = last - first
    for width in BUCKETS:
        if span / width < MAX_BUCKETS:
            return width
    return BUCKETS[-1]


@dataclass(frozen=True, slots=True)
class ActionBucket:
    """Number of decisions with one action in one time bucket."""

    start: datetime
    action: Action
    count: int


def decisions_over_time(events: Sequence[GuardEvent], width: timedelta) -> list[ActionBucket]:
    """Count decisions per action in fixed-width time buckets.

    Buckets start at whole multiples of ``width`` since the Unix epoch, so
    an event always lands in the same bucket whatever else is in the log.
    Empty buckets are left out.

    Args:
        events: The events to count.
        width: Bucket width; must be positive.

    Returns:
        One row per (bucket, action) with at least one decision, ordered by
        bucket and then by action.

    Raises:
        ValueError: If ``width`` is not positive.
    """
    if width <= timedelta(0):
        msg = f"bucket width must be positive, got {width}"
        raise ValueError(msg)
    seconds = width.total_seconds()
    counts: Counter[tuple[datetime, Action]] = Counter()
    for event in events:
        stamp = event.timestamp
        offset = stamp.timestamp() % seconds
        counts[(stamp - timedelta(seconds=offset), event.event.action)] += 1
    order = list(Action)
    keys = sorted(counts, key=lambda k: (k[0], order.index(k[1])))
    return [ActionBucket(start=k[0], action=k[1], count=counts[k]) for k in keys]


@dataclass(frozen=True, slots=True)
class RuleCount:
    """How often one rule fired.

    Attributes:
        rule: The rule identifier, such as ``SIG-INJ-004``.
        layer: The layer that reported it.
        example: One full reason, to show what the rule says.
        hits: Number of events in which it fired.
        interventions: Of those, events whose decision was not ``allow``.
    """

    rule: str
    layer: Layer
    example: str
    hits: int
    interventions: int


def top_rules(events: Iterable[GuardEvent], limit: int = 15) -> list[RuleCount]:
    """Rank the rules behind non-benign verdicts by how many events they hit.

    A rule counts once per event however many times it is listed.

    Args:
        events: The events to count.
        limit: Most rules returned.

    Returns:
        Rules ordered by hits, then by identifier.
    """
    hits: Counter[tuple[str, Layer]] = Counter()
    acted: Counter[tuple[str, Layer]] = Counter()
    example: dict[tuple[str, Layer], str] = {}
    for event in events:
        seen: dict[tuple[str, Layer], str] = {}
        for verdict in event.verdicts:
            if verdict.label is Label.BENIGN:
                continue
            for reason in verdict.reasons:
                seen.setdefault((rule_id(reason), verdict.layer), reason)
        for key, reason in seen.items():
            hits[key] += 1
            acted[key] += intervenes(event)
            example.setdefault(key, reason)
    ranked = sorted(hits, key=lambda k: (-hits[k], k[0], k[1]))[:limit]
    return [
        RuleCount(rule=k[0], layer=k[1], example=example[k], hits=hits[k], interventions=acted[k])
        for k in ranked
    ]


@dataclass(frozen=True, slots=True)
class LayerCatch:
    """What one layer contributed to interventions.

    Attributes:
        layer: The layer.
        flagged: Interventions in which this layer had a non-benign verdict.
        only: Of those, interventions no other layer flagged.
    """

    layer: Layer
    flagged: int
    only: int


def layer_catches(events: Iterable[GuardEvent]) -> list[LayerCatch]:
    """Attribute interventions to the layers that flagged them.

    An intervention flagged by two layers counts for both under ``flagged``
    and for neither under ``only``.

    Args:
        events: The events to attribute.

    Returns:
        One row per layer, in :class:`~shield.core.Layer` order, including
        layers that caught nothing.
    """
    flagged: Counter[Layer] = Counter()
    only: Counter[Layer] = Counter()
    for event in events:
        if not intervenes(event):
            continue
        layers = {v.layer for v in event.verdicts if v.label is not Label.BENIGN}
        flagged.update(layers)
        if len(layers) == 1:
            only.update(layers)
    return [LayerCatch(layer=x, flagged=flagged[x], only=only[x]) for x in Layer]


@dataclass(frozen=True, slots=True)
class SessionSummary:
    """One client session as seen in the log.

    Attributes:
        session_id: The client's session identifier, or :data:`NO_SESSION`.
        first: Its earliest event.
        last: Its latest event.
        requests: Distinct proxied requests.
        events: Decisions logged.
        interventions: Decisions other than ``allow``.
    """

    session_id: str
    first: datetime
    last: datetime
    requests: int
    events: int
    interventions: int


def session_key(event: GuardEvent) -> str:
    """The session an event belongs to, :data:`NO_SESSION` if it has none."""
    return event.session_id if event.session_id is not None else NO_SESSION


def sessions(events: Iterable[GuardEvent]) -> list[SessionSummary]:
    """Summarise every session, the most recently active first.

    Args:
        events: The events to group.

    Returns:
        One summary per session.
    """
    grouped: defaultdict[str, list[GuardEvent]] = defaultdict(list)
    for event in events:
        grouped[session_key(event)].append(event)
    rows = [
        SessionSummary(
            session_id=key,
            first=min(e.timestamp for e in group),
            last=max(e.timestamp for e in group),
            requests=len({e.request_id for e in group}),
            events=len(group),
            interventions=sum(1 for e in group if intervenes(e)),
        )
        for key, group in grouped.items()
    ]
    return sorted(rows, key=lambda s: (s.last, s.session_id), reverse=True)


@dataclass(frozen=True, slots=True)
class TimelineRow:
    """One decision in a session's timeline, without message content."""

    timestamp: datetime
    request_id: str
    stage: str
    role: str
    source: str
    action: Action
    rules: str
    tool_calls: str
    latency_ms: float


def timeline(events: Iterable[GuardEvent], session_id: str) -> list[TimelineRow]:
    """List one session's decisions in time order.

    Args:
        events: The events to search.
        session_id: A session identifier, or :data:`NO_SESSION`.

    Returns:
        The session's decisions, oldest first, with the rules that fired and
        the tool calls the model asked for.
    """
    chosen = sorted(
        (e for e in events if session_key(e) == session_id),
        key=lambda e: e.timestamp,
    )
    return [
        TimelineRow(
            timestamp=e.timestamp,
            request_id=e.request_id,
            stage=e.event.stage.value,
            role=e.message.role.value,
            source=e.message.source or "",
            action=e.event.action,
            rules=", ".join(
                dict.fromkeys(
                    rule_id(r) for v in e.verdicts if v.label is not Label.BENIGN for r in v.reasons
                )
            ),
            tool_calls=", ".join(c.name for c in e.tool_calls),
            latency_ms=e.latency_ms,
        )
        for e in chosen
    ]
