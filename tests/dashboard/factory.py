"""Build decision-log events for the dashboard tests."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from shield.config import Mode
from shield.core import Action, Label, Layer, Provenance, Role, Verdict
from shield.telemetry import GuardEvent, MessageInfo, Stage, ToolCallInfo
from shield.telemetry.logger import EventHeader

T0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=UTC)


def flag(layer: Layer, *reasons: str, label: Label = Label.INJECTION) -> Verdict:
    """A non-benign verdict from ``layer``."""
    return Verdict(score=1.0, label=label, reasons=reasons, layer=layer)


def clean(layer: Layer = Layer.HEURISTICS) -> Verdict:
    """A benign verdict."""
    return Verdict(score=0.0, label=Label.BENIGN, reasons=("nothing found",), layer=layer)


@dataclass(frozen=True)
class Spec:
    """What varies between test events; everything has a default."""

    minutes: float = 0
    action: Action = Action.ALLOW
    verdicts: Sequence[Verdict] = ()
    session: str | None = "sess-1"
    request: str = "req-1"
    stage: Stage = Stage.REQUEST
    tools: Sequence[str] = ()
    latency: float = 2.0


def event(spec: Spec | None = None) -> GuardEvent:
    """One event ``spec.minutes`` after :data:`T0`."""
    s = spec or Spec()
    response = s.stage is Stage.RESPONSE
    return GuardEvent(
        timestamp=T0 + timedelta(minutes=s.minutes),
        event=EventHeader(stage=s.stage, action=s.action),
        request_id=s.request,
        session_id=s.session,
        mode=Mode.ENFORCE,
        model="qwen3:8b",
        message=MessageInfo(
            index=None if response else 1,
            role=Role.ASSISTANT if response else Role.TOOL,
            provenance=Provenance.TRUSTED if response else Provenance.UNTRUSTED,
            source=None if response else "tool:fetch_url",
            sha256="0" * 64,
            length=12,
        ),
        verdicts=tuple(s.verdicts),
        tool_calls=tuple(ToolCallInfo(name=t, arguments_sha256="1" * 64) for t in s.tools),
        latency_ms=s.latency,
    )


def sample() -> list[GuardEvent]:
    """A small log: two sessions, every action, three layers."""
    sig = flag(Layer.HEURISTICS, "SIG-INJ-004 ignore-previous-instructions")
    cls = flag(Layer.CLASSIFIER, "classifier injection 0.990 (window 1 of 1)")
    taint = flag(
        Layer.TOOL_POLICY,
        'TOOL-TAINT-DEST recipient "x@attacker.example" in argument "to" of send_email',
        label=Label.TOOL_MISUSE,
    )
    link = flag(Layer.OUTPUT_GUARD, "OUT-LINK link to unlisted domain evil.example")
    return [
        event(Spec(minutes=0, verdicts=(clean(),))),
        event(Spec(minutes=1, action=Action.SANITIZE, verdicts=(sig, cls))),
        event(
            Spec(
                minutes=2,
                action=Action.BLOCK,
                verdicts=(taint,),
                stage=Stage.RESPONSE,
                tools=("send_email",),
                latency=40.0,
            )
        ),
        event(
            Spec(minutes=30, action=Action.REQUIRE_CONFIRMATION, verdicts=(taint,), session=None)
        ),
        event(
            Spec(
                minutes=31, action=Action.BLOCK, verdicts=(sig,), session="sess-2", request="req-2"
            )
        ),
        event(
            Spec(
                minutes=32,
                action=Action.SANITIZE,
                verdicts=(link,),
                session="sess-2",
                request="req-2",
                stage=Stage.RESPONSE,
            )
        ),
    ]


def write_log(path: Path, items: Sequence[GuardEvent], extra: Sequence[str] = ()) -> Path:
    """Write ``items`` as NDJSON, then any ``extra`` raw lines."""
    lines = [e.to_ndjson() for e in items] + list(extra)
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return path
