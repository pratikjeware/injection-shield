"""Tests for the NDJSON event schema and file sink."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from shield.config import Mode
from shield.core import Action, Label, Layer, Provenance, Role, Verdict
from shield.telemetry import GuardEvent, MessageInfo, NdjsonFileSink, Stage, ToolCallInfo
from shield.telemetry.logger import EventHeader


def _event(index: int = 0) -> GuardEvent:
    return GuardEvent(
        timestamp=datetime(2026, 12, 6, 11, 2, 11, tzinfo=UTC),
        event=EventHeader(stage=Stage.REQUEST, action=Action.ALLOW),
        request_id="req-1",
        session_id=None,
        mode=Mode.MONITOR,
        model="qwen3:8b",
        message=MessageInfo(
            index=index,
            role=Role.TOOL,
            provenance=Provenance.UNTRUSTED,
            source="tool:fetch_url",
            sha256="0" * 64,
            length=10,
        ),
        verdicts=(Verdict(score=0.2, label=Label.BENIGN, layer=Layer.HEURISTICS),),
        tool_calls=(ToolCallInfo(name="send_email", arguments_sha256="1" * 64),),
        latency_ms=1.5,
    )


def test_ndjson_uses_readme_field_names() -> None:
    data = json.loads(_event().to_ndjson())
    assert data["@timestamp"] == "2026-12-06T11:02:11Z"
    assert data["event"] == {"kind": "guard_decision", "stage": "request", "action": "allow"}
    assert data["message"]["provenance"] == "untrusted"
    assert data["verdicts"][0]["layer"] == "heuristics"
    assert data["tool_calls"] == [
        {
            "name": "send_email",
            "arguments_sha256": "1" * 64,
            "sink": None,
            "tainted_args": [],
            "risk": None,
        }
    ]
    assert data["policy"] is None
    assert "\n" not in _event().to_ndjson()


def test_negative_latency_is_rejected() -> None:
    with pytest.raises(ValidationError, match="latency_ms"):
        GuardEvent.model_validate({**_event().model_dump(), "latency_ms": -1.0})


def test_file_sink_appends_lines_and_creates_parent(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "events.ndjson"
    sink = NdjsonFileSink(path)
    sink.emit(_event(0))
    sink.emit(_event(1))
    sink.close()
    assert sink.path == path
    lines = path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["message"]["index"] for line in lines] == [0, 1]


def test_file_sink_appends_to_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "events.ndjson"
    for index in range(2):
        sink = NdjsonFileSink(path)
        sink.emit(_event(index))
        sink.close()
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2


def test_concurrent_writes_never_interleave(tmp_path: Path) -> None:
    sink = NdjsonFileSink(tmp_path / "events.ndjson")

    def write(start: int) -> None:
        for i in range(start, start + 50):
            sink.emit(_event(i))

    threads = [threading.Thread(target=write, args=(n * 50,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    sink.close()
    lines = (tmp_path / "events.ndjson").read_text(encoding="utf-8").splitlines()
    indexes = sorted(json.loads(line)["message"]["index"] for line in lines)
    assert indexes == list(range(400))
