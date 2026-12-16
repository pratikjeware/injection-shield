"""NDJSON event log: one JSON object per guard decision.

Every message the proxy inspects, and every response it returns, produces a
:class:`GuardEvent`. Events are the audit trail behind the "interventions are
explainable" invariant, the input for the dashboard (M7), and a source for
detection rules (for example Sigma rules over blocked injections).

Design notes (see ``docs/decisions/0008-proxy-and-telemetry.md``):

* Events record a SHA-256 of message content, never the content itself, so
  the log does not become a store of the secrets and PII the shield exists to
  protect (threat model, STRIDE "information disclosure").
* The schema follows README section 7. It adds ``stage``, ``mode`` and
  ``model``, and carries a list of ``tool_calls`` because one assistant turn
  can call several tools. ``docs/reference/telemetry.md`` documents it.
* Sinks are injected (:class:`EventSink`), so tests capture events in memory
  and the proxy never hard-codes where events go.
"""

from __future__ import annotations

import hashlib
import threading
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import IO, Protocol

from pydantic import BaseModel, ConfigDict, Field

from shield.config import Mode
from shield.core import Action, Provenance, Role, Verdict

_MODEL_CONFIG = ConfigDict(frozen=True, extra="forbid")


def sha256_hex(text: str) -> str:
    """Return the hex SHA-256 of ``text`` encoded as UTF-8.

    Args:
        text: The content to fingerprint.

    Returns:
        A 64-character lowercase hex digest.

    Example:
        >>> sha256_hex("")[:12]
        'e3b0c44298fc'
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class EventKind(StrEnum):
    """Kind of telemetry event."""

    GUARD_DECISION = "guard_decision"


class Stage(StrEnum):
    """Where in the request flow the decision was made."""

    REQUEST = "request"
    RESPONSE = "response"


class EventHeader(BaseModel):
    """The ``event`` object: what happened and what the shield did.

    Attributes:
        kind: The event kind.
        stage: ``request`` for inbound messages, ``response`` for the
            upstream's answer.
        action: The decision's action.
    """

    model_config = _MODEL_CONFIG

    kind: EventKind = EventKind.GUARD_DECISION
    stage: Stage
    action: Action


class MessageInfo(BaseModel):
    """A content-free description of the message a decision is about.

    Attributes:
        index: Position in the request's ``messages`` array; ``None`` for the
            upstream response.
        role: The message role.
        provenance: Trusted or untrusted.
        source: Optional origin, such as ``tool:fetch_url``.
        sha256: SHA-256 of the message text.
        length: Number of characters in the message text.
    """

    model_config = _MODEL_CONFIG

    index: int | None
    role: Role
    provenance: Provenance
    source: str | None
    sha256: str
    length: int = Field(ge=0)


class ToolCallInfo(BaseModel):
    """A tool call the upstream model asked for.

    Attributes:
        name: The function name.
        arguments_sha256: SHA-256 of the raw JSON arguments string.
        sink: Whether the tool registry treats the tool as a sink.
        tainted_args: Arguments that carry data from untrusted content.
        risk: The tool registry's risk level for the tool (low, medium, high).
    """

    model_config = _MODEL_CONFIG

    name: str
    arguments_sha256: str
    sink: bool | None = None
    tainted_args: tuple[str, ...] = ()
    risk: str | None = None


class GuardEvent(BaseModel):
    """One telemetry event, serialised as one NDJSON line.

    Attributes:
        timestamp: When the decision was made (UTC); serialised as
            ``@timestamp``.
        event: Kind, stage and action.
        request_id: Identifier shared by every event of one proxied request.
        session_id: Client-supplied session identifier, if any.
        mode: The shield's mode when the decision was made.
        model: The model name the client requested.
        message: The message the decision is about.
        verdicts: Every verdict behind the decision.
        tool_calls: Tool calls in the upstream response (response stage only).
        policy: Name of the policy file in force; ``None`` until policies
            exist (M2).
        latency_ms: Time the shield itself added, excluding the upstream.
    """

    model_config = ConfigDict(
        frozen=True, extra="forbid", validate_by_name=True, validate_by_alias=True
    )

    # Written and read as ``@timestamp`` (README section 7); code builds
    # events with the field name, so the dashboard parses the log with this
    # same model.
    timestamp: datetime = Field(alias="@timestamp")
    event: EventHeader
    request_id: str
    session_id: str | None
    mode: Mode
    model: str
    message: MessageInfo
    verdicts: tuple[Verdict, ...] = ()
    tool_calls: tuple[ToolCallInfo, ...] = ()
    policy: str | None = None
    latency_ms: float = Field(ge=0.0)

    @classmethod
    def from_ndjson(cls, line: str) -> GuardEvent:
        """Parse one NDJSON line written by :meth:`to_ndjson`.

        Args:
            line: One JSON object, with or without a trailing newline.

        Returns:
            The event.

        Raises:
            pydantic.ValidationError: If the line is not valid JSON or does
                not match the schema.

        Example:
            >>> line = '{"@timestamp": "2026-12-06T11:02:11Z", "event": {"stage": "request",'
            >>> line += ' "action": "allow"}, "request_id": "r", "session_id": null,'
            >>> line += ' "mode": "monitor", "model": "m", "message": {"index": 0, "role": "user",'
            >>> line += ' "provenance": "trusted", "source": null, "sha256": "0", "length": 0},'
            >>> line += ' "latency_ms": 1.0}'
            >>> GuardEvent.from_ndjson(line).event.action
            <Action.ALLOW: 'allow'>
        """
        return cls.model_validate_json(line)

    def to_ndjson(self) -> str:
        """Serialise the event as one JSON line, without a trailing newline.

        Returns:
            Compact JSON using the README field names (``@timestamp``).
        """
        return self.model_dump_json(by_alias=True)


class EventSink(Protocol):
    """Destination for telemetry events."""

    def emit(self, event: GuardEvent) -> None:
        """Record one event."""


class NdjsonFileSink:
    """Append events to a file, one JSON object per line.

    Writes are serialised with a lock and flushed per event, so a crash loses
    at most the event being written and concurrent requests never interleave
    partial lines.

    Args:
        path: The NDJSON file. Its parent directory is created if missing.
    """

    def __init__(self, path: Path) -> None:
        """Open ``path`` for appending."""
        path.parent.mkdir(parents=True, exist_ok=True)
        self._path = path
        self._lock = threading.Lock()
        self._file: IO[str] = path.open("a", encoding="utf-8")

    @property
    def path(self) -> Path:
        """The file events are written to."""
        return self._path

    def emit(self, event: GuardEvent) -> None:
        """Append ``event`` as one line and flush it to disk."""
        line = event.to_ndjson() + "\n"
        with self._lock:
            self._file.write(line)
            self._file.flush()

    def close(self) -> None:
        """Close the underlying file."""
        with self._lock:
            self._file.close()
