"""Telemetry: the NDJSON decision log and diagnostic logging set-up."""

from shield.telemetry.diagnostics import configure_logging
from shield.telemetry.logger import (
    EventKind,
    EventSink,
    GuardEvent,
    MessageInfo,
    NdjsonFileSink,
    Stage,
    ToolCallInfo,
    sha256_hex,
)

__all__ = [
    "EventKind",
    "EventSink",
    "GuardEvent",
    "MessageInfo",
    "NdjsonFileSink",
    "Stage",
    "ToolCallInfo",
    "configure_logging",
    "sha256_hex",
]
