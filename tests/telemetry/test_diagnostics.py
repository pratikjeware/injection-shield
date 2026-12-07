"""Tests for diagnostic logging set-up."""

from __future__ import annotations

import json
import logging
import sys
from typing import Literal

import pytest

from shield.telemetry import configure_logging
from shield.telemetry.diagnostics import JsonFormatter


def test_json_formatter_includes_extra_fields_and_exceptions() -> None:
    try:
        raise ValueError("boom")
    except ValueError:
        record = logging.makeLogRecord(
            {
                "msg": "upstream %s",
                "args": ("down",),
                "levelname": "WARNING",
                "name": "shield.proxy",
                "request_id": "req-1",
                "exc_info": sys.exc_info(),
            }
        )
    data = json.loads(JsonFormatter().format(record))
    assert data["message"] == "upstream down"
    assert data["level"] == "WARNING"
    assert data["request_id"] == "req-1"
    assert "ValueError: boom" in data["exception"]


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_configure_logging_installs_one_handler(fmt: Literal["text", "json"]) -> None:
    configure_logging("DEBUG", fmt)
    logger = logging.getLogger("shield")
    assert len(logger.handlers) == 1
    assert logger.level == logging.DEBUG
    assert isinstance(logger.handlers[0].formatter, JsonFormatter) is (fmt == "json")
    assert logger.propagate is False
