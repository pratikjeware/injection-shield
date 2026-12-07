"""Diagnostic logging set-up, with an optional structured JSON format.

Diagnostics (start-up, upstream failures, rejected requests) are separate from
the decision log in :mod:`shield.telemetry.logger`: they describe the shield's
own health, not decisions about content. The ``json`` format emits one object
per line so the same log shipper can read both streams.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Literal

_STANDARD_ATTRS = frozenset(vars(logging.makeLogRecord({})))


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON objects.

    Values passed through ``extra=`` are included as top-level keys, which is
    how callers attach structured context such as ``request_id``.

    Example:
        >>> record = logging.makeLogRecord({"msg": "hi", "levelname": "INFO", "name": "x"})
        >>> json.loads(JsonFormatter().format(record))["message"]
        'hi'
    """

    def format(self, record: logging.LogRecord) -> str:
        """Render ``record`` as JSON.

        Args:
            record: The log record.

        Returns:
            One line of JSON.
        """
        payload: dict[str, object] = {
            "@timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        payload.update(
            {key: value for key, value in vars(record).items() if key not in _STANDARD_ATTRS}
        )
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str, fmt: Literal["text", "json"]) -> None:
    """Configure the ``shield`` logger hierarchy.

    Args:
        level: A standard level name such as ``"INFO"``.
        fmt: ``"text"`` for human-readable lines, ``"json"`` for one JSON
            object per line.
    """
    handler = logging.StreamHandler()
    if fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger = logging.getLogger("shield")
    logger.handlers = [handler]
    logger.setLevel(level)
    logger.propagate = False
