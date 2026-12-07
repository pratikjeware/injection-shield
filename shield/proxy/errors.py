"""Errors raised by the proxy and their OpenAI-compatible JSON shape.

Every error the proxy itself produces is a :class:`ProxyError`, rendered as
the OpenAI error object ``{"error": {"message", "type", "param", "code"}}`` so
OpenAI client libraries surface it as a normal API error. Messages are safe to
show to clients: they never echo request bodies or upstream credentials.
"""

from __future__ import annotations

from typing import Any


class ProxyError(Exception):
    """A request the proxy cannot serve, with the HTTP status to return.

    Subclasses set :attr:`error_type`, the OpenAI error ``type``.

    Args:
        status_code: HTTP status for the response.
        message: Actionable, client-safe explanation.
        code: Machine-readable code.
        param: Optional name of the offending request parameter.

    Example:
        >>> ProxyError(400, "bad", code="x").to_body()["error"]["code"]
        'x'
    """

    error_type = "proxy_error"

    def __init__(self, status_code: int, message: str, code: str, param: str | None = None) -> None:
        """Store the error fields."""
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.code = code
        self.param = param

    def to_body(self) -> dict[str, Any]:
        """Return the OpenAI-style JSON error body."""
        return {
            "error": {
                "message": self.message,
                "type": self.error_type,
                "param": self.param,
                "code": self.code,
            }
        }


class InvalidRequestError(ProxyError):
    """The client sent a request the proxy refuses (HTTP 400 or 413)."""

    error_type = "invalid_request_error"


class UpstreamError(ProxyError):
    """The upstream model server failed or could not be reached (502 or 504)."""

    error_type = "upstream_error"
