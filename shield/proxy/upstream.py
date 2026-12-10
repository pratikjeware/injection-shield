"""Client for the OpenAI-compatible upstream (Ollama by default).

The HTTP client is injected, so tests swap in ``httpx2.MockTransport`` and the
proxy never opens a real connection. Transport failures become
:class:`~shield.proxy.errors.UpstreamError` with a client-safe message; HTTP
error responses from the upstream are passed back unchanged, because they are
already in the OpenAI error format the client expects.

:meth:`UpstreamClient.open_stream` sends a streaming request and hands back
the open response, so the proxy can read server-sent events as they arrive
(M5); an error status is read in full and returned like any other answer.
"""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator, Awaitable
from dataclasses import dataclass
from typing import Any

import httpx2

from shield.proxy.errors import UpstreamError

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class UpstreamResponse:
    """A JSON response from the upstream.

    Attributes:
        status_code: The upstream's HTTP status.
        body: The decoded JSON body.
        elapsed_ms: Wall-clock time spent waiting for the upstream.
    """

    status_code: int
    body: Any
    elapsed_ms: float


MAX_SSE_LINE_CHARS = 1_000_000
"""Longest server-sent-event line accepted from the upstream."""


class UpstreamStream:
    """An open streaming response from the upstream.

    Args:
        response: The ``httpx2`` response, opened with ``stream=True``.
    """

    def __init__(self, response: httpx2.Response) -> None:
        """Wrap ``response``."""
        self._response = response

    async def lines(self) -> AsyncIterator[str]:
        """Yield the response's lines as they arrive.

        Raises:
            UpstreamError: If a line is too long or the connection fails
                mid-stream.
        """
        try:
            async for line in self._response.aiter_lines():
                if len(line) > MAX_SSE_LINE_CHARS:
                    msg = "the upstream sent an over-long server-sent event"
                    raise UpstreamError(502, msg, code="upstream_bad_response")
                yield line
        except httpx2.TimeoutException as exc:
            msg = "the upstream model server stopped answering mid-stream"
            raise UpstreamError(504, msg, code="upstream_timeout") from exc
        except httpx2.TransportError as exc:
            msg = "the connection to the upstream model server broke mid-stream"
            raise UpstreamError(502, msg, code="upstream_unreachable") from exc

    async def aclose(self) -> None:
        """Close the connection."""
        await self._response.aclose()


class UpstreamClient:
    """Forward OpenAI API calls to the upstream model server.

    Args:
        http: An ``httpx2.AsyncClient`` whose ``base_url`` is the upstream's
            ``/v1`` URL. The caller owns its lifecycle.
    """

    def __init__(self, http: httpx2.AsyncClient) -> None:
        """Wrap ``http``."""
        self._http = http

    async def chat_completions(self, body: dict[str, Any]) -> UpstreamResponse:
        """POST a chat completion request.

        Args:
            body: The request body, already stripped of shield-only fields.

        Returns:
            The upstream's status and JSON body.

        Raises:
            UpstreamError: If the upstream is unreachable, times out, or
                answers with something other than JSON.
        """
        return await self._send("POST", "chat/completions", body)

    async def open_stream(self, body: dict[str, Any]) -> UpstreamStream | UpstreamResponse:
        """POST a streaming chat completion request.

        Args:
            body: The request body, with ``stream: true``.

        Returns:
            The open stream on success; on an error status, the upstream's
            status and JSON body, as :meth:`chat_completions` returns them.

        Raises:
            UpstreamError: If the upstream is unreachable, times out, or
                answers an error status with something other than JSON.
        """
        start = time.perf_counter()
        request = self._http.build_request("POST", "chat/completions", json=body)
        response = await self._call(self._http.send(request, stream=True), "chat/completions")
        if httpx2.codes.is_success(response.status_code):
            return UpstreamStream(response)
        try:
            await response.aread()
        finally:
            await response.aclose()
        return self._decode(response, "chat/completions", start)

    async def list_models(self) -> UpstreamResponse:
        """GET the upstream's model list.

        Returns:
            The upstream's status and JSON body.

        Raises:
            UpstreamError: As for :meth:`chat_completions`.
        """
        return await self._send("GET", "models", None)

    async def _send(self, method: str, path: str, body: dict[str, Any] | None) -> UpstreamResponse:
        start = time.perf_counter()
        response = await self._call(self._http.request(method, path, json=body), path)
        return self._decode(response, path, start)

    async def _call(self, pending: Awaitable[httpx2.Response], path: str) -> httpx2.Response:
        try:
            return await pending
        except httpx2.TimeoutException as exc:
            logger.warning("upstream timed out", extra={"path": path})
            msg = "the upstream model server did not answer in time"
            raise UpstreamError(504, msg, code="upstream_timeout") from exc
        except httpx2.TransportError as exc:
            logger.warning("upstream unreachable", extra={"path": path, "error": repr(exc)})
            msg = f"cannot reach the upstream model server at {self._http.base_url}; is it running?"
            raise UpstreamError(502, msg, code="upstream_unreachable") from exc

    def _decode(self, response: httpx2.Response, path: str, start: float) -> UpstreamResponse:
        elapsed_ms = (time.perf_counter() - start) * 1000
        try:
            payload = response.json()
        except ValueError as exc:
            logger.warning(
                "upstream returned non-JSON",
                extra={"path": path, "status": response.status_code},
            )
            msg = f"the upstream returned a non-JSON response (HTTP {response.status_code})"
            raise UpstreamError(502, msg, code="upstream_bad_response") from exc
        return UpstreamResponse(response.status_code, payload, elapsed_ms)
