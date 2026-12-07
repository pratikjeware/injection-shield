"""Client for the OpenAI-compatible upstream (Ollama by default).

The HTTP client is injected, so tests swap in ``httpx2.MockTransport`` and the
proxy never opens a real connection. Transport failures become
:class:`~shield.proxy.errors.UpstreamError` with a client-safe message; HTTP
error responses from the upstream are passed back unchanged, because they are
already in the OpenAI error format the client expects.
"""

from __future__ import annotations

import logging
import time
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
        try:
            response = await self._http.request(method, path, json=body)
        except httpx2.TimeoutException as exc:
            logger.warning("upstream timed out", extra={"path": path})
            msg = "the upstream model server did not answer in time"
            raise UpstreamError(504, msg, code="upstream_timeout") from exc
        except httpx2.TransportError as exc:
            logger.warning("upstream unreachable", extra={"path": path, "error": repr(exc)})
            msg = f"cannot reach the upstream model server at {self._http.base_url}; is it running?"
            raise UpstreamError(502, msg, code="upstream_unreachable") from exc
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
