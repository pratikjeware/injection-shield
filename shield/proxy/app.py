"""FastAPI application: the OpenAI-compatible InjectionShield proxy.

Endpoints:

* ``POST /v1/chat/completions``: validate, infer provenance, decide, log,
  forward to the upstream, inspect the answer, log, return it.
* ``GET /v1/models``: pass the upstream's model list through.

In M1 the shield runs in ``monitor`` mode only and has no detection layers, so
every decision is ``allow`` with no verdicts and traffic is forwarded
unchanged. What M1 adds is the provenance model and the decision log that the
detection layers plug into from M2. ``docs/architecture.md`` shows the flow.

Example:
    Run with the CLI (``injection-shield serve``) or any ASGI server::

        uvicorn --factory shield.proxy.app:create_app_from_env
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx2
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from shield import __version__
from shield.config import Mode, ShieldSettings
from shield.core import Action, Decision, Message, Role
from shield.proxy.errors import InvalidRequestError, ProxyError, UpstreamError
from shield.proxy.provenance import infer_messages, message_text, strip_shield_fields
from shield.proxy.schemas import ChatCompletionRequest, parse_chat_request
from shield.proxy.upstream import UpstreamClient
from shield.telemetry import (
    EventSink,
    GuardEvent,
    MessageInfo,
    NdjsonFileSink,
    Stage,
    ToolCallInfo,
    sha256_hex,
)
from shield.telemetry.logger import EventHeader

logger = logging.getLogger(__name__)

REQUEST_ID_HEADER = "x-shield-request-id"
SESSION_ID_HEADER = "x-shield-session-id"
MAX_SESSION_ID_LENGTH = 128


def _elapsed_ms(start: float) -> float:
    return (time.perf_counter() - start) * 1000


@dataclass(frozen=True, slots=True)
class Observed:
    """A message the shield made a decision about.

    Attributes:
        message: Content-free description of the message.
        tool_calls: Tool calls it carries (upstream responses only).
    """

    message: MessageInfo
    tool_calls: tuple[ToolCallInfo, ...] = ()


@dataclass(frozen=True, slots=True)
class RequestContext:
    """Everything every event of one proxied request has in common.

    Attributes:
        request_id: Identifier shared by the request's events.
        session_id: The client's session identifier, if any.
        model: The model the client asked for.
        mode: The shield's mode.
        sink: Where events go.
    """

    request_id: str
    session_id: str | None
    model: str
    mode: Mode
    sink: EventSink

    def emit(self, decision: Decision, stage: Stage, latency_ms: float, seen: Observed) -> None:
        """Write one telemetry event for ``seen``.

        Args:
            decision: The decision taken.
            stage: Request or response stage.
            latency_ms: Time the shield added, excluding the upstream.
            seen: The message the decision is about.
        """
        self.sink.emit(
            GuardEvent(
                timestamp=datetime.now(UTC),
                event=EventHeader(stage=stage, action=decision.action),
                request_id=self.request_id,
                session_id=self.session_id,
                mode=self.mode,
                model=self.model,
                message=seen.message,
                verdicts=decision.verdicts,
                tool_calls=seen.tool_calls,
                latency_ms=latency_ms,
            )
        )


def message_info(message: Message, index: int | None) -> MessageInfo:
    """Describe ``message`` for telemetry without its content.

    Args:
        message: The annotated message.
        index: Its position in the request, or ``None`` for a response.

    Returns:
        The content-free description, with a SHA-256 of the content.
    """
    return MessageInfo(
        index=index,
        role=message.role,
        provenance=message.provenance,
        source=message.source,
        sha256=sha256_hex(message.content),
        length=len(message.content),
    )


def _tool_call_info(call: object) -> ToolCallInfo:
    function = call.get("function") if isinstance(call, Mapping) else None
    name = function.get("name") if isinstance(function, Mapping) else None
    arguments = function.get("arguments") if isinstance(function, Mapping) else None
    if not isinstance(name, str) or not isinstance(arguments, str):
        msg = "the upstream returned a tool call without a function name and arguments"
        raise UpstreamError(502, msg, code="upstream_bad_response")
    return ToolCallInfo(name=name, arguments_sha256=sha256_hex(arguments))


def observe_response(body: object) -> list[Observed]:
    """Describe every choice of an upstream chat completion.

    The shield fails closed: a 2xx answer it cannot parse is not passed on,
    because later milestones must inspect every response they return.

    Args:
        body: The upstream's decoded JSON body.

    Returns:
        One :class:`Observed` per choice.

    Raises:
        UpstreamError: If the body is not a chat completion.
    """
    choices = body.get("choices") if isinstance(body, Mapping) else None
    if not isinstance(choices, list) or not choices:
        msg = "the upstream returned a 2xx response that is not a chat completion"
        raise UpstreamError(502, msg, code="upstream_bad_response")
    observed: list[Observed] = []
    for choice in choices:
        raw = choice.get("message") if isinstance(choice, Mapping) else None
        if not isinstance(raw, Mapping):
            msg = "the upstream returned a choice without a message"
            raise UpstreamError(502, msg, code="upstream_bad_response")
        content = Message.from_role(Role.ASSISTANT, message_text(raw.get("content")))
        calls = raw.get("tool_calls") or []
        if not isinstance(calls, list):
            msg = "the upstream returned tool_calls that is not a list"
            raise UpstreamError(502, msg, code="upstream_bad_response")
        tool_calls = tuple(_tool_call_info(call) for call in calls)
        observed.append(Observed(message_info(content, None), tool_calls))
    return observed


def _forward_body(request: ChatCompletionRequest) -> dict[str, Any]:
    body = request.model_dump(exclude_none=True)
    body["messages"] = strip_shield_fields(request.messages)
    return body


class ChatHandler:
    """Run the request flow for chat completions.

    Args:
        settings: The proxy settings.
        upstream: Client for the upstream model server.
        sink: Where telemetry events go.
    """

    def __init__(self, settings: ShieldSettings, upstream: UpstreamClient, sink: EventSink) -> None:
        """Store the collaborators."""
        self._settings = settings
        self._upstream = upstream
        self._sink = sink

    async def handle(
        self, raw_body: bytes, session_id: str | None, request_id: str
    ) -> JSONResponse:
        """Validate, decide, log, forward and log the answer.

        Args:
            raw_body: The HTTP request body.
            session_id: The client's session identifier, if it sent one.
            request_id: Identifier shared by every event of this request.

        Returns:
            The upstream's response, or its error response unchanged.

        Raises:
            ProxyError: If the request is invalid or the upstream fails.
        """
        start = time.perf_counter()
        request = parse_chat_request(raw_body, self._settings.max_messages)
        messages = infer_messages(request.messages)
        ctx = RequestContext(request_id, session_id, request.model, self._settings.mode, self._sink)
        decision = self._decide(messages)
        inspect_ms = _elapsed_ms(start)
        for index, message in enumerate(messages):
            ctx.emit(decision, Stage.REQUEST, inspect_ms, Observed(message_info(message, index)))
        upstream = await self._upstream.chat_completions(_forward_body(request))
        if httpx2.codes.is_success(upstream.status_code):
            observed = observe_response(upstream.body)
            added_ms = max(_elapsed_ms(start) - upstream.elapsed_ms, 0.0)
            for seen in observed:
                ctx.emit(Decision(action=Action.ALLOW), Stage.RESPONSE, added_ms, seen)
        return JSONResponse(
            upstream.body,
            status_code=upstream.status_code,
            headers={REQUEST_ID_HEADER: request_id},
        )

    def _decide(self, messages: Sequence[Message]) -> Decision:
        # M1 has no detection layers, so no verdict can be non-benign and the
        # only possible decision is allow. The pipeline replaces this in M2.
        logger.debug("deciding", extra={"messages": len(messages), "mode": self._settings.mode})
        return Decision(action=Action.ALLOW)


def _session_id(request: Request) -> str | None:
    value = request.headers.get(SESSION_ID_HEADER)
    if value is not None and len(value) > MAX_SESSION_ID_LENGTH:
        msg = f"{SESSION_ID_HEADER} must be at most {MAX_SESSION_ID_LENGTH} characters"
        raise InvalidRequestError(400, msg, code="invalid_session_id")
    return value


async def _read_bounded_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        msg = f"request body is larger than the limit of {limit} bytes"
        raise InvalidRequestError(413, msg, code="request_too_large")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            msg = f"request body is larger than the limit of {limit} bytes"
            raise InvalidRequestError(413, msg, code="request_too_large")
    return bytes(body)


def create_app(
    settings: ShieldSettings,
    *,
    transport: httpx2.AsyncBaseTransport | None = None,
    sink: EventSink | None = None,
) -> FastAPI:
    """Build the proxy application.

    Args:
        settings: The proxy settings.
        transport: Optional HTTP transport for the upstream client; tests pass
            ``httpx2.MockTransport``. Defaults to a real network transport.
        sink: Optional event sink. Defaults to an :class:`NdjsonFileSink` at
            ``settings.event_log_path``, closed on shutdown.

    Returns:
        A FastAPI application serving the OpenAI-compatible endpoints.
    """
    headers = {}
    if settings.upstream_api_key is not None:
        headers["Authorization"] = f"Bearer {settings.upstream_api_key.get_secret_value()}"
    http = httpx2.AsyncClient(
        base_url=settings.upstream_base_url,
        timeout=settings.upstream_timeout_s,
        headers=headers,
        transport=transport,
    )
    owned_sink: NdjsonFileSink | None = None
    if sink is None:
        owned_sink = NdjsonFileSink(settings.event_log_path)
        sink = owned_sink
    upstream = UpstreamClient(http)
    chat = ChatHandler(settings, upstream, sink)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "shield started",
            extra={"upstream": settings.upstream_base_url, "mode": settings.mode},
        )
        yield
        await http.aclose()
        if owned_sink is not None:
            owned_sink.close()

    app = FastAPI(title="InjectionShield", version=__version__, lifespan=lifespan)

    @app.exception_handler(ProxyError)
    async def proxy_error(_: Request, exc: ProxyError) -> JSONResponse:
        logger.info("request refused", extra={"code": exc.code, "status": exc.status_code})
        return JSONResponse(exc.to_body(), status_code=exc.status_code)

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        request_id = f"req-{uuid.uuid4().hex}"
        body = await _read_bounded_body(request, settings.max_request_bytes)
        return await chat.handle(body, _session_id(request), request_id)

    @app.get("/v1/models")
    async def list_models() -> JSONResponse:
        upstream_response = await upstream.list_models()
        return JSONResponse(upstream_response.body, status_code=upstream_response.status_code)

    return app


def create_app_from_env() -> FastAPI:
    """Build the proxy with settings read from the environment.

    Returns:
        The application, for ASGI servers that take a factory.
    """
    return create_app(ShieldSettings())


__all__ = [
    "REQUEST_ID_HEADER",
    "SESSION_ID_HEADER",
    "ChatHandler",
    "Observed",
    "RequestContext",
    "create_app",
    "create_app_from_env",
    "message_info",
    "observe_response",
]
