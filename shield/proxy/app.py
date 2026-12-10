"""FastAPI application: the OpenAI-compatible InjectionShield proxy.

Endpoints:

* ``POST /v1/chat/completions``: validate, infer provenance, inspect every
  message, log, sanitize and spotlight untrusted content, forward to the
  upstream, inspect the answer, log, return it.
* ``GET /v1/models``: pass the upstream's model list through.

Inspection is the :class:`~shield.core.pipeline.Pipeline` (signatures plus
policy). In ``monitor`` mode every decision is logged and traffic passes
unchanged; in ``enforce`` mode a blocked request is answered by the shield
without calling the model, flagged untrusted content is sanitized, and a
blocked answer is replaced (:mod:`shield.proxy.enforcement`,
:mod:`shield.proxy.rewrite`). Spotlighting, when configured, applies in both
modes. ``docs/architecture.md`` shows the flow.

Example:
    Run with the CLI (``injection-shield serve``) or any ASGI server::

        uvicorn --factory shield.proxy.app:create_app_from_env
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncIterator, Mapping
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
from shield.core.aggregator import most_severe
from shield.core.pipeline import Pipeline
from shield.layers.spotlight import Spotlight
from shield.proxy.enforcement import blocked_completion, withhold_choices
from shield.proxy.errors import InvalidRequestError, ProxyError, UpstreamError
from shield.proxy.provenance import infer_messages, message_text, strip_shield_fields
from shield.proxy.rewrite import rewrite_messages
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
ACTION_HEADER = "x-shield-action"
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
class ResponseChoice:
    """One choice of an upstream completion, ready for inspection.

    Attributes:
        seen: Its content-free description for telemetry.
        content: The assistant's text.
        arguments: The raw argument strings of its tool calls.
    """

    seen: Observed
    content: str
    arguments: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RequestContext:
    """Everything every event of one proxied request has in common.

    Attributes:
        request_id: Identifier shared by the request's events.
        session_id: The client's session identifier, if any.
        model: The model the client asked for.
        mode: The shield's mode.
        policy: The active policy's name.
        sink: Where events go.
    """

    request_id: str
    session_id: str | None
    model: str
    mode: Mode
    policy: str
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
                policy=self.policy,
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


def _tool_call(call: object) -> tuple[ToolCallInfo, str]:
    function = call.get("function") if isinstance(call, Mapping) else None
    name = function.get("name") if isinstance(function, Mapping) else None
    arguments = function.get("arguments") if isinstance(function, Mapping) else None
    if not isinstance(name, str) or not isinstance(arguments, str):
        msg = "the upstream returned a tool call without a function name and arguments"
        raise UpstreamError(502, msg, code="upstream_bad_response")
    return ToolCallInfo(name=name, arguments_sha256=sha256_hex(arguments)), arguments


def observe_response(body: object) -> list[ResponseChoice]:
    """Describe every choice of an upstream chat completion.

    The shield fails closed: a 2xx answer it cannot parse is not passed on,
    because later milestones must inspect every response they return.

    Args:
        body: The upstream's decoded JSON body.

    Returns:
        One :class:`ResponseChoice` per choice.

    Raises:
        UpstreamError: If the body is not a chat completion.
    """
    choices = body.get("choices") if isinstance(body, Mapping) else None
    if not isinstance(choices, list) or not choices:
        msg = "the upstream returned a 2xx response that is not a chat completion"
        raise UpstreamError(502, msg, code="upstream_bad_response")
    observed: list[ResponseChoice] = []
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
        parsed = [_tool_call(call) for call in calls]
        seen = Observed(message_info(content, None), tuple(info for info, _ in parsed))
        observed.append(ResponseChoice(seen, content.content, tuple(a for _, a in parsed)))
    return observed


def _forward_body(
    request: ChatCompletionRequest,
    messages: list[Message],
    sanitized: set[int],
    spotlight: Spotlight,
) -> dict[str, Any]:
    body = request.model_dump(exclude_none=True)
    raw = strip_shield_fields(request.messages)
    body["messages"] = rewrite_messages(raw, messages, sanitized, spotlight)
    return body


class ChatHandler:
    """Run the request flow for chat completions.

    Args:
        settings: The proxy settings.
        upstream: Client for the upstream model server.
        sink: Where telemetry events go.
        pipeline: The inspection pipeline.
    """

    def __init__(
        self,
        settings: ShieldSettings,
        upstream: UpstreamClient,
        sink: EventSink,
        pipeline: Pipeline,
    ) -> None:
        """Store the collaborators."""
        self._settings = settings
        self._upstream = upstream
        self._sink = sink
        self._pipeline = pipeline

    async def handle(
        self, raw_body: bytes, session_id: str | None, request_id: str
    ) -> JSONResponse:
        """Validate, inspect, log, forward, inspect the answer, log.

        Args:
            raw_body: The HTTP request body.
            session_id: The client's session identifier, if it sent one.
            request_id: Identifier shared by every event of this request.

        Returns:
            The upstream's response (or its error response) unchanged, except
            in ``enforce`` mode: a blocked request gets the shield's own
            completion and blocked answer choices are replaced. The
            ``x-shield-action`` header says ``sanitize`` when untrusted
            content was replaced before forwarding.

        Raises:
            ProxyError: If the request is invalid or the upstream fails.
        """
        start = time.perf_counter()
        request = parse_chat_request(raw_body, self._settings.max_messages)
        messages = infer_messages(request.messages)
        ctx = RequestContext(
            request_id,
            session_id,
            request.model,
            self._settings.mode,
            self._pipeline.policy.name,
            self._sink,
        )
        decisions = self._pipeline.inspect_request(messages)
        inspect_ms = _elapsed_ms(start)
        for index, (message, decision) in enumerate(zip(messages, decisions, strict=True)):
            ctx.emit(decision, Stage.REQUEST, inspect_ms, Observed(message_info(message, index)))
        if self._enforces(most_severe(decisions), Action.BLOCK):
            body = blocked_completion(request_id, request.model, created=int(time.time()))
            return _respond(body, 200, request_id, Action.BLOCK)
        sanitized = {i for i, d in enumerate(decisions) if self._enforces(d, Action.SANITIZE)}
        spotlight = Spotlight.fresh(self._settings.spotlight)
        forward = _forward_body(request, messages, sanitized, spotlight)
        upstream = await self._upstream.chat_completions(forward)
        passed = Action.SANITIZE if sanitized else Action.ALLOW
        if not httpx2.codes.is_success(upstream.status_code):
            return _respond(upstream.body, upstream.status_code, request_id, passed)
        choices = observe_response(upstream.body)
        answers = [self._pipeline.inspect_response(c.content, c.arguments) for c in choices]
        added_ms = max(_elapsed_ms(start) - upstream.elapsed_ms, 0.0)
        for choice, decision in zip(choices, answers, strict=True):
            ctx.emit(decision, Stage.RESPONSE, added_ms, choice.seen)
        blocked = {i for i, d in enumerate(answers) if self._enforces(d, Action.BLOCK)}
        if blocked:
            body = withhold_choices(upstream.body, blocked, request_id)
            return _respond(body, upstream.status_code, request_id, Action.BLOCK)
        return _respond(upstream.body, upstream.status_code, request_id, passed)

    def _enforces(self, decision: Decision, action: Action) -> bool:
        return self._settings.mode is Mode.ENFORCE and decision.action is action


def _respond(body: object, status_code: int, request_id: str, action: Action) -> JSONResponse:
    return JSONResponse(
        body,
        status_code=status_code,
        headers={REQUEST_ID_HEADER: request_id, ACTION_HEADER: action.value},
    )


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

    Raises:
        PolicyError: If the configured policy cannot be loaded.
        SignatureError: If the configured signatures cannot be loaded.
        ClassifierError: If the configured classifier bundle cannot be loaded.
    """
    pipeline = Pipeline.builtin(settings.policy, settings.signatures_dir, settings.classifier_dir)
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
    chat = ChatHandler(settings, upstream, sink, pipeline)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "shield started",
            extra={
                "upstream": settings.upstream_base_url,
                "mode": settings.mode,
                "policy": pipeline.policy.name,
                "classifier": pipeline.has_classifier,
                "spotlight": settings.spotlight,
            },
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
    "ACTION_HEADER",
    "REQUEST_ID_HEADER",
    "SESSION_ID_HEADER",
    "ChatHandler",
    "Observed",
    "RequestContext",
    "ResponseChoice",
    "create_app",
    "create_app_from_env",
    "message_info",
    "observe_response",
]
