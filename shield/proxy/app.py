"""FastAPI application: the OpenAI-compatible InjectionShield proxy.

Endpoints:

* ``POST /v1/chat/completions``: validate, infer provenance, inspect every
  message, log, sanitize and spotlight untrusted content, forward to the
  upstream, inspect the answer, log, return it.
* ``GET /v1/models``: pass the upstream's model list through.

Inspection is the :class:`~shield.core.pipeline.Pipeline` (signatures,
classifier, tool-call policy, output guard and policy). In ``monitor`` mode
every decision is logged and traffic passes unchanged; in ``enforce`` mode a
blocked request is answered by the shield without calling the model, flagged
untrusted content is sanitized, a blocked answer is replaced, the output
guard's edits are applied, and tool calls that need the user's confirmation
are paused until the client replays the request with the confirmation token
(:mod:`shield.proxy.enforcement`, :mod:`shield.proxy.rewrite`,
:mod:`shield.proxy.confirmation`). Spotlighting, when configured, applies in
both modes. ``docs/architecture.md`` shows the flow.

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
from fastapi.responses import JSONResponse, Response, StreamingResponse

from shield import __version__
from shield.config import Mode, ShieldSettings
from shield.core import Action, Decision, Label, Layer, Message, Role, Verdict
from shield.core.aggregator import most_severe
from shield.core.pipeline import Conversation, Pipeline, ResponseReview
from shield.layers.spotlight import Spotlight
from shield.layers.taint import TaintStore
from shield.layers.tool_policy import ToolCall
from shield.proxy.confirmation import MAX_TOKEN_LENGTH, ConfirmationStore
from shield.proxy.enforcement import (
    CONFIRM_HEADER,
    CONFIRMATION_FIELD,
    FINISH_REASON,
    RESPONSE_BLOCKED,
    blocked_completion,
    confirmation_request,
    edit_choices,
    sanitized_message,
)
from shield.proxy.errors import InvalidRequestError, ProxyError, UpstreamError
from shield.proxy.provenance import infer_messages, message_text, strip_shield_fields
from shield.proxy.rewrite import rewrite_messages
from shield.proxy.schemas import ChatCompletionRequest, parse_chat_request
from shield.proxy.streaming import (
    DONE_EVENT,
    ChoiceState,
    StreamAssembler,
    TextGate,
    completion_events,
    iter_sse_data,
    parse_chunk,
    sse_event,
)
from shield.proxy.upstream import UpstreamClient, UpstreamResponse, UpstreamStream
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
CONFIRMATION_HEADER = "x-shield-confirmation"
MAX_SESSION_ID_LENGTH = 128
CONFIRMED_REASON = "CONFIRMED tool calls released after the user confirmed them"
_SEVERITY = {Action.ALLOW: 0, Action.SANITIZE: 1, Action.REQUIRE_CONFIRMATION: 2, Action.BLOCK: 3}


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
        message: Its content-free description for telemetry.
        content: The assistant's text.
        calls: Its tool calls.
    """

    message: MessageInfo
    content: str
    calls: tuple[ToolCall, ...]

    def observed(self, review: ResponseReview | None = None) -> Observed:
        """Describe the choice for telemetry, with the tool-call policy's view."""
        if review is None:
            infos = tuple(
                ToolCallInfo(name=c.name, arguments_sha256=sha256_hex(c.arguments))
                for c in self.calls
            )
        else:
            infos = tuple(
                ToolCallInfo(
                    name=call.name,
                    arguments_sha256=sha256_hex(call.arguments),
                    sink=report.sink,
                    tainted_args=report.tainted_args,
                    risk=report.risk.value,
                )
                for call, report in zip(self.calls, review.tool_calls, strict=True)
            )
        return Observed(self.message, infos)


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


def _tool_call(call: object) -> ToolCall:
    function = call.get("function") if isinstance(call, Mapping) else None
    name = function.get("name") if isinstance(function, Mapping) else None
    arguments = function.get("arguments") if isinstance(function, Mapping) else None
    if not isinstance(name, str) or not isinstance(arguments, str):
        msg = "the upstream returned a tool call without a function name and arguments"
        raise UpstreamError(502, msg, code="upstream_bad_response")
    return ToolCall(name, arguments)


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
        parsed = tuple(_tool_call(call) for call in calls)
        observed.append(ResponseChoice(message_info(content, None), content.content, parsed))
    return observed


def _forward_body(
    request: ChatCompletionRequest,
    messages: list[Message],
    sanitized: Mapping[int, str | None],
    spotlight: Spotlight,
) -> dict[str, Any]:
    body = request.model_dump(exclude_none=True)
    raw = strip_shield_fields(request.messages)
    whole = {i for i, text in sanitized.items() if text is None}
    redacted = {i: text for i, text in sanitized.items() if text is not None}
    body["messages"] = rewrite_messages(raw, messages, whole, spotlight, redacted)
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
        """Store the collaborators and start empty taint and confirmation stores."""
        self._settings = settings
        self._upstream = upstream
        self._sink = sink
        self._pipeline = pipeline
        self._taint = TaintStore()
        self._confirmations = ConfirmationStore(settings.confirmation_ttl_s)

    async def handle(self, raw_body: bytes, headers: ShieldHeaders, request_id: str) -> Response:
        """Validate, inspect, log, forward, inspect the answer, log.

        Args:
            raw_body: The HTTP request body.
            headers: The shield's request headers (session, confirmation).
            request_id: Identifier shared by every event of this request.

        Returns:
            The upstream's response (or its error response) unchanged, except
            in ``enforce`` mode: a blocked request gets the shield's own
            completion, blocked answer choices are replaced, the output
            guard's edits are applied and tool calls that need confirmation
            are paused. ``x-shield-action`` names the most severe action.

        Raises:
            ProxyError: If the request is invalid, a confirmation token is
                not valid, or the upstream fails.
        """
        start = time.perf_counter()
        request = parse_chat_request(raw_body, self._settings.max_messages)
        messages = infer_messages(request.messages)
        ctx = RequestContext(
            request_id,
            headers.session_id,
            request.model,
            self._settings.mode,
            self._pipeline.policy.name,
            self._sink,
        )
        screened = self._pipeline.review_request(messages)
        decisions = [review.decision for review in screened]
        inspect_ms = _elapsed_ms(start)
        for index, (message, decision) in enumerate(zip(messages, decisions, strict=True)):
            ctx.emit(decision, Stage.REQUEST, inspect_ms, Observed(message_info(message, index)))
        if self._enforces(most_severe(decisions), Action.BLOCK):
            body = blocked_completion(request_id, request.model, created=int(time.time()))
            return _answer(body, request, request_id, Action.BLOCK)
        if headers.confirm_token is not None:
            released = self._release(headers.confirm_token, ctx, start)
            return _answer(released, request, request_id, Action.ALLOW)
        sanitized = {
            i: review.redacted
            for i, review in enumerate(screened)
            if self._enforces(review.decision, Action.SANITIZE)
        }
        spotlight = Spotlight.fresh(self._settings.spotlight)
        forward = _forward_body(request, messages, sanitized, spotlight)
        passed = Action.SANITIZE if sanitized else Action.ALLOW
        if request.stream:
            conversation = self._conversation(messages, headers.session_id)
            return await self._stream(forward, conversation, ctx, passed)
        upstream = await self._upstream.chat_completions(forward)
        if not httpx2.codes.is_success(upstream.status_code):
            return _respond(upstream.body, upstream.status_code, request_id, passed)
        conversation = self._conversation(messages, headers.session_id)
        choices = observe_response(upstream.body)
        reviews = [
            self._pipeline.review_response(c.content, c.calls, conversation) for c in choices
        ]
        added_ms = max(_elapsed_ms(start) - upstream.elapsed_ms, 0.0)
        for choice, review in zip(choices, reviews, strict=True):
            ctx.emit(review.decision, Stage.RESPONSE, added_ms, choice.observed(review))
        if self._settings.mode is not Mode.ENFORCE:
            return _respond(upstream.body, upstream.status_code, request_id, passed)
        return self._enforce_response(upstream.body, choices, reviews, ctx, passed)

    def _conversation(self, messages: list[Message], session_id: str | None) -> Conversation:
        conversation = Conversation.of(messages, self._pipeline.registry)
        if session_id is None:
            return conversation
        return conversation.with_taint(self._taint.remember(session_id, conversation.taint))

    def _enforce_response(
        self,
        body: Mapping[str, Any],
        choices: list[ResponseChoice],
        reviews: list[ResponseReview],
        ctx: RequestContext,
        passed: Action,
    ) -> JSONResponse:
        edits: dict[int, dict[str, Any]] = {}
        paused: list[int] = []
        for position, review in enumerate(reviews):
            action = review.decision.action
            if action is Action.BLOCK:
                notice = RESPONSE_BLOCKED.format(request_id=ctx.request_id)
                edits[position] = {
                    "message": {"role": "assistant", "content": notice},
                    "finish_reason": FINISH_REASON,
                }
                continue
            if review.text != choices[position].content:
                message = body["choices"][position]["message"]
                edits[position] = {"message": sanitized_message(message, review.text)}
            if action is Action.REQUIRE_CONFIRMATION:
                paused.append(position)
        release = edit_choices(body, edits)
        worst = max([passed, *(r.decision.action for r in reviews)], key=_SEVERITY.__getitem__)
        if not paused:
            return _respond(release, 200, ctx.request_id, worst)
        return self._pause(release, paused, reviews, ctx)

    def _pause(
        self,
        release: dict[str, Any],
        paused: list[int],
        reviews: list[ResponseReview],
        ctx: RequestContext,
    ) -> JSONResponse:
        edit, details = self._hold(release, paused, reviews, ctx)
        body = edit_choices(release, dict.fromkeys(paused, edit))
        body[CONFIRMATION_FIELD] = details
        response = _respond(body, 200, ctx.request_id, Action.REQUIRE_CONFIRMATION)
        response.headers[CONFIRMATION_HEADER] = details["token"]
        return response

    def _hold(
        self,
        release: dict[str, Any],
        paused: list[int],
        reviews: Mapping[int, ResponseReview] | list[ResponseReview],
        ctx: RequestContext,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Store ``release`` and build the confirmation request for it."""
        verdicts = tuple(v for p in paused for v in reviews[p].decision.verdicts)
        token = self._confirmations.create(release, verdicts, ctx.session_id)
        calls = [
            {"name": call["function"]["name"], "arguments": call["function"]["arguments"]}
            for p in paused
            for call in release["choices"][p]["message"].get("tool_calls") or []
        ]
        reasons = [
            reason.split(" ", 1)[1]
            for p in paused
            for finding_verdict in reviews[p].decision.verdicts
            if finding_verdict.layer in {Layer.TOOL_POLICY, Layer.OUTPUT_GUARD}
            for reason in finding_verdict.reasons
        ]
        return confirmation_request(
            ctx.request_id, token, calls, reasons, self._confirmations.ttl_s
        )

    def _release(self, token: str, ctx: RequestContext, start: float) -> Mapping[str, Any]:
        pending = self._confirmations.take(token, ctx.session_id)
        if pending is None:
            msg = "the confirmation token is unknown, expired, already used or from another session"
            raise InvalidRequestError(400, msg, code="invalid_confirmation", param=CONFIRM_HEADER)
        confirmed = Verdict(
            score=0.0, label=Label.BENIGN, reasons=(CONFIRMED_REASON,), layer=Layer.TOOL_POLICY
        )
        decision = Decision(action=Action.ALLOW, verdicts=(*pending.verdicts, confirmed))
        for choice in observe_response(pending.body):
            ctx.emit(decision, Stage.RESPONSE, _elapsed_ms(start), choice.observed())
        return pending.body

    async def _stream(
        self,
        forward: dict[str, Any],
        conversation: Conversation,
        ctx: RequestContext,
        passed: Action,
    ) -> Response:
        opened = await self._upstream.open_stream(forward)
        if isinstance(opened, UpstreamResponse):
            return _respond(opened.body, opened.status_code, ctx.request_id, passed)
        relay = (
            self._enforce_stream(opened, conversation, ctx)
            if self._settings.mode is Mode.ENFORCE
            else self._monitor_stream(opened, conversation, ctx)
        )
        return _stream_response(relay, ctx.request_id, passed)

    async def _monitor_stream(
        self, stream: UpstreamStream, conversation: Conversation, ctx: RequestContext
    ) -> AsyncIterator[bytes]:
        """Pass chunks through as they arrive; inspect and log at the end."""
        assembler = StreamAssembler()
        try:
            async for payload in iter_sse_data(stream.lines()):
                assembler.feed(parse_chunk(payload))
                yield b"data: " + payload.encode() + b"\n\n"
        except UpstreamError as exc:
            yield _stream_error(exc)
            return
        finally:
            await stream.aclose()
        yield DONE_EVENT
        for state in assembler.choices.values():
            start = time.perf_counter()
            choice, review = self._review_state(state, conversation)
            ctx.emit(review.decision, Stage.RESPONSE, _elapsed_ms(start), choice.observed(review))

    async def _enforce_stream(
        self, stream: UpstreamStream, conversation: Conversation, ctx: RequestContext
    ) -> AsyncIterator[bytes]:
        """Release guarded text at safe boundaries and judge tool calls at the end."""
        assembler = StreamAssembler()
        relayed: dict[int, _Relayed] = {}
        try:
            async for payload in iter_sse_data(stream.lines()):
                chunk = parse_chunk(payload)
                touched = assembler.feed(chunk)
                if not touched and chunk.get("usage") is not None:
                    yield sse_event(chunk)
                for state in touched:
                    entry = relayed.setdefault(state.index, _Relayed(self._gate(conversation)))
                    for event in self._advance(state, entry, assembler, conversation, ctx):
                        yield event
        except UpstreamError as exc:
            yield _stream_error(exc)
            return
        finally:
            await stream.aclose()
        for state in assembler.choices.values():
            entry = relayed.setdefault(state.index, _Relayed(self._gate(conversation)))
            if not entry.done:
                entry.done = True
                for event in self._finish(state, entry.gate, assembler, conversation, ctx):
                    yield event
        yield DONE_EVENT

    def _advance(
        self,
        state: ChoiceState,
        entry: _Relayed,
        assembler: StreamAssembler,
        conversation: Conversation,
        ctx: RequestContext,
    ) -> list[bytes]:
        """Release what a choice's latest chunk made safe; close it if it finished."""
        if entry.done:
            return []
        text = state.text
        released = entry.gate.push(text[entry.seen :])
        entry.seen = len(text)
        events = (
            [sse_event(assembler.chunk(state.index, {"content": released}))] if released else []
        )
        if state.finish_reason is not None:
            entry.done = True
            events += self._finish(state, entry.gate, assembler, conversation, ctx)
        return events

    def _gate(self, conversation: Conversation) -> TextGate:
        return TextGate(lambda text: self._pipeline.guard_text(text, conversation))

    def _review_state(
        self, state: ChoiceState, conversation: Conversation
    ) -> tuple[ResponseChoice, ResponseReview]:
        choice = observe_response({"choices": [{"message": state.message()}]})[0]
        return choice, self._pipeline.review_response(choice.content, choice.calls, conversation)

    def _finish(
        self,
        state: ChoiceState,
        gate: TextGate,
        assembler: StreamAssembler,
        conversation: Conversation,
        ctx: RequestContext,
    ) -> list[bytes]:
        """Judge a finished choice and return its closing events."""
        start = time.perf_counter()
        rest = gate.flush()
        choice, review = self._review_state(state, conversation)
        ctx.emit(review.decision, Stage.RESPONSE, _elapsed_ms(start), choice.observed(review))
        action = review.decision.action
        index = state.index
        if gate.blocked or action is Action.BLOCK:
            notice = RESPONSE_BLOCKED.format(request_id=ctx.request_id)
            text = f"\n\n{notice}" if gate.released else notice
            return [sse_event(assembler.chunk(index, {"content": text}, FINISH_REASON))]
        events = [sse_event(assembler.chunk(index, {"content": rest}))] if rest else []
        message = {**state.message(), "content": review.text}
        if action is Action.REQUIRE_CONFIRMATION:
            release = {
                **assembler.meta,
                "object": "chat.completion",
                "choices": [{"index": 0, "message": message, "finish_reason": state.finish_reason}],
            }
            edit, details = self._hold(release, [0], [review], ctx)
            closing = assembler.chunk(
                index, {"content": f"\n\n{edit['message']['content']}"}, "stop"
            )
            closing[CONFIRMATION_FIELD] = details
            return [*events, sse_event(closing)]
        calls = message.get("tool_calls") or []
        if calls:
            delta = {"tool_calls": [{**call, "index": i} for i, call in enumerate(calls)]}
            events.append(sse_event(assembler.chunk(index, delta)))
        events.append(sse_event(assembler.chunk(index, {}, state.finish_reason or "stop")))
        return events

    def _enforces(self, decision: Decision, action: Action) -> bool:
        return self._settings.mode is Mode.ENFORCE and decision.action is action


@dataclass
class _Relayed:
    """Streaming progress of one choice: its gate, text seen, and whether it closed."""

    gate: TextGate
    seen: int = 0
    done: bool = False


def _answer(
    body: Mapping[str, Any], request: ChatCompletionRequest, request_id: str, action: Action
) -> Response:
    """Send a completion the shield wrote itself, streamed if the client asked."""
    if request.stream:
        return _stream_response(completion_events(body), request_id, action)
    return _respond(body, 200, request_id, action)


def _stream_response(
    events: AsyncIterator[bytes] | list[bytes], request_id: str, action: Action
) -> StreamingResponse:
    return StreamingResponse(
        events,
        media_type="text/event-stream",
        headers={REQUEST_ID_HEADER: request_id, ACTION_HEADER: action.value},
    )


def _stream_error(exc: UpstreamError) -> bytes:
    logger.warning("upstream stream failed", extra={"code": exc.code})
    return sse_event(
        {"error": {"message": exc.message, "type": "upstream_error", "code": exc.code}}
    )


def _respond(body: object, status_code: int, request_id: str, action: Action) -> JSONResponse:
    return JSONResponse(
        body,
        status_code=status_code,
        headers={REQUEST_ID_HEADER: request_id, ACTION_HEADER: action.value},
    )


@dataclass(frozen=True, slots=True)
class ShieldHeaders:
    """The shield's own request headers.

    Attributes:
        session_id: ``x-shield-session-id``, if sent.
        confirm_token: ``x-shield-confirm``, if sent.
    """

    session_id: str | None = None
    confirm_token: str | None = None

    @classmethod
    def read(cls, request: Request) -> ShieldHeaders:
        """Read and bound the headers of ``request``.

        Raises:
            InvalidRequestError: If a header is too long.
        """
        session_id = request.headers.get(SESSION_ID_HEADER)
        if session_id is not None and len(session_id) > MAX_SESSION_ID_LENGTH:
            msg = f"{SESSION_ID_HEADER} must be at most {MAX_SESSION_ID_LENGTH} characters"
            raise InvalidRequestError(400, msg, code="invalid_session_id")
        token = request.headers.get(CONFIRM_HEADER)
        if token is not None and len(token) > MAX_TOKEN_LENGTH:
            msg = f"{CONFIRM_HEADER} must be at most {MAX_TOKEN_LENGTH} characters"
            raise InvalidRequestError(400, msg, code="invalid_confirmation")
        return cls(session_id, token)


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
    pipeline = Pipeline.builtin(
        settings.policy, settings.signatures_dir, settings.classifier_dir, settings.tool_registry
    )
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
                "tool_registry": pipeline.registry.name,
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
    async def chat_completions(request: Request) -> Response:
        request_id = f"req-{uuid.uuid4().hex}"
        body = await _read_bounded_body(request, settings.max_request_bytes)
        return await chat.handle(body, ShieldHeaders.read(request), request_id)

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
    "CONFIRMATION_HEADER",
    "REQUEST_ID_HEADER",
    "SESSION_ID_HEADER",
    "ChatHandler",
    "Observed",
    "RequestContext",
    "ResponseChoice",
    "ShieldHeaders",
    "create_app",
    "create_app_from_env",
    "message_info",
    "observe_response",
]
