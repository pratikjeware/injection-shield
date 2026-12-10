r"""Server-sent-event streaming with the output guard in the loop.

OpenAI-compatible clients that send ``stream: true`` get the answer as a
series of ``chat.completion.chunk`` events. The shield cannot judge text it
has not seen, so in ``enforce`` mode it does not pass chunks straight
through:

* **Text** is buffered per choice until a *safe boundary*: the end of a
  line or a sentence, with no markdown image, link or HTML tag left open.
  The buffered segment then goes through the output guard, and the
  guarded text is sent. A data-carrying image can therefore never be cut
  in two so that neither half looks like an image, and a card number,
  which contains spaces but no sentence end, is never split either.
* **Tool calls** are buffered until the choice finishes, then judged as a
  whole by the tool-call policy, exactly like a non-streamed answer.
* If anything blocks (a prompt leak in the text so far, or a blocked tool
  call), the stream for that choice ends with the shield's notice and
  ``finish_reason: "content_filter"``. A call that needs confirmation ends
  with the confirmation request, and the last chunk carries the
  ``shield_confirmation`` object.

In ``monitor`` mode chunks pass through unchanged as they arrive, and the
assembled answer is inspected and logged when the stream ends. ADR 0017
records the design, including its limit: the ``x-shield-action`` header is
sent before the answer exists, so for streams it reports the request
inspection only; the answer's decision is in the event log and in the
stream itself.

Example:
    >>> safe_boundary("See the chart. ![x](https://a.example/p.png")
    15
    >>> safe_boundary("Done.\nNext")
    6
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import regex as re

from shield.core import Action
from shield.layers.output_guard import GuardResult
from shield.proxy.errors import UpstreamError

DONE_EVENT = b"data: [DONE]\n\n"
CHUNK_OBJECT = "chat.completion.chunk"

MAX_PENDING_CHARS = 16_000
"""Text held back while waiting for a safe boundary; beyond it, it is guarded and sent anyway."""

MAX_STREAM_CHARS = 2_000_000
"""Most text the shield assembles from one streamed answer before it gives up."""

_BOUNDARY = re.compile(r"\n|[.!?;:](?=\s)\s*")
_OPEN_IMAGE_OR_LINK = re.compile(r"!?\[[^\]\n]*(?:\]\([^)\n]*)?$|!?\[[^\]\n]*\]$")
_OPEN_TAG = re.compile(r"<[a-zA-Z][^>\n]*$")
_OPEN_REFERENCE = re.compile(r"(?m)^\s{0,3}\[[^\]\n]*\]:[^\n]*$")


def sse_event(data: Mapping[str, Any]) -> bytes:
    r"""Encode one server-sent event.

    Example:
        >>> sse_event({"a": 1})
        b'data: {"a":1}\n\n'
    """
    return b"data: " + json.dumps(data, separators=(",", ":")).encode() + b"\n\n"


async def iter_sse_data(lines: AsyncIterator[str]) -> AsyncIterator[str]:
    """Yield the ``data`` payloads of a server-sent-event stream.

    Comments, other fields and blank lines are skipped; the stream ends at
    ``data: [DONE]`` or when ``lines`` runs out. Multi-line ``data`` fields
    are joined with newlines, as the SSE format specifies.
    """
    parts: list[str] = []
    async for line in lines:
        if line.startswith("data:"):
            parts.append(line[5:].removeprefix(" "))
            continue
        if line or not parts:
            continue
        payload, parts = "\n".join(parts), []
        if payload == "[DONE]":
            return
        yield payload
    if parts and "\n".join(parts) != "[DONE]":
        yield "\n".join(parts)


def parse_chunk(payload: str) -> dict[str, Any]:
    """Decode one chunk, failing closed on anything that is not a JSON object.

    Raises:
        UpstreamError: If the payload is not a JSON object.
    """
    try:
        chunk = json.loads(payload)
    except json.JSONDecodeError as exc:
        msg = "the upstream sent a server-sent event that is not JSON"
        raise UpstreamError(502, msg, code="upstream_bad_response") from exc
    if not isinstance(chunk, dict):
        msg = "the upstream sent a server-sent event that is not a JSON object"
        raise UpstreamError(502, msg, code="upstream_bad_response")
    return chunk


def safe_boundary(text: str) -> int:
    """Return how much of ``text`` can be guarded and sent now.

    The answer is the end of the last line or sentence after which no
    markdown image, link, reference definition or HTML tag is still open;
    ``0`` if there is none yet.
    """
    for match in reversed(list(_BOUNDARY.finditer(text))):
        prefix = text[: match.end()]
        if not _is_open(prefix):
            return match.end()
    return 0


def _is_open(prefix: str) -> bool:
    tail = prefix.rstrip()
    last_line = tail.rsplit("\n", 1)[-1]
    if _OPEN_IMAGE_OR_LINK.search(last_line) or _OPEN_TAG.search(last_line):
        return True
    # A reference definition ends at the end of its line; a prefix that
    # stops inside one (no newline yet) is open.
    return bool(_OPEN_REFERENCE.search(last_line)) and not prefix.endswith("\n")


@dataclass
class ChoiceState:
    """What one streamed choice has said so far.

    Attributes:
        index: The choice's index.
        role: The role from the first delta.
        parts: The text deltas, in order.
        tool_calls: Tool-call fragments merged by their index.
        finish_reason: The upstream's finish reason, once sent.
    """

    index: int
    role: str = "assistant"
    parts: list[str] = field(default_factory=list)
    tool_calls: dict[int, dict[str, Any]] = field(default_factory=dict)
    finish_reason: str | None = None

    @property
    def text(self) -> str:
        """The text so far."""
        return "".join(self.parts)

    def message(self) -> dict[str, Any]:
        """The choice as a non-streamed assistant message."""
        message: dict[str, Any] = {"role": self.role, "content": self.text}
        if self.tool_calls:
            message["tool_calls"] = [self.tool_calls[i] for i in sorted(self.tool_calls)]
        return message


class StreamAssembler:
    """Rebuild a complete chat completion from its chunks.

    Example:
        >>> a = StreamAssembler()
        >>> _ = a.feed({"id": "c", "choices": [{"index": 0, "delta": {"content": "Hi"}}]})
        >>> a.completion()["choices"][0]["message"]["content"]
        'Hi'
    """

    def __init__(self) -> None:
        """Start with no chunks."""
        self.meta: dict[str, Any] = {}
        self.choices: dict[int, ChoiceState] = {}
        self.usage: Any = None
        self._chars = 0

    def feed(self, chunk: Mapping[str, Any]) -> list[ChoiceState]:
        """Merge one chunk and return the choices it touched.

        Raises:
            UpstreamError: If the chunk is malformed or the answer grows past
                :data:`MAX_STREAM_CHARS`.
        """
        for key in ("id", "created", "model", "system_fingerprint"):
            if key in chunk and key not in self.meta:
                self.meta[key] = chunk[key]
        if chunk.get("usage") is not None:
            self.usage = chunk["usage"]
        raw_choices = chunk.get("choices") or []
        if not isinstance(raw_choices, list):
            raise _bad("choices that is not a list")
        return [self._merge(raw) for raw in raw_choices]

    def _merge(self, raw: object) -> ChoiceState:
        if not isinstance(raw, Mapping) or not isinstance(raw.get("index", 0), int):
            raise _bad("a choice that is not an object with an integer index")
        index = raw.get("index", 0)
        state = self.choices.setdefault(index, ChoiceState(index))
        delta = raw.get("delta")
        delta = {} if delta is None else delta
        if not isinstance(delta, Mapping):
            raise _bad("a delta that is not an object")
        if isinstance(delta.get("role"), str):
            state.role = delta["role"]
        content = delta.get("content")
        if isinstance(content, str) and content:
            self._grow(len(content))
            state.parts.append(content)
        for call in delta.get("tool_calls") or []:
            self._merge_call(state, call)
        if raw.get("finish_reason") is not None:
            state.finish_reason = str(raw["finish_reason"])
        return state

    def _merge_call(self, state: ChoiceState, call: object) -> None:
        if not isinstance(call, Mapping):
            raise _bad("a tool call that is not an object")
        position = call.get("index", len(state.tool_calls))
        if not isinstance(position, int):
            raise _bad("a tool call without an integer index")
        merged = state.tool_calls.setdefault(
            position, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}}
        )
        if isinstance(call.get("id"), str):
            merged["id"] = call["id"]
        function = call.get("function") or {}
        if not isinstance(function, Mapping):
            raise _bad("a tool call whose function is not an object")
        for key in ("name", "arguments"):
            piece = function.get(key)
            if isinstance(piece, str):
                self._grow(len(piece))
                merged["function"][key] += piece

    def _grow(self, chars: int) -> None:
        self._chars += chars
        if self._chars > MAX_STREAM_CHARS:
            raise _bad(f"an answer longer than {MAX_STREAM_CHARS} characters")

    def completion(self) -> dict[str, Any]:
        """The answer so far as a non-streamed chat completion."""
        body: dict[str, Any] = {**self.meta, "object": "chat.completion"}
        body["choices"] = [
            {
                "index": state.index,
                "message": state.message(),
                "finish_reason": state.finish_reason or "stop",
            }
            for state in (self.choices[i] for i in sorted(self.choices))
        ]
        if self.usage is not None:
            body["usage"] = self.usage
        return body

    def chunk(
        self, index: int, delta: Mapping[str, Any], finish: str | None = None
    ) -> dict[str, Any]:
        """Build a chunk for one choice, with the stream's id, model and time."""
        return {
            **self.meta,
            "object": CHUNK_OBJECT,
            "choices": [{"index": index, "delta": dict(delta), "finish_reason": finish}],
        }


def _bad(what: str) -> UpstreamError:
    return UpstreamError(502, f"the upstream streamed {what}", code="upstream_bad_response")


@dataclass
class TextGate:
    """Hold one choice's text until a safe boundary, then guard it.

    Args:
        guard: Runs the output guard on a text.
    """

    guard: Callable[[str], GuardResult]
    pending: str = ""
    released: str = ""
    blocked: bool = False

    def push(self, delta: str) -> str:
        """Add a text delta; return the guarded text that can be sent now."""
        self.pending += delta
        cut = safe_boundary(self.pending)
        if cut == 0 and len(self.pending) > MAX_PENDING_CHARS:
            cut = len(self.pending)
        return self._release(cut)

    def flush(self) -> str:
        """Guard and return whatever is still held back."""
        return self._release(len(self.pending))

    def _release(self, cut: int) -> str:
        if cut == 0 or self.blocked:
            return ""
        segment, self.pending = self.pending[:cut], self.pending[cut:]
        # Blocking findings (a system-prompt leak) depend on everything said
        # so far; sanitizing edits only on the segment itself.
        so_far = self.guard(self.released + segment)
        if any(f.action is Action.BLOCK for f in so_far.findings):
            self.blocked = True
            return ""
        self.released += segment
        return self.guard(segment).text


def completion_events(body: Mapping[str, Any]) -> list[bytes]:
    r"""Encode a complete (non-streamed) completion as a chunk stream.

    Used when the shield itself answers a streaming request: a blocked
    request, or a confirmed tool call released from the store. Top-level
    shield fields (``shield_confirmation``) ride on the last chunk.

    Example:
        >>> body = {"id": "c", "choices": [{"index": 0, "finish_reason": "stop",
        ...         "message": {"role": "assistant", "content": "Hi"}}]}
        >>> [e[:30] for e in completion_events(body)][-1]
        b'data: [DONE]\n\n'
    """
    meta = {k: body[k] for k in ("id", "created", "model") if k in body}
    extra = {k: v for k, v in body.items() if k.startswith("shield_")}
    events: list[bytes] = []
    choices = body.get("choices") or []
    for position, choice in enumerate(choices):
        message = choice.get("message") or {}
        delta: dict[str, Any] = {"role": message.get("role", "assistant")}
        if message.get("content"):
            delta["content"] = message["content"]
        if message.get("tool_calls"):
            delta["tool_calls"] = [
                {**call, "index": i} for i, call in enumerate(message["tool_calls"])
            ]
        index = choice.get("index", position)
        events.append(sse_event(_chunk(meta, index, delta, None)))
        last = _chunk(meta, index, {}, choice.get("finish_reason") or "stop")
        if position == len(choices) - 1:
            last.update(extra)
        events.append(sse_event(last))
    events.append(DONE_EVENT)
    return events


def _chunk(
    meta: Mapping[str, Any], index: int, delta: Mapping[str, Any], finish: str | None
) -> dict[str, Any]:
    return {
        **meta,
        "object": CHUNK_OBJECT,
        "choices": [{"index": index, "delta": dict(delta), "finish_reason": finish}],
    }


__all__ = [
    "CHUNK_OBJECT",
    "DONE_EVENT",
    "MAX_PENDING_CHARS",
    "MAX_STREAM_CHARS",
    "ChoiceState",
    "StreamAssembler",
    "TextGate",
    "completion_events",
    "iter_sse_data",
    "parse_chunk",
    "safe_boundary",
    "sse_event",
]
