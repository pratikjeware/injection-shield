"""Request validation for the OpenAI-compatible endpoints.

Only the fields the shield needs are validated; every other Chat Completions
parameter (``temperature``, ``tools``, ``tool_choice``, ...) is passed through
untouched, so new OpenAI parameters keep working without a proxy change.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from shield.proxy.errors import InvalidRequestError


class ChatCompletionRequest(BaseModel):
    """The parts of a chat completion request the shield inspects.

    Attributes:
        model: The model name, forwarded unchanged.
        messages: The conversation, one JSON object per message.
        stream: Whether the client asked for server-sent events.
    """

    model_config = ConfigDict(extra="allow", frozen=True)

    model: str = Field(min_length=1)
    messages: list[dict[str, Any]] = Field(min_length=1)
    stream: bool | None = None


def parse_chat_request(raw: bytes, max_messages: int) -> ChatCompletionRequest:
    """Decode and validate a chat completion request body.

    Args:
        raw: The HTTP request body.
        max_messages: The most messages a request may contain.

    Returns:
        The validated request.

    Raises:
        InvalidRequestError: If the body is not JSON, misses required fields,
            has too many messages, or asks for streaming (not supported until
            the streaming output guard lands in M5).

    Example:
        >>> parse_chat_request(b'{"model": "m", "messages": [{"role": "user"}]}', 8).model
        'm'
    """
    try:
        data = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = "request body must be valid JSON"
        raise InvalidRequestError(400, msg, code="invalid_json") from exc
    try:
        request = ChatCompletionRequest.model_validate(data)
    except ValidationError as exc:
        first = exc.errors(include_input=False, include_url=False)[0]
        location = ".".join(str(part) for part in first["loc"]) or "body"
        msg = f"invalid request: {location}: {first['msg']}"
        raise InvalidRequestError(400, msg, code="invalid_request", param=location) from exc
    if len(request.messages) > max_messages:
        msg = f"too many messages: {len(request.messages)} > limit of {max_messages}"
        raise InvalidRequestError(400, msg, code="too_many_messages", param="messages")
    if request.stream:
        msg = (
            "streaming is not supported yet; send stream=false "
            "(streaming arrives with the output guard in milestone M5)"
        )
        raise InvalidRequestError(400, msg, code="streaming_not_supported", param="stream")
    return request
