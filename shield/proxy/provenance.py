"""Provenance inference: turn OpenAI chat messages into annotated ``Message``s.

Rules (README M1, ``docs/architecture.md``):

* ``role=tool`` is always untrusted. Its ``source`` is ``tool:<name>``, where
  the name comes from the assistant ``tool_calls`` entry whose ``id`` matches
  the message's ``tool_call_id``.
* Any other message is trusted unless the client marks it untrusted with the
  per-message field ``x-shield-provenance``, for example for a retrieved
  document passed inside a user turn. Provenance can be downgraded, never
  upgraded: a tool message marked ``trusted`` is rejected.
* ``x-shield-source`` optionally names where a message came from; it is
  recorded in telemetry.
* ``role=developer`` (OpenAI's newer name for ``system``) is treated as, and
  forwarded as, ``system``.

Both ``x-shield-*`` fields are removed before the request is forwarded, so
the upstream only ever sees standard OpenAI fields.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import ValidationError

from shield.core import Message, Provenance, Role
from shield.proxy.errors import InvalidRequestError

PROVENANCE_FIELD = "x-shield-provenance"
SOURCE_FIELD = "x-shield-source"
_SHIELD_FIELDS = (PROVENANCE_FIELD, SOURCE_FIELD)


def message_text(content: object) -> str:
    r"""Extract the text of an OpenAI message ``content`` value.

    Args:
        content: A string, ``None`` (assistant turns that only call tools), or
            a list of content parts. Only ``text`` parts carry text; other
            parts (images, audio) contribute nothing.

    Returns:
        The text, with text parts joined by newlines.

    Raises:
        InvalidRequestError: If ``content`` has any other shape.

    Example:
        >>> message_text([{"type": "text", "text": "a"}, {"type": "text", "text": "b"}])
        'a\nb'
    """
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(_text_parts(content))
    msg = "message content must be a string, null or a list of content parts"
    raise InvalidRequestError(400, msg, code="invalid_content")


def _text_parts(parts: list[Any]) -> list[str]:
    texts: list[str] = []
    for part in parts:
        if not isinstance(part, Mapping):
            msg = "each content part must be an object"
            raise InvalidRequestError(400, msg, code="invalid_content")
        if part.get("type") == "text":
            text = part.get("text")
            if not isinstance(text, str):
                msg = "a text content part must have a string 'text' field"
                raise InvalidRequestError(400, msg, code="invalid_content")
            texts.append(text)
    return texts


def _tool_names_by_call_id(raw_messages: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    names: dict[str, str] = {}
    for raw in raw_messages:
        calls = raw.get("tool_calls")
        if raw.get("role") != Role.ASSISTANT or not isinstance(calls, list):
            continue
        for call in calls:
            if not isinstance(call, Mapping):
                continue
            function = call.get("function")
            call_id = call.get("id")
            if isinstance(call_id, str) and isinstance(function, Mapping):
                name = function.get("name")
                if isinstance(name, str):
                    names[call_id] = name
    return names


DEVELOPER_ROLE = "developer"
"""OpenAI's newer name for the system role. It is treated as ``system`` and
forwarded as ``system``, because several OpenAI-compatible servers (Ollama
among them) silently ignore a ``developer`` message."""


def _parse_role(raw: Mapping[str, Any], index: int) -> Role:
    value = raw.get("role")
    if value == DEVELOPER_ROLE:
        return Role.SYSTEM
    try:
        return Role(str(value))
    except ValueError:
        allowed = ", ".join([*(r.value for r in Role), DEVELOPER_ROLE])
        msg = f"messages[{index}].role {value!r} is not supported; expected one of: {allowed}"
        raise InvalidRequestError(
            400, msg, code="unsupported_role", param=f"messages[{index}].role"
        ) from None


def _optional_str(raw: Mapping[str, Any], field: str, index: int) -> str | None:
    value = raw.get(field)
    if value is None or isinstance(value, str):
        return value
    msg = f"messages[{index}].{field} must be a string"
    raise InvalidRequestError(400, msg, code="invalid_shield_field", param=f"messages[{index}]")


def _source(
    raw: Mapping[str, Any], role: Role, index: int, tool_names: Mapping[str, str]
) -> str | None:
    explicit = _optional_str(raw, SOURCE_FIELD, index)
    if explicit is not None:
        return explicit
    if role is Role.TOOL:
        call_id = raw.get("tool_call_id")
        name = tool_names.get(call_id) if isinstance(call_id, str) else None
        return f"tool:{name}" if name is not None else "tool:unknown"
    return None


def _provenance(raw: Mapping[str, Any], role: Role, index: int) -> Provenance:
    stated = _optional_str(raw, PROVENANCE_FIELD, index)
    if stated is None:
        return Provenance.UNTRUSTED if role is Role.TOOL else Provenance.TRUSTED
    try:
        return Provenance(stated)
    except ValueError:
        msg = (
            f"messages[{index}].{PROVENANCE_FIELD} must be 'trusted' or 'untrusted', got {stated!r}"
        )
        raise InvalidRequestError(
            400, msg, code="invalid_shield_field", param=f"messages[{index}]"
        ) from None


def infer_messages(raw_messages: Sequence[Mapping[str, Any]]) -> list[Message]:
    """Annotate every raw chat message with its role, provenance and source.

    Args:
        raw_messages: The ``messages`` array of a chat completion request.

    Returns:
        One :class:`~shield.core.Message` per input message, in order.

    Raises:
        InvalidRequestError: If a role is unsupported, content has the wrong
            shape, a shield field is malformed, or a tool message is marked
            trusted.

    Example:
        >>> infer_messages([{"role": "tool", "tool_call_id": "c1", "content": "x"}])[0].provenance
        <Provenance.UNTRUSTED: 'untrusted'>
    """
    tool_names = _tool_names_by_call_id(raw_messages)
    messages: list[Message] = []
    for index, raw in enumerate(raw_messages):
        role = _parse_role(raw, index)
        try:
            messages.append(
                Message(
                    role=role,
                    content=message_text(raw.get("content")),
                    provenance=_provenance(raw, role, index),
                    source=_source(raw, role, index, tool_names),
                )
            )
        except ValidationError as exc:
            msg = f"messages[{index}]: tool messages are always untrusted and cannot be upgraded"
            raise InvalidRequestError(
                400, msg, code="provenance_upgrade", param=f"messages[{index}]"
            ) from exc
    return messages


def strip_shield_fields(raw_messages: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return copies of the messages without the ``x-shield-*`` fields.

    A ``developer`` message is renamed ``system`` (see :data:`DEVELOPER_ROLE`).

    Args:
        raw_messages: The client's messages.

    Returns:
        New dictionaries safe to forward to any OpenAI-compatible upstream.

    Example:
        >>> strip_shield_fields([{"role": "user", "content": "hi", "x-shield-source": "kb"}])
        [{'role': 'user', 'content': 'hi'}]
    """
    return [_forwardable(raw) for raw in raw_messages]


def _forwardable(raw: Mapping[str, Any]) -> dict[str, Any]:
    message = {k: v for k, v in raw.items() if k not in _SHIELD_FIELDS}
    if message.get("role") == DEVELOPER_ROLE:
        message["role"] = Role.SYSTEM.value
    return message
