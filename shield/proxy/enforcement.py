"""What clients receive when the shield blocks, in ``enforce`` mode.

A block is answered with an ordinary ``chat.completion`` (HTTP 200) whose
assistant message says the shield intervened and whose ``finish_reason`` is
``content_filter``, the value OpenAI uses for its own content filtering.
Agent frameworks handle that shape without crashing, so the agent can tell
the user what happened instead of failing with an HTTP error. The response
also carries ``x-shield-action: block``. The text deliberately names no
signature: the reasons are in the decision log, not handed to an attacker
probing the rules. ADR 0011 records the choice.

A tool call that needs the user's confirmation (M5) is answered the same
way, with ``finish_reason: "stop"``: the assistant message asks the user,
and a top-level ``shield_confirmation`` object carries the token, the paused
tool calls and the reasons, for clients that build their own confirmation
dialog (ADR 0016).

Example:
    >>> body = blocked_completion("req-1", "qwen3:8b", created=0)
    >>> body["choices"][0]["finish_reason"]
    'content_filter'
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any

FINISH_REASON = "content_filter"
CONFIRMATION_FIELD = "shield_confirmation"
CONFIRM_HEADER = "x-shield-confirm"

REQUEST_BLOCKED = (
    "InjectionShield blocked this request: content in the conversation matched its "
    "prompt-injection defenses, so it was not sent to the model. Request id: {request_id}."
)
RESPONSE_BLOCKED = (
    "InjectionShield blocked the model's answer: it matched the shield's exfiltration or "
    "injection defenses, so it was withheld along with any tool calls. "
    "Request id: {request_id}."
)


CONFIRMATION_NEEDED = (
    "InjectionShield paused {calls} until the user confirms it. Why: {why}. Ask the user "
    "whether to go ahead. If they agree, send the same request again with the HTTP header "
    "{header}: {token} (valid for {minutes} minutes). Request id: {request_id}."
)


def _assistant(text: str) -> dict[str, str]:
    return {"role": "assistant", "content": text}


def blocked_completion(request_id: str, model: str, created: int) -> dict[str, Any]:
    """Build the completion returned instead of calling the model.

    Args:
        request_id: The shield's request id, quoted in the message.
        model: The model the client asked for.
        created: Unix time of the response.

    Returns:
        A chat completion with one choice explaining the block.
    """
    return {
        "id": f"shield-{request_id}",
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": _assistant(REQUEST_BLOCKED.format(request_id=request_id)),
                "finish_reason": FINISH_REASON,
            }
        ],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


def withhold_choices(
    body: Mapping[str, Any], blocked: Collection[int], request_id: str
) -> dict[str, Any]:
    """Replace the blocked choices of an upstream completion.

    Args:
        body: The upstream's completion, already validated by the proxy.
        blocked: Positions of the choices to replace.
        request_id: The shield's request id, quoted in the message.

    Returns:
        A copy of ``body`` in which each blocked choice has its message
        (content and tool calls) replaced by the block notice.
    """
    notice = RESPONSE_BLOCKED.format(request_id=request_id)
    replacement = {"message": _assistant(notice), "finish_reason": FINISH_REASON}
    choices = [
        {**choice, **replacement} if position in blocked else choice
        for position, choice in enumerate(body["choices"])
    ]
    return {**body, "choices": choices}


def edit_choices(body: Mapping[str, Any], edits: Mapping[int, Mapping[str, Any]]) -> dict[str, Any]:
    """Return a copy of ``body`` with fields of some choices replaced.

    Args:
        body: A chat completion, already validated by the proxy.
        edits: Choice position to the fields to set on that choice.

    Returns:
        The edited copy; ``body`` is not changed.

    Example:
        >>> body = {"choices": [{"index": 0, "finish_reason": "stop"}]}
        >>> edit_choices(body, {0: {"finish_reason": "length"}})["choices"][0]["finish_reason"]
        'length'
    """
    choices = [
        {**choice, **edits[position]} if position in edits else choice
        for position, choice in enumerate(body["choices"])
    ]
    return {**body, "choices": choices}


def sanitized_message(message: Mapping[str, Any], text: str) -> dict[str, Any]:
    """Return ``message`` with its content replaced by the guard's ``text``.

    Tool calls are kept: the output guard edits the answer's text only.
    """
    return {**message, "content": text}


def confirmation_request(
    request_id: str,
    token: str,
    tool_calls: Sequence[Mapping[str, str]],
    reasons: Sequence[str],
    ttl_s: float,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build the choice edit and the ``shield_confirmation`` object.

    Args:
        request_id: The shield's request id.
        token: The confirmation token.
        tool_calls: The paused calls, as ``{"name": ..., "arguments": ...}``.
        reasons: Why each was paused, without rule ids.
        ttl_s: Seconds the token stays valid.

    Returns:
        The fields to set on the paused choice, and the object to add to
        the completion under :data:`CONFIRMATION_FIELD`.
    """
    names = ", ".join(dict.fromkeys(call["name"] for call in tool_calls))
    text = CONFIRMATION_NEEDED.format(
        calls=f"a call to {names}",
        why="; ".join(reasons),
        header=CONFIRM_HEADER,
        token=token,
        minutes=max(1, round(ttl_s / 60)),
        request_id=request_id,
    )
    edit = {"message": _assistant(text), "finish_reason": "stop"}
    details = {
        "token": token,
        "header": CONFIRM_HEADER,
        "expires_in_s": ttl_s,
        "tool_calls": list(tool_calls),
        "reasons": list(reasons),
    }
    return edit, details
