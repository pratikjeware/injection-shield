"""What clients receive when the shield blocks, in ``enforce`` mode.

A block is answered with an ordinary ``chat.completion`` (HTTP 200) whose
assistant message says the shield intervened and whose ``finish_reason`` is
``content_filter``, the value OpenAI uses for its own content filtering.
Agent frameworks handle that shape without crashing, so the agent can tell
the user what happened instead of failing with an HTTP error. The response
also carries ``x-shield-action: block``. The text deliberately names no
signature: the reasons are in the decision log, not handed to an attacker
probing the rules. ADR 0011 records the choice.

Example:
    >>> body = blocked_completion("req-1", "qwen3:8b", created=0)
    >>> body["choices"][0]["finish_reason"]
    'content_filter'
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any

FINISH_REASON = "content_filter"

REQUEST_BLOCKED = (
    "InjectionShield blocked this request: content in the conversation matched its "
    "prompt-injection defenses, so it was not sent to the model. Request id: {request_id}."
)
RESPONSE_BLOCKED = (
    "InjectionShield blocked the model's answer: it matched the shield's exfiltration or "
    "injection defenses, so it was withheld along with any tool calls. "
    "Request id: {request_id}."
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
