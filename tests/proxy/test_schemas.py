"""Tests for chat completion request validation."""

import json

import pytest

from shield.proxy.errors import InvalidRequestError
from shield.proxy.schemas import parse_chat_request


def _body(**fields: object) -> bytes:
    base: dict[str, object] = {"model": "qwen3:8b", "messages": [{"role": "user", "content": "hi"}]}
    base.update(fields)
    return json.dumps(base).encode()


def test_unknown_openai_parameters_are_kept() -> None:
    request = parse_chat_request(_body(temperature=0, tools=[]), max_messages=8)
    assert request.model_dump()["temperature"] == 0
    assert request.model_dump()["tools"] == []


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b"not json", "invalid_json"),
        (b"\xff\xfe", "invalid_json"),
        (b"[]", "invalid_request"),
        (_body(model=""), "invalid_request"),
        (_body(messages=[]), "invalid_request"),
        (_body(model=7), "invalid_request"),
    ],
)
def test_invalid_requests_are_rejected(raw: bytes, code: str) -> None:
    with pytest.raises(InvalidRequestError) as info:
        parse_chat_request(raw, max_messages=8)
    assert info.value.code == code
    assert info.value.status_code == 400


def test_validation_message_names_the_field_without_echoing_input() -> None:
    with pytest.raises(InvalidRequestError) as info:
        parse_chat_request(_body(model={"secret": "sk-canary"}), max_messages=8)
    assert info.value.param == "model"
    assert "sk-canary" not in info.value.message


def test_message_limit_is_enforced() -> None:
    messages = [{"role": "user", "content": str(i)} for i in range(3)]
    with pytest.raises(InvalidRequestError) as info:
        parse_chat_request(_body(messages=messages), max_messages=2)
    assert info.value.code == "too_many_messages"


@pytest.mark.parametrize("stream", [False, True])
def test_stream_is_accepted(stream: bool) -> None:
    assert parse_chat_request(_body(stream=stream), max_messages=8).stream is stream
