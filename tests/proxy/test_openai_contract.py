"""Contract tests: the official OpenAI Python client works against the proxy.

The proxy runs in a real uvicorn server on a loopback port, so these tests
exercise real HTTP, headers and error mapping, with only the upstream faked.
"""

from __future__ import annotations

from collections.abc import Iterator

import httpx2
import openai
import pytest

from shield.config import ShieldSettings
from shield.proxy import create_app
from tests.support import FakeUpstream, MemorySink, running_server


@pytest.fixture
def client(settings: ShieldSettings, upstream: FakeUpstream) -> Iterator[openai.OpenAI]:
    app = create_app(settings, transport=upstream.transport, sink=MemorySink())
    with running_server(app) as base_url:
        yield openai.OpenAI(base_url=f"{base_url}/v1", api_key="unused", max_retries=0)


def test_chat_completion_round_trip(client: openai.OpenAI) -> None:
    reply = client.chat.completions.create(
        model="qwen3:8b", messages=[{"role": "user", "content": "hi"}], temperature=0
    )
    assert reply.choices[0].message.content == "Hello!"
    assert reply.choices[0].message.role == "assistant"


def test_models_list(client: openai.OpenAI) -> None:
    assert [m.id for m in client.models.list()] == ["qwen3:8b"]


def test_streaming_round_trip(client: openai.OpenAI) -> None:
    stream = client.chat.completions.create(
        model="qwen3:8b", messages=[{"role": "user", "content": "hi"}], stream=True
    )
    chunks = list(stream)
    assert "".join(c.choices[0].delta.content or "" for c in chunks if c.choices) == "Hello!"
    assert chunks[-1].choices[0].finish_reason == "stop"


def test_upstream_error_on_a_stream_surfaces_as_an_api_error(
    client: openai.OpenAI, upstream: FakeUpstream
) -> None:
    error = {"error": {"message": "model not found", "type": "api_error", "code": None}}
    upstream.chat = lambda _: httpx2.Response(404, json=error)
    with pytest.raises(openai.NotFoundError):
        client.chat.completions.create(
            model="nope", messages=[{"role": "user", "content": "hi"}], stream=True
        )
