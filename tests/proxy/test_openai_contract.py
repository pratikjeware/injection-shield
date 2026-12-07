"""Contract tests: the official OpenAI Python client works against the proxy.

The proxy runs in a real uvicorn server on a loopback port, so these tests
exercise real HTTP, headers and error mapping, with only the upstream faked.
"""

from __future__ import annotations

from collections.abc import Iterator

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


def test_streaming_refusal_surfaces_as_bad_request(client: openai.OpenAI) -> None:
    with pytest.raises(openai.BadRequestError) as info:
        client.chat.completions.create(
            model="qwen3:8b", messages=[{"role": "user", "content": "hi"}], stream=True
        )
    assert info.value.code == "streaming_not_supported"
