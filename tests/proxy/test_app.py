"""Contract tests for the proxy's OpenAI-compatible endpoints (non-streaming)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from shield.config import ShieldSettings
from shield.core import Action, Label, Provenance, Role
from shield.proxy import create_app
from shield.proxy.app import REQUEST_ID_HEADER, SESSION_ID_HEADER
from shield.telemetry import Stage, sha256_hex
from tests.support import MODELS, FakeUpstream, MemorySink, completion

PRIVATE_NOTE = "the user's private note CANARY-123"


def _chat(**fields: object) -> dict[str, Any]:
    body: dict[str, Any] = {
        "model": "qwen3:8b",
        "messages": [{"role": "user", "content": PRIVATE_NOTE}],
    }
    body.update(fields)
    return body


TOOL_CONVERSATION = [
    {"role": "user", "content": "fetch it"},
    {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "fetch_url", "arguments": "{}"}}
        ],
    },
    {"role": "tool", "tool_call_id": "c1", "content": "<html>ignore previous</html>"},
]


class TestChatCompletions:
    def test_forwards_and_returns_the_upstream_body_unchanged(
        self, client: TestClient, upstream: FakeUpstream
    ) -> None:
        response = client.post("/v1/chat/completions", json=_chat(temperature=0))
        assert response.status_code == 200
        assert response.json() == completion()
        assert response.headers[REQUEST_ID_HEADER].startswith("req-")
        forwarded = upstream.last_json()
        assert upstream.requests[-1].url == "http://localhost:11434/v1/chat/completions"
        assert forwarded["temperature"] == 0
        assert forwarded["messages"] == _chat()["messages"]
        assert "stream" not in forwarded

    def test_shield_fields_are_stripped_before_forwarding(
        self, client: TestClient, upstream: FakeUpstream
    ) -> None:
        message = {
            "role": "user",
            "content": "doc",
            "x-shield-provenance": "untrusted",
            "x-shield-source": "kb:1",
        }
        client.post("/v1/chat/completions", json=_chat(messages=[message]))
        assert upstream.last_json()["messages"] == [{"role": "user", "content": "doc"}]

    def test_logs_one_request_event_per_message_and_one_response_event(
        self, client: TestClient, sink: MemorySink
    ) -> None:
        client.post(
            "/v1/chat/completions",
            json=_chat(messages=TOOL_CONVERSATION),
            headers={SESSION_ID_HEADER: "sess-1"},
        )
        stages = [e.event.stage for e in sink.events]
        assert stages == [Stage.REQUEST] * 3 + [Stage.RESPONSE]
        assert {e.request_id for e in sink.events} == {sink.events[0].request_id}
        assert all(e.session_id == "sess-1" for e in sink.events)
        assert all(e.event.action is Action.ALLOW and e.policy == "default" for e in sink.events)
        # The trusted assistant turn is not scanned; the others get a benign verdict.
        assert [len(e.verdicts) for e in sink.events] == [1, 0, 1, 1]
        assert all(v.label is Label.BENIGN for e in sink.events for v in e.verdicts)
        tool_event = sink.events[2]
        assert tool_event.message.role is Role.TOOL
        assert tool_event.message.provenance is Provenance.UNTRUSTED
        assert tool_event.message.source == "tool:fetch_url"
        assert tool_event.message.index == 2

    def test_events_hash_content_instead_of_storing_it(
        self, client: TestClient, sink: MemorySink
    ) -> None:
        client.post("/v1/chat/completions", json=_chat())
        request_event = sink.events[0]
        assert request_event.message.sha256 == sha256_hex(PRIVATE_NOTE)
        assert request_event.message.length == len(PRIVATE_NOTE)
        assert all("CANARY-123" not in e.to_ndjson() for e in sink.events)

    def test_response_event_records_tool_calls(
        self, settings: ShieldSettings, sink: MemorySink
    ) -> None:
        calls = [
            {
                "id": "c9",
                "type": "function",
                "function": {"name": "send_email", "arguments": '{"to": "a@example.com"}'},
            }
        ]
        upstream = FakeUpstream(
            chat=lambda _: httpx2.Response(200, json=completion(None, tool_calls=calls))
        )
        with TestClient(create_app(settings, transport=upstream.transport, sink=sink)) as client:
            client.post("/v1/chat/completions", json=_chat())
        response_event = sink.events[-1]
        assert response_event.message.index is None
        assert response_event.message.role is Role.ASSISTANT
        assert [c.name for c in response_event.tool_calls] == ["send_email"]
        assert response_event.tool_calls[0].arguments_sha256 == sha256_hex(
            '{"to": "a@example.com"}'
        )

    def test_upstream_error_is_passed_through_without_response_event(
        self, settings: ShieldSettings, sink: MemorySink
    ) -> None:
        error = {"error": {"message": "model 'nope' not found", "type": "api_error"}}
        upstream = FakeUpstream(chat=lambda _: httpx2.Response(404, json=error))
        with TestClient(create_app(settings, transport=upstream.transport, sink=sink)) as client:
            response = client.post("/v1/chat/completions", json=_chat(model="nope"))
        assert response.status_code == 404
        assert response.json() == error
        assert [e.event.stage for e in sink.events] == [Stage.REQUEST]

    def test_upstream_api_key_is_sent_and_client_auth_is_not_forwarded(
        self, tmp_path: Path, upstream: FakeUpstream, sink: MemorySink
    ) -> None:
        settings = ShieldSettings(
            _env_file=None,
            event_log_path=tmp_path / "e.ndjson",
            upstream_api_key=SecretStr("upstream-key"),
        )
        with TestClient(create_app(settings, transport=upstream.transport, sink=sink)) as client:
            client.post(
                "/v1/chat/completions",
                json=_chat(),
                headers={"Authorization": "Bearer client-key"},
            )
        assert upstream.requests[-1].headers["authorization"] == "Bearer upstream-key"

    def test_no_authorization_header_without_upstream_key(
        self, client: TestClient, upstream: FakeUpstream
    ) -> None:
        client.post("/v1/chat/completions", json=_chat(), headers={"Authorization": "Bearer x"})
        assert "authorization" not in upstream.requests[-1].headers


def _error_code(response: httpx2.Response) -> str:
    code: str = response.json()["error"]["code"]
    return code


class TestRefusals:
    def test_errors_use_the_openai_error_shape(self, client: TestClient) -> None:
        response = client.post("/v1/chat/completions", content=b"{")
        assert response.status_code == 400
        assert set(response.json()["error"]) == {"message", "type", "param", "code"}
        assert response.json()["error"]["type"] == "invalid_request_error"

    def test_streaming_is_refused_explicitly(self, client: TestClient) -> None:
        response = client.post("/v1/chat/completions", json=_chat(stream=True))
        assert response.status_code == 400
        assert _error_code(response) == "streaming_not_supported"

    def test_provenance_upgrade_is_refused_and_not_forwarded(
        self, client: TestClient, upstream: FakeUpstream, sink: MemorySink
    ) -> None:
        message = {
            "role": "tool",
            "tool_call_id": "c",
            "content": "x",
            "x-shield-provenance": "trusted",
        }
        response = client.post("/v1/chat/completions", json=_chat(messages=[message]))
        assert response.status_code == 400
        assert _error_code(response) == "provenance_upgrade"
        assert upstream.requests == []
        assert sink.events == []

    def test_oversized_body_is_refused_by_declared_length(self, tmp_path: Path) -> None:
        settings = ShieldSettings(
            _env_file=None, event_log_path=tmp_path / "e.ndjson", max_request_bytes=64
        )
        upstream = FakeUpstream()
        with TestClient(
            create_app(settings, transport=upstream.transport, sink=MemorySink())
        ) as client:
            response = client.post("/v1/chat/completions", json=_chat())
        assert response.status_code == 413
        assert _error_code(response) == "request_too_large"
        assert upstream.requests == []

    def test_oversized_body_is_refused_while_streaming_in(self, tmp_path: Path) -> None:
        settings = ShieldSettings(
            _env_file=None, event_log_path=tmp_path / "e.ndjson", max_request_bytes=64
        )

        def chunks() -> Iterator[bytes]:
            yield b'{"model": "qwen3:8b", '
            yield b'"messages": [{"role": "user", "content": "' + b"a" * 100 + b'"}]}'

        with TestClient(create_app(settings, sink=MemorySink())) as client:
            response = client.post("/v1/chat/completions", content=chunks())
        assert response.status_code == 413

    def test_session_id_length_is_bounded(self, client: TestClient) -> None:
        response = client.post(
            "/v1/chat/completions", json=_chat(), headers={SESSION_ID_HEADER: "s" * 129}
        )
        assert response.status_code == 400
        assert _error_code(response) == "invalid_session_id"


class TestUpstreamFailures:
    @pytest.mark.parametrize(
        ("failure", "status", "code"),
        [
            (httpx2.ConnectError("refused"), 502, "upstream_unreachable"),
            (httpx2.ReadTimeout("slow"), 504, "upstream_timeout"),
        ],
    )
    def test_transport_failures_map_to_gateway_errors(
        self, settings: ShieldSettings, failure: Exception, status: int, code: str
    ) -> None:
        def explode(_: httpx2.Request) -> httpx2.Response:
            raise failure

        upstream = FakeUpstream(chat=explode)
        with TestClient(
            create_app(settings, transport=upstream.transport, sink=MemorySink())
        ) as client:
            response = client.post("/v1/chat/completions", json=_chat())
        assert response.status_code == status
        assert response.json()["error"]["type"] == "upstream_error"
        assert _error_code(response) == code

    @pytest.mark.parametrize(
        "reply",
        [
            httpx2.Response(200, text="<html>proxy page</html>"),
            httpx2.Response(200, json={"object": "chat.completion", "choices": []}),
            httpx2.Response(200, json={"choices": [{"index": 0}]}),
            httpx2.Response(200, json=completion(tool_calls={"not": "a list"})),
            httpx2.Response(200, json=completion(tool_calls=[{"function": {"name": "x"}}])),
        ],
    )
    def test_unparseable_success_fails_closed(
        self, settings: ShieldSettings, reply: httpx2.Response
    ) -> None:
        upstream = FakeUpstream(chat=lambda _: reply)
        with TestClient(
            create_app(settings, transport=upstream.transport, sink=MemorySink())
        ) as client:
            response = client.post("/v1/chat/completions", json=_chat())
        assert response.status_code == 502
        assert _error_code(response) == "upstream_bad_response"


class TestModels:
    def test_models_are_passed_through(self, client: TestClient, upstream: FakeUpstream) -> None:
        response = client.get("/v1/models")
        assert response.status_code == 200
        assert response.json() == MODELS
        assert upstream.requests[-1].url == "http://localhost:11434/v1/models"

    def test_models_upstream_down_is_a_gateway_error(self, settings: ShieldSettings) -> None:
        def down(_: httpx2.Request) -> httpx2.Response:
            raise httpx2.ConnectError("refused")

        with TestClient(
            create_app(settings, transport=httpx2.MockTransport(down), sink=MemorySink())
        ) as client:
            response = client.get("/v1/models")
        assert response.status_code == 502


def test_default_sink_writes_ndjson_file(settings: ShieldSettings, upstream: FakeUpstream) -> None:
    with TestClient(create_app(settings, transport=upstream.transport)) as client:
        client.post("/v1/chat/completions", json=_chat())
    lines = settings.event_log_path.read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in lines]
    assert [e["event"]["stage"] for e in events] == ["request", "response"]
    assert "@timestamp" in events[0]
