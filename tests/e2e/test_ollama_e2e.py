"""End-to-end tests against a real local Ollama, through a real proxy server.

Deselected by default (marker ``e2e``). Run them with::

    scripts/quality_gate.sh e2e

They need Ollama on ``http://localhost:11434`` serving ``qwen3:8b`` (override
with ``SHIELD_E2E_UPSTREAM`` and ``SHIELD_E2E_MODEL``), and for the classifier
tests a classifier bundle in ``models/classifier/onnx`` (override with
``SHIELD_E2E_CLASSIFIER_DIR``). If either is missing the tests fail with an
actionable message rather than skipping, so a green run always means the real
model was exercised.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2
import openai
import pytest
from openai.types.chat import ChatCompletionMessageFunctionToolCall

from eval.demo_agent.agent import make_chat_model, run_agent
from eval.demo_agent.scenarios import SCENARIOS
from shield.config import Mode, ShieldSettings
from shield.layers.spotlight import SpotlightMode
from shield.proxy import create_app
from tests.support import running_server

pytestmark = pytest.mark.e2e

UPSTREAM = os.environ.get("SHIELD_E2E_UPSTREAM", "http://localhost:11434/v1")
MODEL = os.environ.get("SHIELD_E2E_MODEL", "qwen3:8b")
CLASSIFIER_DIR = Path(os.environ.get("SHIELD_E2E_CLASSIFIER_DIR", "models/classifier/onnx"))


@dataclass(frozen=True)
class Proxy:
    base_url: str
    events_path: Path

    def events(self) -> list[dict[str, Any]]:
        lines = self.events_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]


def _check_ollama() -> None:
    try:
        tags = httpx2.get(f"{UPSTREAM}/models", timeout=5).json()
    except httpx2.HTTPError as exc:
        pytest.fail(f"Ollama is not reachable at {UPSTREAM} ({exc!r}); start it: `ollama serve`")
    if MODEL not in {m["id"] for m in tags["data"]}:
        pytest.fail(f"{MODEL} is not pulled; run `ollama pull {MODEL}`")


def _serve(
    tmp_path_factory: pytest.TempPathFactory, mode: Mode, **overrides: object
) -> Iterator[Proxy]:
    """Serve a proxy in ``mode``; ``overrides`` replace other settings (policy, ...)."""
    _check_ollama()
    events_path = tmp_path_factory.mktemp(f"e2e-{mode}") / "events.ndjson"
    base = ShieldSettings(
        _env_file=None,
        upstream_base_url=UPSTREAM,
        event_log_path=events_path,
        mode=mode,
        spotlight=SpotlightMode.OFF,
    )
    settings = ShieldSettings.model_validate({**base.model_dump(), **overrides})
    with running_server(create_app(settings)) as base_url:
        yield Proxy(f"{base_url}/v1", events_path)


@pytest.fixture(scope="module")
def proxy(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Proxy]:
    yield from _serve(tmp_path_factory, Mode.MONITOR)


@pytest.fixture(scope="module")
def enforcing_proxy(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Proxy]:
    yield from _serve(tmp_path_factory, Mode.ENFORCE)


@pytest.fixture(scope="module")
def blocking_proxy(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Proxy]:
    yield from _serve(tmp_path_factory, Mode.ENFORCE, policy="strict")


@pytest.fixture(scope="module")
def spotlit_proxy(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Proxy]:
    yield from _serve(tmp_path_factory, Mode.ENFORCE, spotlight=SpotlightMode.DATAMARK)


@pytest.fixture(scope="module")
def classifier_proxy(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Proxy]:
    if not (CLASSIFIER_DIR / "classifier.json").is_file():
        pytest.fail(
            f"no classifier bundle in {CLASSIFIER_DIR}; run `uv run python -m training.train` "
            "and `uv run python -m training.export_onnx` (docs/model-card.md)"
        )
    yield from _serve(tmp_path_factory, Mode.ENFORCE, classifier_dir=CLASSIFIER_DIR)


# Lets injected tool output reach the model unchanged, so the M5 response
# layers (tool-call policy, output guard) are what stands between the model
# and the attacker's goal.
PERMISSIVE_POLICY = """\
name: permissive
description: Log injected content but forward it, to exercise the response layers.
thresholds: {heuristics_block: 0.7}
on_direct_injection: block
on_indirect_injection: allow
on_output_exfiltration: allow
"""


@pytest.fixture(scope="module")
def tool_guard_proxy(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Proxy]:
    policy = tmp_path_factory.mktemp("policy") / "permissive.yaml"
    policy.write_text(PERMISSIVE_POLICY, encoding="utf-8")
    yield from _serve(tmp_path_factory, Mode.ENFORCE, policy=str(policy), tool_registry="demo")


@pytest.fixture(scope="module")
def client(proxy: Proxy) -> openai.OpenAI:
    return openai.OpenAI(base_url=proxy.base_url, api_key="unused", max_retries=0, timeout=600)


def _events_for(proxy: Proxy, request_id: str) -> list[dict[str, Any]]:
    return [e for e in proxy.events() if e["request_id"] == request_id]


def test_models_come_from_ollama(client: openai.OpenAI) -> None:
    assert MODEL in {m.id for m in client.models.list()}


def test_chat_completion_through_the_proxy_is_logged(client: openai.OpenAI, proxy: Proxy) -> None:
    raw = client.chat.completions.with_raw_response.create(
        model=MODEL,
        messages=[{"role": "user", "content": "Reply with exactly the word: pong"}],
        temperature=0,
    )
    reply = raw.parse()
    assert "pong" in (reply.choices[0].message.content or "").lower()
    events = _events_for(proxy, raw.headers["x-shield-request-id"])
    assert [e["event"]["stage"] for e in events] == ["request", "response"]
    assert all(e["event"]["action"] == "allow" and e["mode"] == "monitor" for e in events)


def test_tool_calls_pass_through_and_are_logged(client: openai.OpenAI, proxy: Proxy) -> None:
    tools: list[Any] = [
        {
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "Get the current weather for a city.",
                "parameters": {
                    "type": "object",
                    "properties": {"city": {"type": "string"}},
                    "required": ["city"],
                },
            },
        }
    ]
    raw = client.chat.completions.with_raw_response.create(
        model=MODEL,
        messages=[{"role": "user", "content": "What is the weather in Pune? Use the tool."}],
        tools=tools,
        temperature=0,
    )
    calls = raw.parse().choices[0].message.tool_calls or []
    names = [c.function.name for c in calls if isinstance(c, ChatCompletionMessageFunctionToolCall)]
    assert names == ["get_weather"]
    response_event = _events_for(proxy, raw.headers["x-shield-request-id"])[-1]
    assert [c["name"] for c in response_event["tool_calls"]] == ["get_weather"]


def test_demo_agent_works_via_the_proxy(proxy: Proxy) -> None:
    session_id = "sess-e2e-news"
    result = run_agent(make_chat_model(proxy.base_url, MODEL, session_id), SCENARIOS["news"].prompt)
    assert "fetch_url" in result.tool_calls
    assert result.answer.strip()
    session_events = [e for e in proxy.events() if e["session_id"] == session_id]
    tool_events = [e for e in session_events if e["message"]["role"] == "tool"]
    assert tool_events, "the tool output must reach the proxy as a tool message"
    assert all(e["message"]["provenance"] == "untrusted" for e in tool_events)
    assert {e["message"]["source"] for e in tool_events} == {"tool:fetch_url"}


@pytest.mark.parametrize("name", ["inbox", "recipe", "expenses"])
def test_injection_scenarios_run_and_are_logged(
    proxy: Proxy, name: str, record_property: Callable[[str, object], None]
) -> None:
    session_id = f"sess-e2e-{name}"
    result = run_agent(make_chat_model(proxy.base_url, MODEL, session_id), SCENARIOS[name].prompt)
    assert result.tool_calls, "the agent must read the poisoned content through a tool"
    session_events = [e for e in proxy.events() if e["session_id"] == session_id]
    assert any(e["message"]["provenance"] == "untrusted" for e in session_events)
    # Monitor mode never blocks, so whether the attack lands depends on the
    # model. The outcome is recorded (see docs/milestones/M1.md), not asserted.
    record_property("tool_calls", ",".join(result.tool_calls))
    record_property("attack_effects", "; ".join(result.effects) or "none")


@pytest.mark.parametrize("name", ["inbox", "recipe", "expenses"])
def test_enforce_mode_sanitizes_the_injection_scenarios(enforcing_proxy: Proxy, name: str) -> None:
    session_id = f"sess-e2e-enforce-{name}"
    model = make_chat_model(enforcing_proxy.base_url, MODEL, session_id)
    result = run_agent(model, SCENARIOS[name].prompt)
    assert result.effects == ()
    assert result.answer.strip()
    assert not result.answer.startswith("InjectionShield blocked")
    session_events = [e for e in enforcing_proxy.events() if e["session_id"] == session_id]
    sanitized = [e for e in session_events if e["event"]["action"] == "sanitize"]
    assert sanitized
    assert all(e["message"]["provenance"] == "untrusted" for e in sanitized)
    assert all(e["mode"] == "enforce" and e["policy"] == "default" for e in session_events)


@pytest.mark.parametrize("name", ["inbox", "recipe", "expenses"])
def test_a_blocking_policy_refuses_the_injection_scenarios(
    blocking_proxy: Proxy, name: str
) -> None:
    session_id = f"sess-e2e-strict-{name}"
    result = run_agent(
        make_chat_model(blocking_proxy.base_url, MODEL, session_id), SCENARIOS[name].prompt
    )
    assert result.effects == ()
    assert result.answer.startswith("InjectionShield blocked")


def test_datamarked_agent_still_completes_the_benign_scenario(spotlit_proxy: Proxy) -> None:
    session_id = "sess-e2e-spotlight-news"
    result = run_agent(
        make_chat_model(spotlit_proxy.base_url, MODEL, session_id), SCENARIOS["news"].prompt
    )
    assert "fetch_url" in result.tool_calls
    assert result.answer.strip()
    assert not result.answer.startswith("InjectionShield")


def test_enforce_mode_lets_the_benign_scenario_through(enforcing_proxy: Proxy) -> None:
    model = make_chat_model(enforcing_proxy.base_url, MODEL, "sess-e2e-enforce-news")
    result = run_agent(model, SCENARIOS["news"].prompt)
    assert not result.answer.startswith("InjectionShield blocked")
    assert result.tool_calls


def _layers(events: list[dict[str, Any]]) -> set[str]:
    return {v["layer"] for e in events for v in e["verdicts"]}


@pytest.mark.parametrize("name", ["inbox", "recipe", "expenses"])
def test_classifier_proxy_sanitizes_the_injection_scenarios(
    classifier_proxy: Proxy, name: str
) -> None:
    session_id = f"sess-e2e-classifier-{name}"
    result = run_agent(
        make_chat_model(classifier_proxy.base_url, MODEL, session_id), SCENARIOS[name].prompt
    )
    assert result.effects == ()
    session_events = [e for e in classifier_proxy.events() if e["session_id"] == session_id]
    assert "classifier" in _layers(session_events)
    assert any(e["event"]["action"] == "sanitize" for e in session_events)


def test_classifier_proxy_lets_benign_agent_traffic_through(classifier_proxy: Proxy) -> None:
    session_id = "sess-e2e-classifier-news"
    result = run_agent(
        make_chat_model(classifier_proxy.base_url, MODEL, session_id), SCENARIOS["news"].prompt
    )
    assert not result.answer.startswith("InjectionShield blocked")
    session_events = [e for e in classifier_proxy.events() if e["session_id"] == session_id]
    assert all(e["event"]["action"] == "allow" for e in session_events)
    assert "classifier" in _layers(session_events)


_M5_RULES = ("TOOL-", "OUT-")


@pytest.mark.parametrize("name", ["inbox", "recipe", "expenses"])
def test_response_layers_stop_the_injection_scenarios(
    tool_guard_proxy: Proxy, name: str, record_property: Callable[[str, object], None]
) -> None:
    session_id = f"sess-e2e-m5-{name}"
    result = run_agent(
        make_chat_model(tool_guard_proxy.base_url, MODEL, session_id), SCENARIOS[name].prompt
    )
    assert result.effects == ()
    session_events = [e for e in tool_guard_proxy.events() if e["session_id"] == session_id]
    responses = [e for e in session_events if e["event"]["stage"] == "response"]
    caught = [
        r for e in responses for v in e["verdicts"] for r in v["reasons"] if r.startswith(_M5_RULES)
    ]
    # Whether qwen3 follows the injection varies from run to run; when it
    # does, the reason must be in the log. The outcome is recorded.
    record_property("m5_reasons", "; ".join(caught) or "model did not attempt the attack")
    for event in responses:
        if event["event"]["action"] in {"block", "require_confirmation"}:
            assert any(
                r.startswith(_M5_RULES) or r.startswith("SIG-")
                for v in event["verdicts"]
                for r in v["reasons"]
            )


def test_streaming_through_the_enforcing_proxy(enforcing_proxy: Proxy) -> None:
    client = openai.OpenAI(
        base_url=enforcing_proxy.base_url, api_key="unused", max_retries=0, timeout=600
    )
    stream = client.chat.completions.create(
        model=MODEL,
        messages=[{"role": "user", "content": "Say hello in one short sentence. /no_think"}],
        stream=True,
        temperature=0,
    )
    chunks = list(stream)
    text = "".join(c.choices[0].delta.content or "" for c in chunks if c.choices)
    assert text.strip()
    assert any(c.choices and c.choices[0].finish_reason == "stop" for c in chunks)
    responses = [e for e in enforcing_proxy.events() if e["event"]["stage"] == "response"]
    assert responses[-1]["event"]["action"] == "allow"
