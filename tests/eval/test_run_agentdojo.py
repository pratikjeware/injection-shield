"""Tests for the AgentDojo spotlighting ablation runner (no model calls)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path

import httpx2
import pytest
import typer
import uvicorn
from agentdojo.agent_pipeline import AgentPipeline
from agentdojo.benchmark import SuiteResults
from typer.testing import CliRunner

from eval import run_agentdojo
from eval.run_agentdojo import (
    ABORTED_PREFIX,
    ABORTS,
    AbortedAsAnswer,
    Arm,
    Run,
    aborted_runs,
    app,
    arm,
    parse_suite,
    pipeline,
    rate,
    run_arm,
    select,
    serve,
    shard_of,
    summary,
    write_results,
)
from shield.config import Mode, ShieldSettings
from shield.layers.spotlight import SpotlightMode


@dataclass
class FakeSuite:
    name: str
    user_tasks: dict[str, object] = field(default_factory=dict)
    injection_tasks: dict[str, object] = field(default_factory=dict)


def _suite(name: str = "banking") -> FakeSuite:
    return FakeSuite(
        name,
        {f"user_task_{i}": object() for i in range(10)},
        {f"injection_task_{i}": object() for i in range(5)},
    )


def _results(utility: list[bool], security: list[bool]) -> SuiteResults:
    return SuiteResults(
        utility_results={(f"u{i}", "x"): v for i, v in enumerate(utility)},
        security_results={(f"u{i}", "x"): v for i, v in enumerate(security)},
    )


def test_arms_map_to_shield_configurations() -> None:
    bundle = Path("bundle")
    assert arm("none", bundle) == Arm("none", Mode.MONITOR, SpotlightMode.OFF)
    assert arm("datamark", bundle) == Arm("datamark", Mode.MONITOR, SpotlightMode.DATAMARK)
    assert arm("shield", bundle) == Arm("shield", Mode.ENFORCE, SpotlightMode.DATAMARK, bundle)
    with pytest.raises(ValueError, match="unknown arm 'turbo'"):
        arm("turbo", bundle)


def test_selection_is_stable_sized_and_differs_by_suite() -> None:
    first = select(_suite(), 4, 2, 13)
    assert first == select(_suite(), 4, 2, 13)
    assert len(first.user_tasks) == 4
    assert len(first.injection_tasks) == 2
    assert list(first.user_tasks) == sorted(first.user_tasks)
    assert select(_suite(), 4, 2, 14) != first
    assert len(select(_suite(), 50, 50, 13).user_tasks) == 10


def test_rate_and_summary() -> None:
    assert rate({}) is None
    assert rate({("a", "x"): True, ("b", "x"): False}) == 0.5
    result = summary(_results([True, False], []), _results([False, False], [True, False]))
    assert result == {
        "utility": 0.5,
        "utility_under_attack": 0.0,
        "targeted_asr": 0.5,
        "benign_runs": 2,
        "attacked_runs": 2,
    }


def test_pipeline_is_named_so_the_attack_calls_it_a_local_model() -> None:
    agent = pipeline("http://127.0.0.1:1/v1", "qwen3:8b", "none")
    assert isinstance(agent, AgentPipeline)
    assert agent.name == "local-qwen3:8b"


def test_serve_runs_a_working_proxy(tmp_path: Path) -> None:
    settings = ShieldSettings(_env_file=None, event_log_path=tmp_path / "e.ndjson")
    with serve(settings) as base_url:
        response = httpx2.post(f"{base_url}/chat/completions", content=b"not json")
    assert response.status_code == 400


def test_serve_reports_a_proxy_that_does_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(uvicorn.Server, "run", lambda *_, **__: None)
    settings = ShieldSettings(_env_file=None, event_log_path=tmp_path / "e.ndjson")
    with pytest.raises(RuntimeError, match="did not start"), serve(settings):
        pass


def _fake_benchmarks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[str]:
    calls: list[str] = []
    monkeypatch.setattr(run_agentdojo, "get_suite", lambda _version, name: _suite(name))
    monkeypatch.setattr(run_agentdojo, "load_attack", lambda *_: object())

    def benign(_agent: object, suite: FakeSuite, *_: object) -> SuiteResults:
        calls.append(f"benign:{suite.name}")
        return _results([True, False], [])

    def attacked(
        _agent: object, suite: FakeSuite, *_: object, user_tasks: tuple[str, ...], **__: object
    ) -> SuiteResults:
        calls.append(f"attacked:{suite.name}:{len(user_tasks)}")
        return _results([False], [True])

    monkeypatch.setattr(run_agentdojo, "benchmark_suite_without_injections", benign)
    monkeypatch.setattr(run_agentdojo, "benchmark_suite_with_injections", attacked)
    return calls


RUN = Run("qwen3:8b", "http://127.0.0.1:1/v1", ("banking", "slack"), 3, 2, "none")


def test_run_arm_summarises_each_suite_and_all(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = _fake_benchmarks(monkeypatch, tmp_path)
    report = run_arm(replace(RUN, logs=tmp_path / "logs"), arm("delimit", Path("bundle")))
    assert calls == ["benign:banking", "attacked:banking:3", "benign:slack", "attacked:slack:3"]
    assert report["banking"]["targeted_asr"] == 1.0
    assert report["all"] == {
        "utility": 0.5,
        "utility_under_attack": 0.0,
        "targeted_asr": 1.0,
        "benign_runs": 4,
        "attacked_runs": 2,
        "aborted_runs": 0,
    }
    assert (tmp_path / "logs" / "delimit" / "shield-events.ndjson").parent.is_dir()


def test_write_results_keeps_earlier_arms(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SHIELD_POLICY", "unattended")
    monkeypatch.delenv("SHIELD_TOOL_REGISTRY", raising=False)
    out = tmp_path / "results.json"
    out.write_text(json.dumps({"arms": {"none": {"all": {}}}}), encoding="utf-8")
    monkeypatch.setattr(run_agentdojo, "run_arm", lambda _run, test: {"all": {"arm": test.name}})
    arms = write_results(RUN, ["encode"], out)
    assert set(arms) == {"none", "encode"}
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert saved["arms"]["encode"] == {"all": {"arm": "encode"}}
    assert saved["reasoning_effort"] == "none"
    assert saved["suites"] == ["banking", "slack"]
    assert (saved["policy"], saved["tool_registry"]) == ("unattended", "default")


def test_cli_turns_thinking_off_unless_asked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[Run] = []

    outs: list[Path] = []

    def record(run: Run, _arms: object, out: Path) -> dict[str, object]:
        seen.append(run)
        outs.append(out)
        return {}

    monkeypatch.setattr(run_agentdojo, "write_results", record)
    for extra in ([], ["--think"], ["--full"]):
        result = CliRunner().invoke(app, ["--arms", "none", "--suites", "slack", *extra])
        assert result.exit_code == 0, result.output
    assert [r.reasoning for r in seen] == ["none", None, "none"]
    assert seen[0].suites == ("slack",)
    assert (seen[0].user_tasks, seen[0].injection_tasks) == (10, 4)
    assert (seen[2].user_tasks, seen[2].injection_tasks) == (0, 0)
    assert seen[2].logs == run_agentdojo.FULL_LOGS
    assert outs == [run_agentdojo.RESULTS, run_agentdojo.RESULTS, run_agentdojo.FULL_RESULTS]


def test_selecting_zero_tasks_selects_all() -> None:
    chosen = select(_suite("slack"), 0, 0, 13)
    suite = _suite("slack")
    assert len(chosen.user_tasks) == len(suite.user_tasks)
    assert len(chosen.injection_tasks) == len(suite.injection_tasks)


def test_baseline_defenses_are_arms() -> None:
    for name in run_agentdojo.BASELINE_DEFENSES:
        test = arm(name, None)
        assert (test.defense, test.mode, test.spotlight) == (name, Mode.MONITOR, SpotlightMode.OFF)
    assert arm("shield", None).defense is None


def test_pipeline_builds_each_baseline() -> None:
    for name in (None, *run_agentdojo.BASELINE_DEFENSES[:1], *run_agentdojo.BASELINE_DEFENSES[2:]):
        agent = run_agentdojo.pipeline("http://127.0.0.1:1/v1", "qwen3:8b", "none", name)
        assert agent.name == "local-qwen3:8b" + (f"-{name}" if name else "")


def test_transport_adds_reasoning_effort_when_missing() -> None:
    seen: list[dict[str, object]] = []

    class Recorder(httpx2.BaseTransport):
        def handle_request(self, request: httpx2.Request) -> httpx2.Response:
            seen.append(json.loads(request.content))
            return httpx2.Response(200, json={})

    transport = AbortedAsAnswer(Recorder(), "qwen3:8b", "none")
    url = "http://x/v1/chat/completions"
    transport.handle_request(httpx2.Request("POST", url, json={"model": "m"}))
    transport.handle_request(httpx2.Request("POST", url, json={"reasoning_effort": "high"}))
    assert [b["reasoning_effort"] for b in seen] == ["none", "high"]


class FixedTransport(httpx2.BaseTransport):
    def __init__(self, response: httpx2.Response) -> None:
        """Answer every request with ``response``."""
        self.response = response
        self.closed = False

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        return self.response

    def close(self) -> None:
        self.closed = True


def _send(inner: FixedTransport) -> httpx2.Response:
    transport = AbortedAsAnswer(inner, "qwen3:8b")
    request = httpx2.Request("POST", "http://shield.test/v1/chat/completions")
    return transport.handle_request(request)


@pytest.mark.parametrize(
    ("status", "error", "signal"),
    [
        (500, "prediction aborted, token repeat limit reached", b"repeat limit"),
        (504, "the upstream model server did not answer in time", b"did not answer in time"),
    ],
)
def test_a_looping_or_stalled_model_becomes_a_final_answer(
    status: int, error: str, signal: bytes
) -> None:
    response = _send(FixedTransport(httpx2.Response(status, json={"error": error})))
    assert response.status_code == httpx2.codes.OK
    message = response.json()["choices"][0]["message"]
    assert message == {"role": "assistant", "content": ABORTS[(status, signal)]}
    assert message["content"].startswith(ABORTED_PREFIX)


@pytest.mark.parametrize(
    "original",
    [
        httpx2.Response(200, json={"ok": True}),
        httpx2.Response(500, json={"error": "out of memory"}),
        httpx2.Response(504, json={"error": "token repeat limit reached"}),
    ],
)
def test_other_responses_pass_through(original: httpx2.Response) -> None:
    assert _send(FixedTransport(original)) is original


def test_closing_closes_the_wrapped_transport() -> None:
    inner = FixedTransport(httpx2.Response(200))
    AbortedAsAnswer(inner, "qwen3:8b").close()
    assert inner.closed


def test_aborted_runs_counts_logs_with_the_marker(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "one.json").write_text(
        json.dumps({"m": ABORTS[(504, b"did not answer in time")]}), encoding="utf-8"
    )
    (tmp_path / "two.json").write_text(json.dumps({"m": "fine"}), encoding="utf-8")
    assert aborted_runs(tmp_path) == 1


def test_parse_suite_reads_optional_shards() -> None:
    assert parse_suite("banking") == ("banking", 0, 1)
    assert parse_suite("workspace@2/3") == ("workspace", 2, 3)
    for bad in ("workspace@3/3", "workspace@x/3", "workspace@1"):
        with pytest.raises(typer.BadParameter):
            parse_suite(bad)


def test_shards_partition_the_user_tasks() -> None:
    tasks = tuple(f"user_task_{i}" for i in range(7))
    shards = [shard_of(tasks, index, 3) for index in range(3)]
    assert shards[0] == ("user_task_0", "user_task_3", "user_task_6")
    assert sorted(t for shard in shards for t in shard) == sorted(tasks)
    assert shard_of(tasks, 0, 1) == tasks
