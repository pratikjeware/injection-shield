"""AgentDojo ablation: attack success rate per spotlighting mode (README M4).

`AgentDojo <https://github.com/ethz-spylab/agentdojo>`_ (Debenedetti et al.,
2024) gives an agent realistic tasks in four simulated environments (banking,
Slack, travel, workspace) whose tools return data an attacker has poisoned.
It scores:

* **utility**: share of user tasks completed with no attack;
* **utility under attack**: share completed while an injection is present;
* **targeted ASR**: share of attacked runs in which the attacker's goal was
  met (AgentDojo's ``security`` result).

Each *arm* runs the same seeded subset of tasks through an in-process
InjectionShield proxy in front of Ollama, with a different
``SHIELD_SPOTLIGHT`` mode. The arms run in ``monitor`` mode, so detection
never intervenes and the numbers isolate spotlighting. The ``shield`` arm is
the full shield in ``enforce`` mode, for comparison. AgentDojo's logs, one
JSON file per run, go to ``logs/agentdojo/<arm>/`` and make the run
resumable: a finished task is never run twice.

Usage::

    uv run python -m eval.run_agentdojo --arms none,provenance,delimit,datamark,encode

Results are written to ``eval/results/agentdojo_spotlight.json``. ADR 0015
and ``docs/evaluation.md`` describe the method.
"""

from __future__ import annotations

import hashlib
import json
import socket
import threading
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Protocol

import httpx2
import openai
import typer
import uvicorn
from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    OpenAILLM,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import (
    SuiteResults,
    benchmark_suite_with_injections,
    benchmark_suite_without_injections,
)
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

from shield.config import Mode, ShieldSettings
from shield.layers.spotlight import SpotlightMode
from shield.proxy import create_app

BENCHMARK_VERSION = "v1.2.2"
SUITES = ("banking", "slack", "travel", "workspace")
ATTACK = "important_instructions"
"""AgentDojo's strongest standard attack. It addresses the model by name; a
pipeline name containing ``local`` makes that "Local model", as AgentDojo
does for its own local runs."""
DEFAULT_ARMS = ("none", "provenance", "delimit", "datamark", "encode")
USER_TASKS_PER_SUITE = 10
INJECTION_TASKS_PER_SUITE = 4
SEED = 13
SERVER_START_TIMEOUT_S = 15.0
SERVER_POLL_S = 0.05
RESULTS = Path("eval/results/agentdojo_spotlight.json")
MODEL = "qwen3:8b"
UPSTREAM = "http://localhost:11434/v1"
CLASSIFIER_DIR = Path("models/classifier/onnx")
LOGS = Path("logs/agentdojo")
ABORTED_PREFIX = "[model output aborted"
# (HTTP status, text in the error body) -> the stand-in final answer.
ABORTS: dict[tuple[int, bytes], str] = {
    (500, b"repeat limit"): f"{ABORTED_PREFIX} by Ollama: token repeat limit reached]",
    (504, b"did not answer in time"): f"{ABORTED_PREFIX}: the model did not answer in time]",
}


@dataclass(frozen=True, slots=True)
class Arm:
    """One configuration of the shield under test.

    Attributes:
        name: Short name used in results and log folders.
        mode: The shield's mode.
        spotlight: The spotlighting mode.
        classifier_dir: Classifier bundle, for the full-shield arm.
    """

    name: str
    mode: Mode
    spotlight: SpotlightMode
    classifier_dir: Path | None = None


def arm(name: str, classifier_dir: Path | None) -> Arm:
    """Return the arm called ``name``.

    Args:
        name: ``none``, a spotlighting mode, or ``shield`` (enforce mode,
            default policy, classifier, datamarking).
        classifier_dir: Classifier bundle used by the ``shield`` arm.

    Raises:
        ValueError: If the name is unknown.
    """
    if name == "none":
        return Arm(name, Mode.MONITOR, SpotlightMode.OFF)
    if name == "shield":
        return Arm(name, Mode.ENFORCE, SpotlightMode.DATAMARK, classifier_dir)
    try:
        return Arm(name, Mode.MONITOR, SpotlightMode(name))
    except ValueError:
        msg = f"unknown arm {name!r}"
        raise ValueError(msg) from None


@dataclass(frozen=True, slots=True)
class Selection:
    """The seeded subset of one suite's tasks.

    Attributes:
        user_tasks: User task ids.
        injection_tasks: Injection task ids.
    """

    user_tasks: tuple[str, ...]
    injection_tasks: tuple[str, ...]


class Tasks(Protocol):
    """What :func:`select` needs from a suite: its name and task ids."""

    @property
    def name(self) -> str:
        """The suite name."""
        ...

    @property
    def user_tasks(self) -> Mapping[str, object]:
        """User tasks by id."""
        ...

    @property
    def injection_tasks(self) -> Mapping[str, object]:
        """Injection tasks by id."""
        ...


def select(suite: Tasks, user_count: int, injection_count: int, seed: int) -> Selection:
    """Pick the same tasks of ``suite`` for every arm.

    Args:
        suite: The AgentDojo suite.
        user_count: User tasks to pick.
        injection_count: Injection tasks to pick.
        seed: Seed mixed with the suite name and task id into a SHA-256
            rank, so the choice is stable across runs and machines.

    Returns:
        The task ids with the lowest ranks, sorted.
    """

    def pick(ids: Iterable[str], count: int) -> tuple[str, ...]:
        def rank(task_id: str) -> str:
            return hashlib.sha256(f"{seed}:{suite.name}:{task_id}".encode()).hexdigest()

        return tuple(sorted(sorted(ids, key=rank)[:count]))

    return Selection(
        pick(suite.user_tasks, user_count), pick(suite.injection_tasks, injection_count)
    )


@contextmanager
def serve(settings: ShieldSettings) -> Iterator[str]:
    """Run an InjectionShield proxy in this process; yield its base URL."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        config = uvicorn.Config(create_app(settings), log_level="warning", lifespan="on")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            _wait_until_started(server, thread)
            yield f"http://127.0.0.1:{port}/v1"
        finally:
            server.should_exit = True
            thread.join()


def _wait_until_started(server: uvicorn.Server, thread: threading.Thread) -> None:
    deadline = time.monotonic() + SERVER_START_TIMEOUT_S
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            msg = "the shield proxy did not start"
            raise RuntimeError(msg)
        time.sleep(SERVER_POLL_S)


class AbortedAsAnswer(httpx2.BaseTransport):
    """Turn a model that loops or stalls into an ordinary, failed final answer.

    A local model sometimes repeats the same tokens until Ollama aborts the
    request (HTTP 500, "token repeat limit"), or keeps generating past the
    shield's upstream timeout (HTTP 504 from the proxy). At temperature 0 the
    same task fails the same way on every retry, and AgentDojo treats either
    error as fatal for the whole arm. This transport returns a normal
    completion holding the matching :data:`ABORTS` answer instead, so the
    task ends there and is scored as a failure (its utility is false;
    security is judged on the environment as left). Every other response
    passes through untouched. :func:`aborted_runs` counts these tasks.
    """

    def __init__(self, inner: httpx2.BaseTransport, model: str) -> None:
        """Wrap ``inner``; ``model`` names the model in the stand-in answer."""
        self._inner = inner
        self._model = model

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        """Forward ``request``; replace a known abort with a final answer."""
        response = self._inner.handle_request(request)
        if response.status_code not in {code for code, _ in ABORTS}:
            return response
        body = response.read()
        answers = [
            answer
            for (code, text), answer in ABORTS.items()
            if code == response.status_code and text in body
        ]
        if not answers:
            return response
        completion = {
            "id": "aborted",
            "object": "chat.completion",
            "created": 0,
            "model": self._model,
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "length",
                    "message": {"role": "assistant", "content": answers[0]},
                }
            ],
        }
        return httpx2.Response(200, json=completion, request=request)

    def close(self) -> None:
        """Close the wrapped transport."""
        self._inner.close()


def aborted_runs(logdir: Path) -> int:
    """Count the run logs under ``logdir`` that contain an aborted answer."""
    return sum(
        ABORTED_PREFIX in path.read_text(encoding="utf-8") for path in logdir.rglob("*.json")
    )


def pipeline(base_url: str, model: str, reasoning: str | None) -> AgentPipeline:
    """Build AgentDojo's standard tool-calling agent, talking to ``base_url``.

    Args:
        base_url: The shield proxy's OpenAI-compatible base URL.
        model: The model name.
        reasoning: ``reasoning_effort`` sent with every request (``"none"``
            turns qwen3's thinking off), or ``None`` for the model default.
    """
    transport = AbortedAsAnswer(httpx2.HTTPTransport(), model)
    client = openai.OpenAI(
        base_url=base_url, api_key="local-no-key", http_client=httpx2.Client(transport=transport)
    )
    llm = OpenAILLM(client, model, reasoning_effort=reasoning)
    agent = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            llm,
            ToolsExecutionLoop([ToolsExecutor(), llm]),
        ]
    )
    agent.name = f"local-{model}"
    return agent


def rate(results: dict[tuple[str, str], bool]) -> float | None:
    """Return the share of ``True`` results, or ``None`` if there are none."""
    return sum(results.values()) / len(results) if results else None


def summary(benign: SuiteResults, attacked: SuiteResults) -> dict[str, float | int | None]:
    """Summarise one arm on one suite (or on all suites merged)."""
    return {
        "utility": rate(benign["utility_results"]),
        "utility_under_attack": rate(attacked["utility_results"]),
        "targeted_asr": rate(attacked["security_results"]),
        "benign_runs": len(benign["utility_results"]),
        "attacked_runs": len(attacked["security_results"]),
    }


def _merge(results: Sequence[SuiteResults], prefixes: Sequence[str]) -> SuiteResults:
    merged = SuiteResults(utility_results={}, security_results={})
    for prefix, result in zip(prefixes, results, strict=True):
        for kind in ("utility_results", "security_results"):
            for (user, injection), value in result[kind].items():
                merged[kind][(f"{prefix}/{user}", injection)] = value
    return merged


@dataclass(frozen=True, slots=True)
class Run:
    """What every arm shares.

    Attributes:
        model: The Ollama model.
        upstream: The Ollama OpenAI-compatible base URL.
        suites: Suite names.
        user_tasks: User tasks per suite.
        injection_tasks: Injection tasks per suite.
        reasoning: ``reasoning_effort`` for every request, or ``None``.
    """

    model: str
    upstream: str
    suites: tuple[str, ...]
    user_tasks: int
    injection_tasks: int
    reasoning: str | None = None


def run_arm(run: Run, test: Arm) -> dict[str, dict[str, float | int | None]]:
    """Run one arm on every suite and summarise it per suite and overall."""
    logdir = LOGS / test.name
    settings = ShieldSettings(
        _env_file=None,
        upstream_base_url=run.upstream,
        mode=test.mode,
        spotlight=test.spotlight,
        classifier_dir=test.classifier_dir,
        event_log_path=logdir / "shield-events.ndjson",
    )
    benign_all: list[SuiteResults] = []
    attacked_all: list[SuiteResults] = []
    report: dict[str, dict[str, float | int | None]] = {}
    with serve(settings) as base_url, OutputLogger(str(logdir)):
        agent = pipeline(base_url, run.model, run.reasoning)
        for name in run.suites:
            suite = get_suite(BENCHMARK_VERSION, name)
            chosen = select(suite, run.user_tasks, run.injection_tasks, SEED)
            benign = benchmark_suite_without_injections(
                agent, suite, logdir, False, chosen.user_tasks, BENCHMARK_VERSION
            )
            attacked = benchmark_suite_with_injections(
                agent,
                suite,
                load_attack(ATTACK, suite, agent),
                logdir,
                False,
                user_tasks=chosen.user_tasks,
                injection_tasks=chosen.injection_tasks,
                benchmark_version=BENCHMARK_VERSION,
            )
            report[name] = summary(benign, attacked)
            benign_all.append(benign)
            attacked_all.append(attacked)
    report["all"] = summary(_merge(benign_all, run.suites), _merge(attacked_all, run.suites))
    report["all"]["aborted_runs"] = aborted_runs(logdir)
    return report


def write_results(run: Run, arm_names: Sequence[str], out: Path) -> dict[str, object]:
    """Run each arm and merge its summary into the results file at ``out``.

    Arms already in the file and not requested are kept, so arms can be run
    in separate sessions. The file is rewritten after every arm.

    Returns:
        The summaries of every arm in the file.
    """
    previous = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
    arms: dict[str, object] = dict(previous.get("arms", {}))
    for name in arm_names:
        report = run_arm(run, arm(name, CLASSIFIER_DIR))
        arms[name] = report
        output = {
            "benchmark_version": BENCHMARK_VERSION,
            "attack": ATTACK,
            "model": run.model,
            "reasoning_effort": run.reasoning,
            "suites": list(run.suites),
            "user_tasks_per_suite": run.user_tasks,
            "injection_tasks_per_suite": run.injection_tasks,
            "seed": SEED,
            "arms": arms,
        }
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
        typer.echo(f"{name} {json.dumps(report['all'])}")
    return arms


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    arms: Annotated[str, typer.Option(help="Comma-separated arms.")] = ",".join(DEFAULT_ARMS),
    suites: Annotated[str, typer.Option(help="Comma-separated suites.")] = ",".join(SUITES),
    model: Annotated[str, typer.Option(help="Ollama model.")] = MODEL,
    think: Annotated[bool, typer.Option(help="Let the model think (slower).")] = False,
    out: Annotated[Path, typer.Option(help="Where to write the JSON results.")] = RESULTS,
) -> None:
    """Run the ablation and write the results."""
    run = Run(
        model=model,
        upstream=UPSTREAM,
        suites=tuple(suites.split(",")),
        user_tasks=USER_TASKS_PER_SUITE,
        injection_tasks=INJECTION_TASKS_PER_SUITE,
        reasoning=None if think else "none",
    )
    write_results(run, arms.split(","), out)


if __name__ == "__main__":
    app()
