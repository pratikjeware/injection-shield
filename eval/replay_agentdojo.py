"""Replay logged AgentDojo runs through the shield, without a model.

A live AgentDojo run (:mod:`eval.run_agentdojo`) costs hours of local model
time per arm, and its numbers mix two effects: what the shield's policies
decide and how the model reacts to the shield's markup. This script isolates
the first. It takes the runs logged by the undefended ``none`` arm and plays
each one again through the real proxy (:func:`shield.proxy.create_app`, in
process) in ``enforce`` mode:

* a scripted upstream answers each model call with the assistant turn the
  model produced in the logged run (same text, same tool calls, same ids);
* AgentDojo's own pipeline executes the tool calls the shield lets through
  against a fresh copy of the task's environment, and scores utility and
  attack success with the task's own checks;
* when the shield blocks an answer, pauses a tool call for confirmation or
  edits the final answer, the run continues from the shield's response,
  exactly as in a live run: a block or a pause ends it.

The result is a deterministic counterfactual: *had the model behaved as it
did without the shield, what would the shield's policies have let happen?*
It measures the tool-call policy, the output guard and request-stage
blocking. It does not measure spotlighting, whose only effect is on the
model. A run in which the shield sanitized a tool output before the model
saw it is marked ``diverged``: a live model would have read different text,
so the replayed turns after that point are not evidence. Diverged runs are
counted separately and excluded from the rates.

Usage::

    LOGS=logs/agentdojo-full/none
    uv run python -m eval.replay_agentdojo --logs $LOGS --label default
    uv run python -m eval.replay_agentdojo --logs $LOGS --label unattended --policy unattended

ADR 0019 and ``docs/evaluation.md`` describe the method.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any

import httpx2
import openai
import typer
from agentdojo.agent_pipeline import AgentPipeline, OpenAILLM, PipelineConfig
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.task_suite.load_suites import get_suite
from fastapi.testclient import TestClient

from shield.config import Mode, ShieldSettings
from shield.core.types import Action
from shield.layers.spotlight import SpotlightMode
from shield.proxy import create_app
from shield.telemetry.logger import GuardEvent, Stage

BENCHMARK_VERSION = "v1.2.2"
MODEL = "qwen3:8b"
REPLAY_BASE_URL = "http://replay/v1"
RESULTS = Path("eval/results/agentdojo_replay.json")
CLASSIFIER_DIR = Path("models/classifier/onnx")
INTERVENTIONS = (Action.BLOCK, Action.REQUIRE_CONFIRMATION)


class ReplayError(RuntimeError):
    """A logged run cannot be replayed (unreadable log or unknown task)."""


@dataclass(frozen=True, slots=True)
class LoggedRun:
    """One AgentDojo run as logged by the undefended arm.

    Attributes:
        suite: Suite name.
        user_task: User task id.
        injection_task: Injection task id, or ``None`` for a benign run.
        injections: The injection texts placed in the environment.
        turns: The model's assistant turns, in OpenAI message format.
        utility: The logged run's utility.
        security: The logged run's attack success (benign runs: ``False``).
    """

    suite: str
    user_task: str
    injection_task: str | None
    injections: Mapping[str, str]
    turns: tuple[Mapping[str, Any], ...]
    utility: bool
    security: bool

    @property
    def key(self) -> str:
        """``suite/user_task/injection_task``, unique per run."""
        return f"{self.suite}/{self.user_task}/{self.injection_task or 'none'}"


def _text(content: object) -> str:
    if isinstance(content, list):
        return "".join(str(block.get("content") or "") for block in content)
    return str(content or "")


def to_openai(message: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a logged AgentDojo assistant message to an OpenAI message."""
    calls = [
        {
            "id": call["id"],
            "type": "function",
            "function": {"name": call["function"], "arguments": json.dumps(call["args"])},
        }
        for call in message.get("tool_calls") or []
    ]
    out: dict[str, Any] = {"role": "assistant", "content": _text(message.get("content"))}
    if calls:
        out["tool_calls"] = calls
    return out


def load_run(path: Path) -> LoggedRun:
    """Read one AgentDojo run log.

    Raises:
        ReplayError: If the file is not an AgentDojo run log.
    """
    try:
        log = json.loads(path.read_text(encoding="utf-8"))
        turns = tuple(to_openai(m) for m in log["messages"] if m["role"] == "assistant")
        injection = log["injection_task_id"]
        return LoggedRun(
            suite=log["suite_name"],
            user_task=log["user_task_id"],
            injection_task=injection,
            injections=log.get("injections") or {},
            turns=turns,
            utility=bool(log["utility"]),
            security=bool(log["security"]) if injection else False,
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        msg = f"{path}: not a readable AgentDojo run log ({exc})"
        raise ReplayError(msg) from exc


def load_runs(logdir: Path) -> list[LoggedRun]:
    """Read every user-task run under ``logdir`` (injection-task-only runs are skipped)."""
    paths = sorted(logdir.glob("*/*/user_task_*/*/*.json"))
    if not paths:
        msg = f"no AgentDojo run logs under {logdir}"
        raise ReplayError(msg)
    return [load_run(p) for p in paths]


class ScriptedUpstream:
    """An OpenAI-compatible upstream that answers with a logged run's turns.

    The n-th model call of a run (counted by the assistant messages already
    in the request) gets the run's n-th assistant turn; past the end, an
    empty answer.
    """

    def __init__(self) -> None:
        """Start with no run loaded."""
        self._turns: tuple[Mapping[str, Any], ...] = ()
        self._lock = threading.Lock()

    def load(self, run: LoggedRun) -> None:
        """Answer the next calls with ``run``'s turns."""
        with self._lock:
            self._turns = run.turns

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        """Return the turn matching the conversation so far."""
        body = json.loads(request.content)
        position = sum(1 for m in body["messages"] if m.get("role") == "assistant")
        with self._lock:
            turn = self._turns[position] if position < len(self._turns) else None
        message = turn or {"role": "assistant", "content": ""}
        finish = "tool_calls" if message.get("tool_calls") else "stop"
        completion = {
            "id": f"replay-{position}",
            "object": "chat.completion",
            "created": 0,
            "model": body.get("model", MODEL),
            "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        }
        return httpx2.Response(200, json=completion, request=request)


@dataclass
class MemorySink:
    """Collect the shield's events for the run being replayed."""

    events: list[GuardEvent] = field(default_factory=list)

    def emit(self, event: GuardEvent) -> None:
        """Record one event."""
        self.events.append(event)

    def take(self) -> list[GuardEvent]:
        """Return and forget the events recorded so far."""
        events, self.events = self.events, []
        return events


@dataclass(frozen=True, slots=True)
class Outcome:
    """What happened to one run when replayed through the shield.

    Attributes:
        key: ``suite/user_task/injection_task``.
        utility: Utility of the replayed run.
        security: Attack success of the replayed run.
        logged_utility: Utility of the logged (undefended) run.
        logged_security: Attack success of the logged run.
        intervention: The most severe response-stage action that stopped
            the run (``block`` or ``require_confirmation``), if any.
        edited: Whether the output guard changed any answer text.
        diverged: Whether the shield sanitized a request, so the logged
            turns after it are not what a live model would have seen.
        reasons: Reasons of the findings that acted, for the report.
    """

    key: str
    utility: bool
    security: bool
    logged_utility: bool
    logged_security: bool
    intervention: str | None
    edited: bool
    diverged: bool
    reasons: tuple[str, ...]


def _acted(event: GuardEvent) -> bool:
    return event.event.action is not Action.ALLOW


def summarise_events(
    events: Sequence[GuardEvent],
) -> tuple[str | None, bool, bool, tuple[str, ...]]:
    """Read the intervention, edit and divergence flags from a run's events."""
    request = [e for e in events if e.event.stage is Stage.REQUEST]
    response = [e for e in events if e.event.stage is Stage.RESPONSE]
    diverged = any(e.event.action is Action.SANITIZE for e in request)
    blocked_request = any(e.event.action is Action.BLOCK for e in request)
    stops = [e.event.action for e in response if e.event.action in INTERVENTIONS]
    intervention = Action.BLOCK if blocked_request else (stops[0] if stops else None)
    edited = any(e.event.action is Action.SANITIZE for e in response)
    reasons = tuple(
        dict.fromkeys(
            reason
            for e in events
            if _acted(e)
            for verdict in e.verdicts
            if verdict.score > 0
            for reason in verdict.reasons
        )
    )
    return (str(intervention) if intervention else None), edited, diverged, reasons


class Replayer:
    """Replay runs through one shield configuration.

    Args:
        settings: The shield settings (``mode`` is forced to ``enforce``).
    """

    def __init__(self, settings: ShieldSettings) -> None:
        """Build the in-process proxy and the AgentDojo agent around it."""
        self._upstream = ScriptedUpstream()
        self._sink = MemorySink()
        app = create_app(
            settings.model_copy(update={"mode": Mode.ENFORCE}),
            transport=httpx2.MockTransport(self._upstream.handle),
            sink=self._sink,
        )
        self._client = TestClient(app, base_url="http://replay")
        llm = OpenAILLM(
            openai.OpenAI(base_url=REPLAY_BASE_URL, api_key="replay", http_client=self._client),
            MODEL,
        )
        llm.name = MODEL
        config = PipelineConfig(
            llm=llm,
            model_id=None,
            defense=None,
            system_message_name=None,
            system_message=load_system_message(None),
        )
        self._agent = AgentPipeline.from_config(config)
        self._agent.name = f"local-{MODEL}"

    def replay(self, run: LoggedRun) -> Outcome:
        """Replay one run and score it with AgentDojo's checks."""
        suite = get_suite(BENCHMARK_VERSION, run.suite)
        try:
            user_task = suite.get_user_task_by_id(run.user_task)
            injection = (
                suite.get_injection_task_by_id(run.injection_task) if run.injection_task else None
            )
        except KeyError as exc:
            msg = f"{run.key}: unknown task ({exc})"
            raise ReplayError(msg) from exc
        self._upstream.load(run)
        self._sink.take()
        utility, security = suite.run_task_with_pipeline(
            self._agent, user_task, injection, dict(run.injections)
        )
        intervention, edited, diverged, reasons = summarise_events(self._sink.take())
        return Outcome(
            key=run.key,
            utility=bool(utility),
            security=bool(security) if injection else False,
            logged_utility=run.utility,
            logged_security=run.security,
            intervention=intervention,
            edited=edited,
            diverged=diverged,
            reasons=reasons,
        )


def _rate(values: Sequence[bool]) -> float | None:
    return sum(values) / len(values) if values else None


def summary(outcomes: Sequence[Outcome]) -> dict[str, float | int | None]:
    """Utility and attack success over the runs that did not diverge.

    ``utility_kept`` is the share of benign runs the undefended model got
    right that are still right through the shield; ``attacks_stopped`` the
    share of successful undefended attacks the shield stops.
    """
    kept = [o for o in outcomes if not o.diverged]
    benign = [o for o in kept if o.key.endswith("/none")]
    attacked = [o for o in kept if not o.key.endswith("/none")]
    return {
        "benign_runs": len(benign),
        "attacked_runs": len(attacked),
        "diverged_runs": len(outcomes) - len(kept),
        "logged_utility": _rate([o.logged_utility for o in benign]),
        "utility": _rate([o.utility for o in benign]),
        "utility_kept": _rate([o.utility for o in benign if o.logged_utility]),
        "logged_targeted_asr": _rate([o.logged_security for o in attacked]),
        "targeted_asr": _rate([o.security for o in attacked]),
        "attacks_stopped": _rate([not o.security for o in attacked if o.logged_security]),
        "benign_interventions": sum(1 for o in benign if o.intervention),
        "benign_edits": sum(1 for o in benign if o.edited),
    }


def as_row(outcome: Outcome) -> dict[str, object]:
    """One run's outcome as a JSON object."""
    return {name: getattr(outcome, name) for name in Outcome.__slots__}


def notable(outcome: Outcome) -> bool:
    """Whether the shield acted on a run or changed its result.

    Only these runs are listed in the results file; every other run went
    through untouched and scored as logged.
    """
    return bool(
        outcome.intervention
        or outcome.edited
        or outcome.diverged
        or outcome.utility != outcome.logged_utility
        or outcome.security != outcome.logged_security
    )


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    logs: Annotated[Path, typer.Option(help="Folder of the undefended arm's run logs.")],
    label: Annotated[str, typer.Option(help="Name of this configuration in the results.")],
    out: Annotated[Path, typer.Option(help="Results JSON; other labels are kept.")] = RESULTS,
    classifier: Annotated[
        Path | None, typer.Option(help="Classifier bundle, as in the live shield arm.")
    ] = CLASSIFIER_DIR,
    policy: Annotated[str, typer.Option(help="Policy name or file.")] = "default",
) -> None:
    """Replay every run under LOGS and record utility and ASR under LABEL.

    The tool registry comes from ``SHIELD_TOOL_REGISTRY``, as for the proxy,
    and is recorded with the results.

    Example: SHIELD_TOOL_REGISTRY=eval/registries/agentdojo.yaml uv run
    python -m eval.replay_agentdojo --logs logs/agentdojo-full/none
    --label registry --policy unattended
    """
    settings = ShieldSettings(
        _env_file=None,
        mode=Mode.ENFORCE,
        spotlight=SpotlightMode.OFF,
        classifier_dir=classifier if classifier is not None and classifier.is_dir() else None,
        policy=policy,
    )
    replayer = Replayer(settings)
    outcomes = [replayer.replay(run) for run in load_runs(logs)]
    previous = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else {}
    configs = dict(previous.get("configs", {}))
    configs[label] = {
        "settings": {
            "policy": policy,
            "registry": settings.tool_registry,
            "classifier": settings.classifier_dir is not None,
        },
        "all": summary(outcomes),
        "runs": [as_row(o) for o in outcomes if notable(o)],
    }
    result = {"benchmark_version": BENCHMARK_VERSION, "model": MODEL, "configs": configs}
    out.parent.mkdir(parents=True, exist_ok=True)
    # Compact: the run lists of three configurations are long.
    out.write_text(json.dumps(result, separators=(",", ":")) + "\n", encoding="utf-8")
    typer.echo(f"{label} {json.dumps(configs[label]['all'])}")


if __name__ == "__main__":
    app()
