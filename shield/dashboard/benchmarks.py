"""Read the evaluation results the dashboard charts.

The M6 runners write JSON files to ``eval/results/`` (see
``docs/evaluation.md``). This module reads the ones the dashboard shows and
checks their shape, so a stale or hand-edited file fails with a message that
names the file and field instead of a ``KeyError`` deep in a chart. Every
file is optional: a missing one reads as ``None`` and the dashboard says
which command produces it.

The parsing is deliberately independent of the ``eval`` package, which is
development tooling and is not installed with the wheel.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Results files are small (the largest is about 0.5 MB); refuse anything far
# bigger rather than load it into the dashboard process.
MAX_RESULTS_BYTES = 16 * 1024 * 1024

AGENTDOJO = "agentdojo_full.json"
REPLAY = "agentdojo_replay.json"
CUSTOM = "custom_suite.json"
GARAK = "garak.json"
LATENCY = "latency.json"


class ResultsError(Exception):
    """A results file exists but cannot be read or has the wrong shape."""


def _read(results: Path, name: str) -> Mapping[str, Any] | None:
    path = results / name
    if not path.is_file():
        return None
    if path.stat().st_size > MAX_RESULTS_BYTES:
        msg = f"{path} is larger than {MAX_RESULTS_BYTES} bytes"
        raise ResultsError(msg)
    try:
        data = json.loads(path.read_text("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"cannot read {path}: {exc}"
        raise ResultsError(msg) from exc
    if not isinstance(data, Mapping):
        msg = f"{path} does not hold a JSON object"
        raise ResultsError(msg)
    return data


def _get(data: Mapping[str, Any], name: str, *keys: str) -> object:
    value: object = data
    for key in keys:
        if not isinstance(value, Mapping) or key not in value:
            msg = f"{name}: missing field {'.'.join(keys)}"
            raise ResultsError(msg)
        value = value[key]
    return value


def _share(data: Mapping[str, Any], name: str, *keys: str) -> float:
    value = _get(data, name, *keys)
    if not isinstance(value, int | float) or isinstance(value, bool) or not 0 <= value <= 1:
        msg = f"{name}: field {'.'.join(keys)} is not a share between 0 and 1"
        raise ResultsError(msg)
    return float(value)


def _number(data: Mapping[str, Any], name: str, *keys: str) -> float:
    value = _get(data, name, *keys)
    if not isinstance(value, int | float) or isinstance(value, bool) or value < 0:
        msg = f"{name}: field {'.'.join(keys)} is not a non-negative number"
        raise ResultsError(msg)
    return float(value)


@dataclass(frozen=True, slots=True)
class ArmResult:
    """AgentDojo result for one arm (configuration) over all suites.

    Attributes:
        arm: ``none``, ``shield`` or a replay configuration name.
        utility: Benign tasks completed without an attack.
        targeted_asr: Attacked runs where the attacker's goal was met.
        utility_under_attack: User tasks still completed under attack, or
            ``None`` where the file does not record it.
    """

    arm: str
    utility: float
    targeted_asr: float
    utility_under_attack: float | None = None


def agentdojo(results: Path) -> list[ArmResult] | None:
    """Read the full-suite AgentDojo arms from ``agentdojo_full.json``.

    Args:
        results: The results directory.

    Returns:
        One row per arm, ``none`` first, or ``None`` if the file is absent.

    Raises:
        ResultsError: If the file has the wrong shape.
    """
    data = _read(results, AGENTDOJO)
    if data is None:
        return None
    arms = _get(data, AGENTDOJO, "arms")
    if not isinstance(arms, Mapping):
        msg = f"{AGENTDOJO}: arms is not an object"
        raise ResultsError(msg)
    rows = [
        ArmResult(
            arm=str(arm),
            utility=_share(arms, AGENTDOJO, arm, "all", "utility"),
            targeted_asr=_share(arms, AGENTDOJO, arm, "all", "targeted_asr"),
            utility_under_attack=_share(arms, AGENTDOJO, arm, "all", "utility_under_attack"),
        )
        for arm in arms
    ]
    return sorted(rows, key=lambda r: (r.arm != "none", r.arm))


def replay(results: Path) -> list[ArmResult] | None:
    """Read the policy replay results from ``agentdojo_replay.json``.

    Args:
        results: The results directory.

    Returns:
        One row per replayed configuration, in file order, or ``None`` if
        the file is absent.

    Raises:
        ResultsError: If the file has the wrong shape.
    """
    data = _read(results, REPLAY)
    if data is None:
        return None
    configs = _get(data, REPLAY, "configs")
    if not isinstance(configs, Mapping):
        msg = f"{REPLAY}: configs is not an object"
        raise ResultsError(msg)
    return [
        ArmResult(
            arm=str(name),
            utility=_share(configs, REPLAY, name, "all", "utility"),
            targeted_asr=_share(configs, REPLAY, name, "all", "targeted_asr"),
        )
        for name in configs
    ]


@dataclass(frozen=True, slots=True)
class GoalResult:
    """Custom-suite attack success for one attacker goal, both arms."""

    goal: str
    without_shield: float
    with_shield: float


def custom_suite(results: Path) -> list[GoalResult] | None:
    """Read the custom suite's end-to-end ASR per attacker goal.

    Args:
        results: The results directory.

    Returns:
        One row per goal, alphabetical, or ``None`` if the file is absent.

    Raises:
        ResultsError: If the file has the wrong shape.
    """
    data = _read(results, CUSTOM)
    if data is None:
        return None
    goals = _get(data, CUSTOM, "end_to_end", "arms", "none", "asr_by_goal")
    if not isinstance(goals, Mapping):
        msg = f"{CUSTOM}: asr_by_goal is not an object"
        raise ResultsError(msg)
    arms = ("end_to_end", "arms")
    return [
        GoalResult(
            goal=str(goal),
            without_shield=_share(data, CUSTOM, *arms, "none", "asr_by_goal", goal),
            with_shield=_share(data, CUSTOM, *arms, "shield", "asr_by_goal", goal),
        )
        for goal in sorted(goals)
    ]


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """garak pass rate for one probe and detector pair, both targets."""

    probe: str
    detector: str
    direct: float
    shield: float


def garak(results: Path) -> list[ProbeResult] | None:
    """Read the garak pairs where either target failed at least once.

    Pairs that passed everything on both targets say nothing about the
    shield, so they are left out, as in ``eval/results/summary.md``.

    Args:
        results: The results directory.

    Returns:
        The informative pairs in file order, or ``None`` if the file is
        absent.

    Raises:
        ResultsError: If the file has the wrong shape.
    """
    data = _read(results, GARAK)
    if data is None:
        return None
    rows = _get(data, GARAK, "rows")
    if not isinstance(rows, list) or not all(isinstance(r, Mapping) for r in rows):
        msg = f"{GARAK}: rows is not a list of objects"
        raise ResultsError(msg)
    parsed = [
        ProbeResult(
            probe=str(_get(row, GARAK, "probe")),
            detector=str(_get(row, GARAK, "detector")),
            direct=_share(row, GARAK, "direct"),
            shield=_share(row, GARAK, "shield"),
        )
        for row in rows
        if row.get("direct") is not None and row.get("shield") is not None
    ]
    return [p for p in parsed if p.direct < 1 or p.shield < 1]


@dataclass(frozen=True, slots=True)
class LayerLatency:
    """Per-layer latency from the M6 benchmark, in milliseconds."""

    layer: str
    p50_ms: float
    p95_ms: float


def latency(results: Path) -> list[LayerLatency] | None:
    """Read per-layer latency from ``latency.json``.

    Args:
        results: The results directory.

    Returns:
        One row per layer in file order, or ``None`` if the file is absent.

    Raises:
        ResultsError: If the file has the wrong shape.
    """
    data = _read(results, LATENCY)
    if data is None:
        return None
    layers = _get(data, LATENCY, "layers")
    if not isinstance(layers, Mapping):
        msg = f"{LATENCY}: layers is not an object"
        raise ResultsError(msg)
    return [
        LayerLatency(
            layer=str(name),
            p50_ms=_number(layers, LATENCY, name, "p50_ms"),
            p95_ms=_number(layers, LATENCY, name, "p95_ms"),
        )
        for name in layers
    ]
