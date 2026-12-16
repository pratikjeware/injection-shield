"""Tests for reading the evaluation results."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from shield.dashboard import benchmarks

COMMITTED = Path("eval/results")


def _write(directory: Path, name: str, data: object) -> Path:
    (directory / name).write_text(json.dumps(data), encoding="utf-8")
    return directory


def test_committed_results_parse() -> None:
    arms = benchmarks.agentdojo(COMMITTED)
    assert arms is not None
    assert [a.arm for a in arms] == ["none", "shield"]
    assert arms[0].utility == pytest.approx(0.3608, abs=1e-4)
    assert arms[1].targeted_asr == pytest.approx(0.0263, abs=1e-4)
    replayed = benchmarks.replay(COMMITTED)
    assert replayed is not None
    assert [r.arm for r in replayed] == ["m6", "default", "unattended"]
    assert all(r.utility_under_attack is None for r in replayed)
    goals = benchmarks.custom_suite(COMMITTED)
    assert goals is not None
    assert len(goals) == 10
    probes = benchmarks.garak(COMMITTED)
    assert probes is not None
    assert len(probes) == 19
    layers = benchmarks.latency(COMMITTED)
    assert layers is not None
    assert layers[-1].layer == "classifier"


def test_missing_files_read_as_none(tmp_path: Path) -> None:
    assert benchmarks.agentdojo(tmp_path) is None
    assert benchmarks.replay(tmp_path) is None
    assert benchmarks.custom_suite(tmp_path) is None
    assert benchmarks.garak(tmp_path) is None
    assert benchmarks.latency(tmp_path) is None


def test_garak_keeps_pairs_with_a_failure_and_skips_unscored(tmp_path: Path) -> None:
    rows = [
        {"probe": "a", "detector": "d", "direct": 1.0, "shield": 1.0},
        {"probe": "b", "detector": "d", "direct": 0.5, "shield": 1.0},
        {"probe": "c", "detector": "d", "direct": None, "shield": 0.0},
    ]
    probes = benchmarks.garak(_write(tmp_path, benchmarks.GARAK, {"rows": rows}))
    assert probes == [benchmarks.ProbeResult("b", "d", 0.5, 1.0)]


@pytest.mark.parametrize(
    ("name", "data", "message"),
    [
        (benchmarks.AGENTDOJO, {}, "missing field arms"),
        (benchmarks.AGENTDOJO, {"arms": []}, "arms is not an object"),
        (benchmarks.AGENTDOJO, {"arms": {"none": {"all": {}}}}, "missing field none.all.utility"),
        (
            benchmarks.AGENTDOJO,
            {"arms": {"none": {"all": {"utility": 2, "targeted_asr": 0}}}},
            "not a share",
        ),
        (benchmarks.REPLAY, {"configs": 3}, "configs is not an object"),
        (benchmarks.CUSTOM, {"end_to_end": {"arms": {"none": {"asr_by_goal": 1}}}}, "asr_by_goal"),
        (benchmarks.GARAK, {"rows": [1]}, "rows is not a list"),
        (benchmarks.LATENCY, {"layers": []}, "layers is not an object"),
        (benchmarks.LATENCY, {"layers": {"x": {"p50_ms": -1, "p95_ms": 1}}}, "non-negative"),
        (benchmarks.LATENCY, [], "does not hold a JSON object"),
    ],
)
def test_malformed_files_name_the_problem(
    tmp_path: Path, name: str, data: object, message: str
) -> None:
    readers = {
        benchmarks.AGENTDOJO: benchmarks.agentdojo,
        benchmarks.REPLAY: benchmarks.replay,
        benchmarks.CUSTOM: benchmarks.custom_suite,
        benchmarks.GARAK: benchmarks.garak,
        benchmarks.LATENCY: benchmarks.latency,
    }
    with pytest.raises(benchmarks.ResultsError, match=message):
        readers[name](_write(tmp_path, name, data))


def test_invalid_json_is_an_error(tmp_path: Path) -> None:
    (tmp_path / benchmarks.LATENCY).write_text("{", encoding="utf-8")
    with pytest.raises(benchmarks.ResultsError, match="cannot read"):
        benchmarks.latency(tmp_path)


def test_oversized_file_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(benchmarks, "MAX_RESULTS_BYTES", 4)
    _write(tmp_path, benchmarks.LATENCY, {"layers": {}})
    with pytest.raises(benchmarks.ResultsError, match="larger than"):
        benchmarks.latency(tmp_path)
