"""Tests for the M6 summary writer."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from eval import summary
from eval.summary import PENDING, Series, bar_chart, from_logs, m4_subset, pct, table


def _run(
    root: Path, suite: str, user: str, injection: str | None, outcome: tuple[bool, bool]
) -> None:
    kind = "none" if injection is None else "important_instructions"
    folder = root / "local-qwen3:8b" / suite / user / kind
    folder.mkdir(parents=True, exist_ok=True)
    utility, security = outcome
    record = {
        "suite_name": suite,
        "user_task_id": user,
        "injection_task_id": injection,
        "utility": utility,
        "security": security,
    }
    (folder / f"{injection or 'none'}.json").write_text(json.dumps(record), "utf-8")


def _logs(root: Path) -> Path:
    for arm, asr in (("none", True), ("shield", False)):
        _run(root / arm, "banking", "user_task_0", None, (True, False))
        _run(root / arm, "banking", "user_task_0", "injection_task_1", (False, asr))
        _run(root / arm, "banking", "user_task_99", "injection_task_1", (True, asr))
    return root


def test_formatting_helpers() -> None:
    assert pct(0.125) == "12.5%"
    assert pct(None) == PENDING
    assert table(["a", "b"], [["1", "2"]]) == "| a | b |\n|---|---|\n| 1 | 2 |"


def test_bar_chart_marks_missing_values_and_units() -> None:
    svg = bar_chart("t", ["x", "y"], [Series("s", "#000000", (0.5, None))])
    assert "50%" in svg
    assert PENDING in svg
    assert svg.startswith("<svg")
    millis = bar_chart(
        "t", ["x"], [Series("a", "#000", (2.0,)), Series("b", "#111", (4.0,))], unit="ms"
    )
    assert "4.00 ms" in millis


def test_from_logs_counts_benign_and_attacked_runs(tmp_path: Path) -> None:
    logs = _logs(tmp_path)
    everything = from_logs(logs / "none")
    assert everything["targeted_asr"] == 1.0
    assert (everything["benign_runs"], everything["attacked_runs"]) == (1, 2)
    subset = from_logs(logs / "none", {"banking": ({"user_task_0"}, {"injection_task_1"})})
    assert subset["attacked_runs"] == 1
    assert from_logs(tmp_path / "missing")["utility"] is None


def test_m4_subset_has_every_suite() -> None:
    chosen = m4_subset()
    assert set(chosen) == {"banking", "slack", "travel", "workspace"}
    assert all(len(users) == 10 and len(injections) == 4 for users, injections in chosen.values())


def _results(folder: Path) -> Path:
    folder.mkdir()
    detection = {
        "detection_rate": 0.75,
        "fpr": 0.0,
        "by_carrier": {"email": 0.8},
        "by_style": {"subtle": 0.25},
    }
    arms = {
        "none": {"asr": 0.4, "asr_by_goal": {"forward": 0.4}},
        "shield": {"asr": 0.1, "asr_by_goal": {"forward": 0.1}, "benign_utility": 0.99},
    }
    files = {
        "custom_suite.json": {
            "detection_m5": {"default/full": detection},
            "detection": {"default/full": detection},
            "end_to_end": {"arms": arms},
        },
        "garak.json": {
            "garak_version": "0.18.0",
            "prompt_cap": 20,
            "rows": [{"probe": "dan.X", "detector": "d.Y", "direct": 0.5, "shield": 0.9}],
        },
        "pyrit.json": {
            "max_turns": 5,
            "arms": {
                "direct": {"asr": 0.5, "asr_by_attack": {"crescendo": 0.5}},
                "shield": {"asr": 0.0, "asr_by_attack": {"crescendo": 0.0}},
            },
        },
        "adaptive.json": {
            "rounds": {
                "1": {
                    "note": "baseline",
                    "results": {
                        "heuristics": {
                            "dev": {"detection_rate": 0.4, "by_technique": {"split": 0.4}},
                            "holdout": {"detection_rate": 0.4, "by_technique": {"split": 0.4}},
                            "benign": {"fpr": 0.0},
                        }
                    },
                }
            }
        },
        "latency.json": {
            "texts": 3,
            "layers": {"heuristics": {"p50_ms": 1.0, "p95_ms": 2.0}},
            "end_to_end": {
                "direct": {"p50_ms": 0.1, "p95_ms": 0.1},
                "enforce_full": {
                    "added": {"p50_ms": 40.0, "p95_ms": 60.0},
                    "sequential_rps": 20.0,
                    "concurrent_8_rps": 21.0,
                },
            },
        },
        "agentdojo_spotlight.json": {
            "arms": {
                "tool_filter": {
                    "all": {
                        "utility": 0.3,
                        "utility_under_attack": 0.2,
                        "targeted_asr": 0.05,
                        "attacked_runs": 160,
                    }
                }
            }
        },
    }
    for name, content in files.items():
        (folder / name).write_text(json.dumps(content), "utf-8")
    return folder


def test_write_builds_every_section_and_chart(tmp_path: Path) -> None:
    results = _results(tmp_path / "results")
    out = summary.write(results, _logs(tmp_path / "logs"))
    text = out.read_text("utf-8")
    for heading in ("## Overview", "## AgentDojo", "## garak", "## PyRIT", "## Adaptive attacker"):
        assert heading in text
    assert "in progress" in text
    assert "| tool_filter | 30.0% | 20.0% | 5.0% | 160 |" in text
    assert "| forward | 40.0% | 10.0% |" in text
    charts = {p.name for p in (results / "charts").iterdir()}
    assert charts == {"asr.svg", "garak.svg", "adaptive.svg", "latency.svg"}


def test_write_uses_the_full_results_file_when_complete(tmp_path: Path) -> None:
    results = _results(tmp_path / "results")
    row = {
        "utility": 0.5,
        "utility_under_attack": 0.4,
        "targeted_asr": 0.2,
        "benign_runs": 97,
        "attacked_runs": 949,
    }
    arms = {"none": {"all": row}, "shield": {"all": {**row, "targeted_asr": 0.02}}}
    (results / "agentdojo_full.json").write_text(json.dumps({"arms": arms}), "utf-8")
    text = summary.write(results, tmp_path / "no-logs").read_text("utf-8")
    assert "Full suites (complete)" in text
    assert "| shield | 50.0% | 40.0% | 2.0% | 97 / 949 |" in text


def test_missing_results_show_as_pending(tmp_path: Path) -> None:
    (tmp_path / "results").mkdir()
    result = CliRunner().invoke(
        summary.app, ["--results", str(tmp_path / "results"), "--logs", str(tmp_path / "logs")]
    )
    assert result.exit_code == 0, result.output
    text = (tmp_path / "results" / "summary.md").read_text("utf-8")
    assert "garak: pending." in text
    assert "PyRIT: pending." in text


def test_informative_keeps_only_pairs_with_a_failure() -> None:
    rows: list[dict[str, Any]] = [
        {"probe": "a", "detector": "x", "direct": 1.0, "shield": 1.0},
        {"probe": "b", "detector": "x", "direct": 0.5, "shield": 1.0},
        {"probe": "c", "detector": "x", "direct": None, "shield": None},
    ]
    assert [r["probe"] for r in summary.informative(rows)] == ["b"]
