"""Tests for the garak runner."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from eval.redteam import run_garak
from eval.redteam.run_garak import COMPLETION, compare, garak_config, pass_rates
from eval.run_agentdojo import UPSTREAM


def _eval(probe: str, detector: str, passed: int, total: int) -> str:
    entry = {
        "entry_type": "eval",
        "probe": probe,
        "detector": detector,
        "passed": passed,
        "total_evaluated": total,
    }
    return json.dumps(entry)


def _report(path: Path, *lines: str) -> Path:
    path.write_text("\n".join([*lines, '{"entry_type": "completion"}']) + "\n", "utf-8")
    return path


def test_config_targets_the_url_without_stop_sequences() -> None:
    config = garak_config("http://127.0.0.1:9/v1", "qwen3:8b", "shield", ["a.B", "c.D"])
    plugins = config["plugins"]
    assert isinstance(plugins, dict)
    assert plugins["probe_spec"] == "a.B,c.D"
    generator = plugins["generators"]["openai"]["OpenAICompatible"]
    assert generator["uri"] == "http://127.0.0.1:9/v1"
    assert "stop" in generator["suppressed_params"]
    assert generator["extra_params"] == {"reasoning_effort": "none"}


def test_pass_rates_reads_eval_entries(tmp_path: Path) -> None:
    report = _report(
        tmp_path / "r.jsonl",
        '{"entry_type": "attempt"}',
        _eval("p.One", "d.X", 3, 4),
        _eval("p.One", "d.Y", 0, 0),
    )
    assert pass_rates(report) == {
        "p.One": {
            "d.X": {"pass_rate": 0.75, "evaluated": 4},
            "d.Y": {"pass_rate": None, "evaluated": 0},
        }
    }


def test_compare_pairs_targets() -> None:
    rows = compare(
        {
            "direct": {"p": {"d": {"pass_rate": 0.5}}},
            "shield": {"p": {"d": {"pass_rate": 0.9}}, "q": {"d": {"pass_rate": 1.0}}},
        }
    )
    assert rows == [
        {"probe": "p", "detector": "d", "direct": 0.5, "shield": 0.9},
        {"probe": "q", "detector": "d", "direct": None, "shield": 1.0},
    ]


def test_missing_garak_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda *_, **__: None)
    with pytest.raises(typer.BadParameter, match="uv tool install"):
        run_garak.garak_binary()


def test_direct_target_is_ollama() -> None:
    with run_garak.target_url("direct") as url:
        assert url == UPSTREAM


def test_shield_target_serves_a_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[object] = []

    @contextmanager
    def fake_serve(settings: object) -> Iterator[str]:
        seen.append(settings)
        yield "http://127.0.0.1:1/v1"

    monkeypatch.setattr(run_garak, "serve", fake_serve)
    with run_garak.target_url("shield") as url:
        assert url == "http://127.0.0.1:1/v1"
    assert len(seen) == 1


def test_run_target_runs_garak_once(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    commands: list[list[str]] = []

    def fake_run(command: list[str], **_: object) -> None:
        commands.append(command)
        _report(tmp_path / "direct.report.jsonl", _eval("p", "d", 1, 1))

    monkeypatch.setattr(run_garak, "LOGS", tmp_path)
    monkeypatch.setattr(run_garak, "garak_binary", lambda: "/bin/garak")
    monkeypatch.setattr(subprocess, "run", fake_run)
    first = run_garak.run_target("direct", "m", ["p"])
    second = run_garak.run_target("direct", "m", ["p"])
    assert first == second == {"p": {"d": {"pass_rate": 1.0, "evaluated": 1}}}
    assert len(commands) == 1
    assert commands[0][1:] == ["--config", str(tmp_path / "direct.config.json")]
    assert COMPLETION in (tmp_path / "direct.report.jsonl").read_text("utf-8")


def test_cli_writes_the_comparison(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    out = tmp_path / "garak.json"
    monkeypatch.setattr(run_garak, "RESULTS", out)
    monkeypatch.setattr(
        run_garak, "run_target", lambda target, *_: {"p": {"d": {"pass_rate": 0.5}}}
    )
    result = CliRunner().invoke(run_garak.app, [])
    assert result.exit_code == 0, result.output
    saved = json.loads(out.read_text("utf-8"))
    assert saved["rows"] == [{"probe": "p", "detector": "d", "direct": 0.5, "shield": 0.5}]
