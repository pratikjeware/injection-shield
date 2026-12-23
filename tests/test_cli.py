"""Tests for the injection-shield command line."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from shield import __version__, cli

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(cli.app, [])
    assert "serve" in result.output


def test_serve_builds_the_app_with_overrides(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: dict[str, Any] = {}

    def fake_run(app: object, **kwargs: object) -> None:
        calls["app"] = app
        calls.update(kwargs)

    monkeypatch.setattr("uvicorn.run", fake_run)
    log = tmp_path / "events.ndjson"
    result = runner.invoke(
        cli.app,
        ["serve", "--port", "9099", "--upstream", "http://127.0.0.1:1/v1", "--event-log", str(log)],
    )
    assert result.exit_code == 0, result.output
    assert calls["port"] == 9099
    assert calls["host"] == "127.0.0.1"
    assert "http://127.0.0.1:1/v1" in result.output
    assert log.exists()


def test_serve_reads_mode_and_policy_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("uvicorn.run", lambda *_, **__: None)
    monkeypatch.setenv("SHIELD_MODE", "enforce")
    monkeypatch.setenv("SHIELD_POLICY", "strict")
    log = tmp_path / "events.ndjson"
    result = runner.invoke(cli.app, ["serve", "--event-log", str(log)])
    assert result.exit_code == 0, result.output
    assert "mode=enforce, policy=strict" in result.output


def test_serve_reports_a_bad_policy_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SHIELD_POLICY", "nope")
    log = tmp_path / "events.ndjson"
    result = runner.invoke(cli.app, ["serve", "--event-log", str(log)])
    assert result.exit_code == 2
    assert "unknown policy 'nope'" in result.output


def test_signatures_prints_the_catalogue() -> None:
    result = runner.invoke(cli.app, ["signatures"])
    assert result.exit_code == 0
    assert "| SIG-INJ-001 | `ignore-previous-instructions` | high |" in result.output


def test_dashboard_runs_streamlit_with_the_log_and_results(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: list[list[str]] = []

    class Done:
        returncode = 0

    def fake_run(cmd: list[str], *, check: bool) -> Done:
        assert check is False
        seen.append(cmd)
        return Done()

    monkeypatch.setattr("subprocess.run", fake_run)
    log = tmp_path / "events.ndjson"
    result = runner.invoke(
        cli.app, ["dashboard", "--event-log", str(log), "--results-dir", "r", "--port", "9001"]
    )
    assert result.exit_code == 0, result.output
    (cmd,) = seen
    assert cmd[1:4] == ["-m", "streamlit", "run"]
    assert cmd[cmd.index("--server.port") + 1] == "9001"
    assert cmd[cmd.index("--browser.gatherUsageStats") + 1] == "false"
    assert cmd[-4:] == ["--event-log", str(log), "--results-dir", "r"]


def test_dashboard_defaults_to_the_proxys_event_log(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    class Failed:
        returncode = 3

    def fake_run(cmd: list[str], *, check: bool) -> Failed:
        seen.append(cmd)
        return Failed()

    monkeypatch.setattr("subprocess.run", fake_run)
    monkeypatch.setenv("SHIELD_EVENT_LOG_PATH", "custom/log.ndjson")
    result = runner.invoke(cli.app, ["dashboard"])
    assert result.exit_code == 3
    assert seen[0][-3] == "custom/log.ndjson"


def test_dashboard_without_streamlit_says_which_extra_to_install(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("importlib.util.find_spec", lambda _: None)
    result = runner.invoke(cli.app, ["dashboard"])
    assert result.exit_code == 2
    assert "injection-shield-proxy[dashboard]" in result.output
