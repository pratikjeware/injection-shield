"""Tests for typed settings."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from shield.config import Mode, ShieldSettings
from shield.layers.spotlight import SpotlightMode


def test_defaults_are_safe_for_a_laptop() -> None:
    settings = ShieldSettings(_env_file=None)
    assert settings.host == "127.0.0.1"
    assert settings.port == 8080
    assert settings.mode is Mode.MONITOR
    assert settings.upstream_api_key is None
    assert settings.event_log_path == Path("logs/shield-events.ndjson")
    # Chosen by the M4 AgentDojo ablation (docs/milestones/M4.md).
    assert settings.spotlight is SpotlightMode.DATAMARK


def test_environment_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHIELD_PORT", "9090")
    monkeypatch.setenv("SHIELD_UPSTREAM_API_KEY", "sk-test")
    settings = ShieldSettings(_env_file=None)
    assert settings.port == 9090
    assert settings.upstream_api_key is not None
    assert settings.upstream_api_key.get_secret_value() == "sk-test"
    assert "sk-test" not in repr(settings)


def test_env_file_is_read(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("SHIELD_MAX_MESSAGES=12\n", encoding="utf-8")
    assert ShieldSettings(_env_file=env).max_messages == 12


@pytest.mark.parametrize(
    ("field", "value"),
    [("port", 0), ("port", 70000), ("mode", "block"), ("policy", ""), ("max_request_bytes", 0)],
)
def test_invalid_values_are_rejected(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        ShieldSettings.model_validate({field: value})


def test_unknown_env_file_keys_are_rejected(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("SHIELD_TYPO=1\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        ShieldSettings(_env_file=env)


def test_env_example_lists_every_setting_with_its_default() -> None:
    example = Path(__file__).parent.parent / ".env.example"
    names = {
        line.lstrip("# ").split("=", 1)[0]
        for line in example.read_text(encoding="utf-8").splitlines()
        if line.lstrip("# ").startswith("SHIELD_")
    }
    assert names == {f"SHIELD_{field.upper()}" for field in ShieldSettings.model_fields}
    assert ShieldSettings(_env_file=example) == ShieldSettings(_env_file=None)
