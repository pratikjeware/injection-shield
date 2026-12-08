"""Tests for policy loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from shield.core import Action
from shield.core.policy import (
    SUPPORTED_ACTIONS,
    Context,
    PolicyError,
    builtin_policies,
    load_policy,
)


def _policy(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "name": "custom",
        "description": "A policy used by the tests.",
        "thresholds": {"heuristics_block": 0.7},
        "on_direct_injection": "allow",
        "on_indirect_injection": "block",
        "on_output_exfiltration": "block",
    }
    data.update(overrides)
    return data


def _write(tmp_path: Path, data: object) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_builtin_policies_are_default_and_strict() -> None:
    assert list(builtin_policies()) == ["default", "strict"]


@pytest.mark.parametrize("name", ["default", "strict"])
def test_builtin_policies_load_and_block_everywhere(name: str) -> None:
    policy = load_policy(name)
    assert policy.name == name
    assert {policy.action_for(c) for c in Context} == {Action.BLOCK}


def test_strict_policy_has_the_lower_threshold() -> None:
    strict = load_policy("strict").thresholds.heuristics_block
    assert strict < load_policy("default").thresholds.heuristics_block


def test_policy_file_is_loaded_by_path(tmp_path: Path) -> None:
    policy = load_policy(str(_write(tmp_path, _policy())))
    assert policy.name == "custom"
    assert policy.action_for(Context.DIRECT) is Action.ALLOW
    assert policy.action_for(Context.INDIRECT) is Action.BLOCK


def test_unknown_policy_names_the_builtins() -> None:
    with pytest.raises(PolicyError, match=r"not a built-in \(default, strict\)"):
        load_policy("lenient")


@pytest.mark.parametrize("action", sorted({a.value for a in Action} - SUPPORTED_ACTIONS))
def test_unsupported_actions_are_rejected(tmp_path: Path, action: str) -> None:
    path = _write(tmp_path, _policy(on_indirect_injection=action))
    with pytest.raises(PolicyError, match="not supported yet"):
        load_policy(str(path))


@pytest.mark.parametrize(
    "overrides",
    [
        {"thresholds": {"heuristics_block": 0}},
        {"thresholds": {"heuristics_block": 1.5}},
        {"thresholds": {"heuristics_block": 0.8, "classifier_block": 0.4}},
        {"thresholds": {"heuristics_block": 0.8, "classifier_block": 1.1}},
        {"thresholds": {}},
        {"name": "Has Spaces"},
        {"on_direct_injection": "quarantine"},
        {"unknown_key": True},
    ],
)
def test_invalid_policies_are_rejected(tmp_path: Path, overrides: dict[str, object]) -> None:
    with pytest.raises(PolicyError, match="invalid policy"):
        load_policy(str(_write(tmp_path, _policy(**overrides))))


def test_malformed_yaml_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("name: [unclosed\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="invalid policy"):
        load_policy(str(path))


def test_classifier_threshold_is_optional(tmp_path: Path) -> None:
    assert load_policy(str(_write(tmp_path, _policy()))).thresholds.classifier_block is None
    with_classifier = _policy(thresholds={"heuristics_block": 0.7, "classifier_block": 0.9})
    assert load_policy(str(_write(tmp_path, with_classifier))).thresholds.classifier_block == 0.9


def test_builtin_policies_act_on_the_classifier() -> None:
    default = load_policy("default").thresholds.classifier_block
    strict = load_policy("strict").thresholds.classifier_block
    assert default is not None
    assert strict is not None
    assert strict <= default
