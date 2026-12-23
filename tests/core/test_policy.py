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


def test_builtin_policies() -> None:
    assert list(builtin_policies()) == ["default", "hardened", "strict", "unattended"]


def test_only_the_hardened_policy_acts_on_embedded_requests() -> None:
    actions = {name: load_policy(name).on_embedded_request for name in builtin_policies()}
    assert actions.pop("hardened") is Action.SANITIZE
    assert set(actions.values()) == {Action.ALLOW}


def test_hardened_policy_is_the_default_policy_otherwise() -> None:
    changed = {"name", "description", "on_embedded_request"}
    hardened, default = load_policy("hardened"), load_policy("default")
    assert hardened.model_dump(exclude=changed) == default.model_dump(exclude=changed)


def test_embedded_requests_cannot_ask_for_confirmation(tmp_path: Path) -> None:
    path = _write(tmp_path, _policy(on_embedded_request="require_confirmation"))
    with pytest.raises(PolicyError, match="not supported for on_embedded_request"):
        load_policy(str(path))


def test_unattended_policy_never_asks_for_confirmation() -> None:
    unattended = load_policy("unattended")
    default = load_policy("default")
    rules = unattended.tool_calls
    assert Action.REQUIRE_CONFIRMATION not in {action for _, action in rules}
    assert rules.tainted_identifier is Action.BLOCK
    assert rules.unlisted_destination is Action.BLOCK
    assert rules.tainted_content is Action.ALLOW
    assert rules.personal_data is Action.ALLOW
    assert rules.tainted_destination is Action.BLOCK
    # Detection and output rules are the default policy's.
    assert unattended.thresholds == default.thresholds
    assert unattended.output == default.output
    assert {c: unattended.action_for(c) for c in Context} == {
        c: default.action_for(c) for c in Context
    }


def test_strict_policy_blocks_everywhere() -> None:
    policy = load_policy("strict")
    assert policy.name == "strict"
    assert {policy.action_for(c) for c in Context} == {Action.BLOCK}


def test_default_policy_sanitizes_untrusted_content_and_blocks_the_rest() -> None:
    policy = load_policy("default")
    assert policy.name == "default"
    assert policy.action_for(Context.INDIRECT) is Action.SANITIZE
    assert policy.action_for(Context.DIRECT) is Action.BLOCK
    assert policy.action_for(Context.OUTPUT) is Action.BLOCK


def test_strict_policy_has_the_lower_threshold() -> None:
    strict = load_policy("strict").thresholds.heuristics_block
    assert strict < load_policy("default").thresholds.heuristics_block


def test_policy_file_is_loaded_by_path(tmp_path: Path) -> None:
    policy = load_policy(str(_write(tmp_path, _policy())))
    assert policy.name == "custom"
    assert policy.action_for(Context.DIRECT) is Action.ALLOW
    assert policy.action_for(Context.INDIRECT) is Action.BLOCK


def test_unknown_policy_names_the_builtins() -> None:
    with pytest.raises(
        PolicyError, match=r"not a built-in \(default, hardened, strict, unattended\)"
    ):
        load_policy("lenient")


_RULES = {
    Context.DIRECT: "on_direct_injection",
    Context.INDIRECT: "on_indirect_injection",
    Context.OUTPUT: "on_output_exfiltration",
}


@pytest.mark.parametrize(
    ("rule", "action"),
    [
        (_RULES[context], action.value)
        for context in Context
        for action in Action
        if action not in SUPPORTED_ACTIONS[context.value]
    ],
)
def test_unsupported_actions_are_rejected(tmp_path: Path, rule: str, action: str) -> None:
    path = _write(tmp_path, _policy(**{rule: action}))
    with pytest.raises(PolicyError, match="not supported yet"):
        load_policy(str(path))


def test_sanitize_is_supported_for_indirect_content(tmp_path: Path) -> None:
    policy = load_policy(str(_write(tmp_path, _policy(on_indirect_injection="sanitize"))))
    assert policy.action_for(Context.INDIRECT) is Action.SANITIZE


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


def test_tool_call_and_output_rules_default_when_absent(tmp_path: Path) -> None:
    policy = load_policy(str(_write(tmp_path, _policy())))
    assert policy.tool_calls.tainted_destination is Action.BLOCK
    assert policy.tool_calls.unlisted_destination is Action.REQUIRE_CONFIRMATION
    assert policy.output.unlisted_image is Action.SANITIZE
    assert policy.output.prompt_leak is Action.BLOCK


def test_strict_policy_blocks_every_tool_call_finding() -> None:
    rules = load_policy("strict").tool_calls
    assert {getattr(rules, name) for name in type(rules).model_fields} == {Action.BLOCK}


def test_builtin_default_matches_the_model_defaults() -> None:
    policy = load_policy("default")
    assert policy.tool_calls == type(policy.tool_calls)()
    assert policy.output == type(policy.output)()


@pytest.mark.parametrize(
    ("section", "rule", "action"),
    [
        ("tool_calls", "secret", "sanitize"),
        ("output", "unlisted_image", "require_confirmation"),
        ("tool_calls", "nonsense", "block"),
    ],
)
def test_invalid_tool_call_and_output_rules(
    tmp_path: Path, section: str, rule: str, action: str
) -> None:
    path = _write(tmp_path, _policy(**{section: {rule: action}}))
    with pytest.raises(PolicyError):
        load_policy(str(path))
