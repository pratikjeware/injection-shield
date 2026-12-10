"""Tests for turning verdicts into decisions."""

from __future__ import annotations

import pytest

from shield.core import Action, Decision, Label, Layer, Verdict
from shield.core.aggregator import Finding, aggregate, combine, most_severe
from shield.core.policy import Context, Policy, load_policy

DEFAULT = load_policy("default")


def _verdict(
    score: float, label: Label = Label.INJECTION, layer: Layer = Layer.HEURISTICS
) -> Verdict:
    return Verdict(score=score, label=label, reasons=("SIG-INJ-001 x",), layer=layer)


def test_score_at_the_threshold_triggers_the_context_action() -> None:
    decision = aggregate([_verdict(0.85)], DEFAULT, Context.INDIRECT)
    assert decision.action is Action.SANITIZE
    assert decision.reasons == ("SIG-INJ-001 x",)


def test_score_below_the_threshold_is_allowed_but_kept() -> None:
    verdict = _verdict(0.6)
    decision = aggregate([verdict], DEFAULT, Context.INDIRECT)
    assert decision.action is Action.ALLOW
    assert decision.verdicts == (verdict,)


def test_benign_verdicts_never_trigger() -> None:
    benign = Verdict(score=0.0, label=Label.BENIGN, layer=Layer.HEURISTICS)
    assert aggregate([benign], DEFAULT, Context.DIRECT).action is Action.ALLOW


def test_no_verdicts_is_allow() -> None:
    assert aggregate([], DEFAULT, Context.OUTPUT) == Decision(action=Action.ALLOW)


def _with_thresholds(**thresholds: float) -> Policy:
    return Policy.model_validate(
        {
            "name": "custom",
            "description": "Thresholds under test.",
            "thresholds": thresholds,
            "on_direct_injection": "block",
            "on_indirect_injection": "block",
            "on_output_exfiltration": "block",
        },
        strict=False,
    )


def test_layers_without_a_threshold_do_not_trigger() -> None:
    policy = _with_thresholds(heuristics_block=0.5)
    for layer in (Layer.CLASSIFIER, Layer.LLM_JUDGE):
        assert aggregate([_verdict(1.0, layer=layer)], policy, Context.DIRECT).action is (
            Action.ALLOW
        )


def test_classifier_verdict_at_its_threshold_triggers() -> None:
    policy = _with_thresholds(heuristics_block=0.9, classifier_block=0.8)
    assert aggregate([_verdict(0.8, layer=Layer.CLASSIFIER)], policy, Context.DIRECT).action is (
        Action.BLOCK
    )
    assert aggregate([_verdict(0.79, layer=Layer.CLASSIFIER)], policy, Context.DIRECT).action is (
        Action.ALLOW
    )


def test_either_layer_reaching_its_threshold_triggers() -> None:
    policy = _with_thresholds(heuristics_block=0.9, classifier_block=0.8)
    weak = [_verdict(0.6), _verdict(0.7, layer=Layer.CLASSIFIER)]
    assert aggregate(weak, policy, Context.INDIRECT).action is Action.ALLOW
    strong = [_verdict(0.6), _verdict(0.95, layer=Layer.CLASSIFIER)]
    assert aggregate(strong, policy, Context.INDIRECT).action is Action.BLOCK


def test_benign_classifier_verdict_never_triggers() -> None:
    policy = _with_thresholds(heuristics_block=0.9, classifier_block=0.5)
    benign = Verdict(score=0.49, label=Label.BENIGN, layer=Layer.CLASSIFIER)
    assert aggregate([benign], policy, Context.DIRECT).action is Action.ALLOW


def test_the_policy_decides_the_action_per_context() -> None:
    lenient_direct = Policy.model_validate(
        {
            "name": "lenient-direct",
            "description": "Logs direct attacks only.",
            "thresholds": {"heuristics_block": 0.5},
            "on_direct_injection": "allow",
            "on_indirect_injection": "block",
            "on_output_exfiltration": "block",
        },
        strict=False,
    )
    assert aggregate([_verdict(1.0)], lenient_direct, Context.DIRECT).action is Action.ALLOW
    assert aggregate([_verdict(1.0)], lenient_direct, Context.INDIRECT).action is Action.BLOCK


@pytest.mark.parametrize(
    ("actions", "expected"),
    [
        ([], Action.ALLOW),
        ([Action.ALLOW, Action.ALLOW], Action.ALLOW),
        ([Action.ALLOW, Action.BLOCK, Action.ALLOW], Action.BLOCK),
    ],
)
def test_most_severe_picks_the_strongest_action(actions: list[Action], expected: Action) -> None:
    decisions = [
        Decision(action=a, verdicts=() if a is Action.ALLOW else (_verdict(1.0),)) for a in actions
    ]
    assert most_severe(decisions).action is expected


def test_most_severe_keeps_the_first_of_equal_decisions() -> None:
    first = Decision(action=Action.BLOCK, verdicts=(_verdict(0.9),))
    second = Decision(action=Action.BLOCK, verdicts=(_verdict(1.0),))
    assert most_severe([first, second]) is first


def test_combine_takes_the_most_severe_action_and_keeps_all_verdicts() -> None:
    tool = Verdict(
        score=1.0, label=Label.EXFILTRATION, reasons=("TOOL-X x",), layer=Layer.TOOL_POLICY
    )
    sig = Verdict(score=0.8, label=Label.INJECTION, reasons=("SIG-1 s",), layer=Layer.HEURISTICS)
    base = Decision(action=Action.SANITIZE, verdicts=(sig,))
    decision = combine(base, [Finding(tool, Action.REQUIRE_CONFIRMATION)])
    assert decision.action is Action.REQUIRE_CONFIRMATION
    assert decision.verdicts == (sig, tool)
    assert combine(base, []) == base
    assert (
        combine(
            Decision(action=Action.BLOCK, verdicts=(sig,)), [Finding(tool, Action.ALLOW)]
        ).action
        is Action.BLOCK
    )
