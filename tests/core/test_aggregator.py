"""Tests for turning verdicts into decisions."""

from __future__ import annotations

import pytest

from shield.core import Action, Decision, Label, Layer, Verdict
from shield.core.aggregator import aggregate, most_severe
from shield.core.policy import Context, Policy, load_policy

DEFAULT = load_policy("default")


def _verdict(
    score: float, label: Label = Label.INJECTION, layer: Layer = Layer.HEURISTICS
) -> Verdict:
    return Verdict(score=score, label=label, reasons=("SIG-INJ-001 x",), layer=layer)


def test_score_at_the_threshold_triggers_the_context_action() -> None:
    decision = aggregate([_verdict(0.85)], DEFAULT, Context.INDIRECT)
    assert decision.action is Action.BLOCK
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


def test_other_layers_do_not_trigger_the_heuristics_threshold() -> None:
    verdict = _verdict(1.0, layer=Layer.CLASSIFIER)
    assert aggregate([verdict], DEFAULT, Context.DIRECT).action is Action.ALLOW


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
