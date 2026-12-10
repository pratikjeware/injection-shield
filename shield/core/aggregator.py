"""Aggregator: combine the verdicts about one piece of content into a decision.

Each layer has its own policy threshold; the context's action is taken when
any non-benign verdict reaches its layer's threshold (an OR of the layers).
ADR 0011 explains the rule and ADR 0014 how the classifier joined it.

Example:
    >>> from shield.core.policy import Context, load_policy
    >>> v = Verdict(score=0.9, label=Label.INJECTION, layer=Layer.HEURISTICS)
    >>> aggregate([v], load_policy("default"), Context.DIRECT).action
    <Action.BLOCK: 'block'>
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from shield.core.policy import Context, Policy
from shield.core.types import Action, Decision, Label, Layer, Verdict

_SEVERITY = {
    Action.ALLOW: 0,
    Action.SANITIZE: 1,
    Action.REQUIRE_CONFIRMATION: 2,
    Action.BLOCK: 3,
}


def aggregate(verdicts: Sequence[Verdict], policy: Policy, context: Context) -> Decision:
    """Decide what to do with content, given every verdict about it.

    Args:
        verdicts: The layers' verdicts about one piece of content.
        policy: The active policy.
        context: Where the content sits.

    Returns:
        The context's action if a non-benign verdict reaches its layer's
        policy threshold, otherwise ``allow``. Every verdict is kept so that
        sub-threshold findings are still logged.
    """
    thresholds = {
        Layer.HEURISTICS: policy.thresholds.heuristics_block,
        Layer.CLASSIFIER: policy.thresholds.classifier_block,
    }
    triggered = any(_reaches(v, thresholds.get(v.layer)) for v in verdicts)
    action = policy.action_for(context) if triggered else Action.ALLOW
    return Decision(action=action, verdicts=tuple(verdicts))


def _reaches(verdict: Verdict, threshold: float | None) -> bool:
    return (
        threshold is not None and verdict.label is not Label.BENIGN and verdict.score >= threshold
    )


@dataclass(frozen=True, slots=True)
class Finding:
    """A verdict that carries its own action.

    The tool-call policy and the output guard map each kind of finding to an
    action directly (``tool_calls`` and ``output`` policy rules), rather than
    through a score threshold.

    Attributes:
        verdict: The explanation.
        action: The action the policy assigns to it.
    """

    verdict: Verdict
    action: Action


def combine(decision: Decision, findings: Sequence[Finding]) -> Decision:
    """Merge rule-based findings into a threshold-based decision.

    Args:
        decision: The decision from the score-based layers.
        findings: Findings that carry their own action.

    Returns:
        The most severe of ``decision.action`` and the findings' actions,
        with every verdict kept.

    Example:
        >>> v = Verdict(score=1.0, label=Label.EXFILTRATION, layer=Layer.TOOL_POLICY)
        >>> combine(Decision(action=Action.ALLOW), [Finding(v, Action.BLOCK)]).action
        <Action.BLOCK: 'block'>
    """
    action = decision.action
    for finding in findings:
        if _SEVERITY[finding.action] > _SEVERITY[action]:
            action = finding.action
    verdicts = decision.verdicts + tuple(f.verdict for f in findings)
    return Decision(action=action, verdicts=verdicts)


def most_severe(decisions: Iterable[Decision]) -> Decision:
    """Return the most severe decision, or ``allow`` if there are none.

    Ties keep the first decision, so the earliest offending message explains
    a block.

    Example:
        >>> most_severe([]).action
        <Action.ALLOW: 'allow'>
    """
    worst = Decision(action=Action.ALLOW)
    for decision in decisions:
        if _SEVERITY[decision.action] > _SEVERITY[worst.action]:
            worst = decision
    return worst
