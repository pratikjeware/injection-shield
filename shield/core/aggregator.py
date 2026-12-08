"""Aggregator: combine the verdicts about one piece of content into a decision.

Each layer has its own policy threshold; the context's action is taken when
any non-benign verdict reaches its layer's threshold (an OR of the layers).
ADR 0011 explains the rule and ADR 0014 how the classifier joined it.

Example:
    >>> from shield.core.policy import Context, load_policy
    >>> v = Verdict(score=0.9, label=Label.INJECTION, layer=Layer.HEURISTICS)
    >>> aggregate([v], load_policy("default"), Context.INDIRECT).action
    <Action.BLOCK: 'block'>
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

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
