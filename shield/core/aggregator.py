"""Aggregator: combine the verdicts about one piece of content into a decision.

M2 has a single layer (heuristics), so aggregation is a threshold on the
highest score. The function already takes every verdict so that later layers
(classifier, LLM judge) join without changing callers; ADR 0011 explains the
rule and how it will grow.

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
        The context's action if a non-benign heuristics verdict reaches the
        policy threshold, otherwise ``allow``. Every verdict is kept so that
        sub-threshold findings are still logged.
    """
    threshold = policy.thresholds.heuristics_block
    triggered = any(
        v.layer is Layer.HEURISTICS and v.label is not Label.BENIGN and v.score >= threshold
        for v in verdicts
    )
    action = policy.action_for(context) if triggered else Action.ALLOW
    return Decision(action=action, verdicts=tuple(verdicts))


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
