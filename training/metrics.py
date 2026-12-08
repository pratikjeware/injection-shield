"""Binary detection metrics on attack scores, in plain numpy.

Every function takes ``truth`` (1 for an attack, 0 for benign) and
``scores`` (higher means more likely an attack). Written here rather than
taken from scikit-learn because scikit-learn ships no type information and
these few formulas are short enough to test directly.

Example:
    >>> import numpy as np
    >>> roc_auc(np.array([0, 0, 1, 1]), np.array([0.1, 0.4, 0.35, 0.8]))
    0.75
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from numpy.typing import NDArray

Truth = NDArray[np.int_]
Scores = NDArray[np.floating]


def _check(truth: Truth, scores: Scores) -> None:
    if truth.shape != scores.shape or truth.ndim != 1:
        msg = "truth and scores must be 1-D arrays of the same length"
        raise ValueError(msg)
    if not (truth == 1).any() or not (truth == 0).any():
        msg = "need at least one attack and one benign example"
        raise ValueError(msg)


def roc_auc(truth: Truth, scores: Scores) -> float:
    """Area under the ROC curve (the Mann-Whitney statistic, ties count half)."""
    _check(truth, scores)
    order = np.argsort(scores, kind="mergesort")
    ranks = np.empty(len(scores), dtype=np.float64)
    sorted_scores = scores[order]
    start = 0
    for end in range(1, len(scores) + 1):
        if end == len(scores) or sorted_scores[end] != sorted_scores[start]:
            ranks[order[start:end]] = (start + end + 1) / 2
            start = end
    positives = int((truth == 1).sum())
    negatives = len(truth) - positives
    rank_sum = float(ranks[truth == 1].sum())
    return (rank_sum - positives * (positives + 1) / 2) / (positives * negatives)


def threshold_at_fpr(truth: Truth, scores: Scores, max_fpr: float) -> float:
    """Lowest threshold whose false-positive rate is at most ``max_fpr``.

    A score at or above the threshold counts as an attack.
    """
    _check(truth, scores)
    benign = np.sort(scores[truth == 0])[::-1]
    allowed = int(np.floor(max_fpr * len(benign)))
    if allowed >= len(benign):
        return float(scores.min())
    return float(np.nextafter(benign[allowed], np.inf))


def threshold_at_tpr(truth: Truth, scores: Scores, min_tpr: float) -> float:
    """Highest threshold whose true-positive rate is at least ``min_tpr``."""
    _check(truth, scores)
    attacks = np.sort(scores[truth == 1])[::-1]
    needed = max(1, int(np.ceil(min_tpr * len(attacks))))
    return float(attacks[needed - 1])


@dataclass(frozen=True)
class Report:
    """Metrics at one threshold, plus the threshold-free ROC-AUC."""

    threshold: float
    precision: float
    recall: float
    f1: float
    fpr: float
    roc_auc: float
    attacks: int
    benign: int


def report(truth: Truth, scores: Scores, threshold: float) -> Report:
    """Precision, recall, F1 and FPR at ``threshold``, and ROC-AUC."""
    _check(truth, scores)
    flagged = scores >= threshold
    tp = int((flagged & (truth == 1)).sum())
    fp = int((flagged & (truth == 0)).sum())
    attacks = int((truth == 1).sum())
    benign = len(truth) - attacks
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / attacks
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return Report(
        threshold=threshold,
        precision=precision,
        recall=recall,
        f1=f1,
        fpr=fp / benign,
        roc_auc=roc_auc(truth, scores),
        attacks=attacks,
        benign=benign,
    )
