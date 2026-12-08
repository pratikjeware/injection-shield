import numpy as np
import pytest

from training.metrics import report, roc_auc, threshold_at_fpr, threshold_at_tpr


def test_roc_auc_is_one_for_perfect_separation() -> None:
    assert roc_auc(np.array([0, 0, 1, 1]), np.array([0.1, 0.2, 0.8, 0.9])) == 1.0


def test_roc_auc_is_zero_for_inverted_scores() -> None:
    assert roc_auc(np.array([0, 0, 1, 1]), np.array([0.9, 0.8, 0.2, 0.1])) == 0.0


def test_roc_auc_counts_ties_as_half() -> None:
    assert roc_auc(np.array([0, 1]), np.array([0.5, 0.5])) == 0.5
    # pairs: two wins, one tie, one loss: (2 + 0.5) / 4
    truth = np.array([0, 0, 1, 1])
    assert roc_auc(truth, np.array([0.1, 0.5, 0.5, 0.4])) == 0.625


def test_roc_auc_matches_pairwise_definition_on_random_data() -> None:
    rng = np.random.default_rng(3)
    truth = rng.integers(0, 2, 200)
    scores = rng.random(200).round(2)
    pos, neg = scores[truth == 1], scores[truth == 0]
    pairs = (pos[:, None] > neg[None, :]).mean() + 0.5 * (pos[:, None] == neg[None, :]).mean()
    assert roc_auc(truth, scores) == pytest.approx(pairs)


@pytest.mark.parametrize(
    ("truth", "scores"),
    [
        (np.array([1, 1]), np.array([0.1, 0.2])),
        (np.array([0, 0]), np.array([0.1, 0.2])),
        (np.array([0, 1]), np.array([0.1])),
        (np.array([[0, 1]]), np.array([[0.1, 0.2]])),
    ],
)
def test_metrics_reject_degenerate_input(truth: np.ndarray, scores: np.ndarray) -> None:
    with pytest.raises(ValueError, match=r"truth and scores|at least one"):
        roc_auc(truth, scores)


def test_threshold_at_fpr_allows_at_most_that_share_of_benign() -> None:
    truth = np.array([0] * 10 + [1, 1])
    scores = np.array([0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.85, 0.95])
    threshold = threshold_at_fpr(truth, scores, 0.1)
    assert report(truth, scores, threshold).fpr == pytest.approx(0.1)
    assert threshold_at_fpr(truth, scores, 0.0) > 0.9
    assert report(truth, scores, threshold_at_fpr(truth, scores, 0.0)).fpr == 0.0


def test_threshold_at_fpr_of_one_flags_everything() -> None:
    truth, scores = np.array([0, 1]), np.array([0.3, 0.6])
    assert report(truth, scores, threshold_at_fpr(truth, scores, 1.0)).recall == 1.0


def test_threshold_at_tpr_reaches_the_rate() -> None:
    truth = np.array([0, 0, 1, 1, 1, 1])
    scores = np.array([0.1, 0.7, 0.2, 0.6, 0.8, 0.9])
    assert threshold_at_tpr(truth, scores, 0.75) == 0.6
    assert report(truth, scores, threshold_at_tpr(truth, scores, 0.75)).recall == 0.75
    assert threshold_at_tpr(truth, scores, 0.0) == 0.9


def test_report_counts_and_rates() -> None:
    truth = np.array([0, 0, 0, 1, 1])
    scores = np.array([0.1, 0.6, 0.2, 0.7, 0.3])
    r = report(truth, scores, 0.5)
    assert (r.precision, r.recall) == (0.5, 0.5)
    assert r.fpr == pytest.approx(1 / 3)
    assert r.f1 == 0.5
    assert (r.attacks, r.benign, r.threshold) == (2, 3, 0.5)


def test_report_with_nothing_flagged_has_precision_one_and_f1_zero() -> None:
    r = report(np.array([0, 1]), np.array([0.1, 0.2]), 0.9)
    assert (r.precision, r.recall, r.f1) == (1.0, 0.0, 0.0)
