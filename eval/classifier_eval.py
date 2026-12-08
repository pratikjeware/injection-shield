"""Compare the trained classifier with the ProtectAI baseline and the heuristics.

Both models score every text the way the shield does: canonical text, cut
into 512-token windows, highest attack score wins. The decision threshold
for our classifier is chosen on the *validation* split (the highest
threshold whose benign false-positive rate there is at most
``TARGET_VAL_FPR``) and then applied unchanged to the test split, so the
test numbers are not tuned on test data. The baseline is reported at its
own default threshold (0.5) and at a threshold calibrated on validation the
same way.

Reported per group (held-out test without BIPIA, BIPIA, all): precision,
recall, F1 and FPR at the threshold, FPR at a fixed 90% TPR, and ROC-AUC.

Example:
    After ``training.build_dataset``, ``training.train`` and
    ``training.export_onnx``::

        uv run python -m eval.classifier_eval
"""

from __future__ import annotations

import hashlib
import json
import statistics
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated

import numpy as np
import onnxruntime as ort
import typer
from tokenizers import Tokenizer

from shield.core.policy import load_policy
from shield.core.types import Role
from shield.layers.classifier import BundleConfig, Classifier
from shield.layers.heuristics import SignatureEngine
from training.metrics import report, threshold_at_fpr, threshold_at_tpr
from training.schema import Sample, read_samples

DATA = Path("training/data/processed")
BUNDLE = Path("models/classifier/onnx")
BASELINE = Path("models/hub/protectai-v2/onnx")
OUT = Path("eval/results/classifier.json")
CACHE = Path("models/eval-cache")
TARGET_VAL_FPR = 0.01
"""Benign false-positive rate allowed on validation when picking our
threshold; half the 2% acceptance bound, as a margin for the test split."""
FIXED_TPR = 0.9
BASELINE_DEFAULT_THRESHOLD = 0.5
GROUPS: dict[str, Callable[[Sample], bool]] = {
    "held_out": lambda s: not s.source.startswith("bipia"),
    "bipia": lambda s: s.source.startswith("bipia"),
    "all": lambda _: True,
}


def baseline_classifier(directory: Path) -> Classifier:
    """Wrap ProtectAI's ONNX export (labels SAFE, INJECTION) as a classifier."""
    model = directory / "model.onnx"
    data = model.read_bytes()
    tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
    tokenizer.no_truncation()
    tokenizer.no_padding()
    config = BundleConfig(
        labels=("benign", "injection"),
        window_tokens=512,
        cls_id=_token(tokenizer, "[CLS]"),
        sep_id=_token(tokenizer, "[SEP]"),
        pad_id=_token(tokenizer, "[PAD]"),
        sha256=hashlib.sha256(data).hexdigest(),
    )
    return Classifier(
        ort.InferenceSession(data, providers=["CPUExecutionProvider"]), tokenizer, config
    )


def _token(tokenizer: Tokenizer, token: str) -> int:
    token_id = tokenizer.token_to_id(token)
    if token_id is None:
        msg = f"tokenizer has no {token} token"
        raise ValueError(msg)
    return int(token_id)


@dataclass(frozen=True)
class Scores:
    """Attack scores for one split, and the median time per text."""

    values: np.ndarray
    median_ms: float


def _cache_key(classifier: Classifier, samples: Sequence[Sample]) -> str:
    texts = hashlib.sha256("\0".join(s.text for s in samples).encode()).hexdigest()
    return f"{classifier.model_sha256[:16]}-{texts[:16]}.json"


def score(classifier: Classifier, samples: Sequence[Sample], cache: Path | None = None) -> Scores:
    """Score every sample with ``classifier``.

    With ``cache``, scores are stored there under the model's hash and the
    texts' hash, and reused when both match (scoring the test split with the
    baseline takes several minutes).
    """
    path = None if cache is None else cache / _cache_key(classifier, samples)
    if path is not None and path.is_file():
        stored = json.loads(path.read_text(encoding="utf-8"))
        return Scores(np.array(stored["values"]), float(stored["median_ms"]))
    values, times = [], []
    for sample in samples:
        started = time.perf_counter()
        values.append(classifier.scan(sample.text).score)
        times.append((time.perf_counter() - started) * 1000)
    result = Scores(np.array(values), statistics.median(times))
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"values": values, "median_ms": result.median_ms}
        path.write_text(json.dumps(payload), encoding="utf-8")
    return result


def heuristic_flags(samples: Sequence[Sample], policy: str = "default") -> np.ndarray:
    """Whether the heuristics layer alone flags each sample under ``policy``."""
    engine = SignatureEngine.builtin()
    threshold = load_policy(policy).thresholds.heuristics_block
    roles = {True: Role.TOOL, False: Role.USER}
    return np.array([engine.scan(s.text, roles[s.is_indirect]).score >= threshold for s in samples])


def truth_of(samples: Sequence[Sample]) -> np.ndarray:
    """1 for attacks, 0 for benign samples."""
    return np.array([int(s.is_attack) for s in samples])


def group_reports(
    samples: Sequence[Sample], scores: np.ndarray, threshold: float
) -> dict[str, dict[str, float]]:
    """Metrics at ``threshold`` and at a fixed TPR, per group."""
    truth = truth_of(samples)
    out: dict[str, dict[str, float]] = {}
    for name, member in GROUPS.items():
        mask = np.array([member(s) for s in samples])
        t, sc = truth[mask], scores[mask]
        at_tpr = report(t, sc, threshold_at_tpr(t, sc, FIXED_TPR))
        out[name] = {**asdict(report(t, sc, threshold)), "fpr_at_tpr90": at_tpr.fpr}
    return out


def per_source_recall(samples: Sequence[Sample], flagged: np.ndarray) -> dict[str, float]:
    """Share flagged per source and label (recall for attacks, FPR for benign)."""
    keys = sorted({f"{s.source}:{s.label}" for s in samples})
    names = np.array([f"{s.source}:{s.label}" for s in samples])
    return {k: round(float(flagged[names == k].mean()), 4) for k in keys}


def calibrated(val: Sequence[Sample], scores: np.ndarray) -> float:
    """Highest-recall threshold whose validation FPR is at most the target."""
    return threshold_at_fpr(truth_of(val), scores, TARGET_VAL_FPR)


def evaluate(
    data: Path, bundle: Path, baseline: Path, cache: Path | None = None
) -> dict[str, object]:
    """Run the whole comparison and return the report."""
    val, test = read_samples(data / "val.jsonl"), read_samples(data / "test.jsonl")
    ours, theirs = Classifier.load(bundle), baseline_classifier(baseline)
    ours_val, ours_test = score(ours, val, cache), score(ours, test, cache)
    theirs_val, theirs_test = score(theirs, val, cache), score(theirs, test, cache)
    threshold = calibrated(val, ours_val.values)
    theirs_threshold = calibrated(val, theirs_val.values)
    heuristics = heuristic_flags(test)
    layered = (heuristics | (ours_test.values >= threshold)).astype(float)
    return {
        "threshold": threshold,
        "target_val_fpr": TARGET_VAL_FPR,
        "test_size": len(test),
        "models": {
            "classifier": group_reports(test, ours_test.values, threshold),
            "protectai_v2_default": group_reports(
                test, theirs_test.values, BASELINE_DEFAULT_THRESHOLD
            ),
            "protectai_v2_calibrated": group_reports(test, theirs_test.values, theirs_threshold),
            "heuristics_default": group_reports(test, heuristics.astype(float), 1.0),
            "heuristics_plus_classifier": group_reports(test, layered, 1.0),
        },
        "baseline_calibrated_threshold": theirs_threshold,
        "median_ms_per_text": {
            "classifier": round(ours_test.median_ms, 1),
            "protectai_v2": round(theirs_test.median_ms, 1),
        },
        "classifier_flag_rate_by_source": per_source_recall(test, ours_test.values >= threshold),
    }


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    data: Annotated[Path, typer.Option(help="Processed dataset directory.")] = DATA,
    bundle: Annotated[Path, typer.Option(help="Our classifier bundle.")] = BUNDLE,
    baseline: Annotated[Path, typer.Option(help="ProtectAI ONNX directory.")] = BASELINE,
    out: Annotated[Path, typer.Option(help="Where to write the JSON report.")] = OUT,
    cache: Annotated[Path, typer.Option(help="Score cache directory (git-ignored).")] = CACHE,
) -> None:
    """Evaluate and write the report."""
    result = evaluate(data, bundle, baseline, cache)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    typer.echo(json.dumps(result["models"], indent=2))


if __name__ == "__main__":
    app()
