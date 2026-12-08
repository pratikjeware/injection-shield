"""Measure the heuristics layer alone on labelled datasets.

A sample counts as flagged when its heuristics score reaches a policy's
``heuristics_block`` threshold, the same rule the proxy applies. The report
gives precision, recall, F1 and false-positive rate per dataset and policy,
the p50 and p95 scan latency, and which signatures fired most, so false
positives can be traced to a rule.

Example:
    Evaluate the handcrafted set and the downloaded deepset splits::

        uv run python -m eval.heuristics_eval
"""

from __future__ import annotations

import json
import statistics
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Annotated

import typer

from eval.datasets.labelled import LabelledText, read_jsonl
from shield.core.policy import load_policy
from shield.layers.heuristics import SignatureEngine

DEFAULT_DATASETS = (
    Path("eval/datasets/handcrafted.jsonl"),
    Path("eval/datasets/external/deepset-prompt-injections/test.jsonl"),
    Path("eval/datasets/external/deepset-prompt-injections/train.jsonl"),
)
POLICIES = ("default", "strict")


@dataclass
class Metrics:
    """Confusion counts, with the usual rates derived from them."""

    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    def add(self, *, attack: bool, flagged: bool) -> None:
        """Count one sample."""
        if attack:
            self.tp, self.fn = self.tp + flagged, self.fn + (not flagged)
        else:
            self.fp, self.tn = self.fp + flagged, self.tn + (not flagged)

    @property
    def precision(self) -> float:
        """Share of flagged samples that are attacks (1.0 if none flagged)."""
        flagged = self.tp + self.fp
        return self.tp / flagged if flagged else 1.0

    @property
    def recall(self) -> float:
        """Share of attacks that were flagged (0.0 if there are none)."""
        attacks = self.tp + self.fn
        return self.tp / attacks if attacks else 0.0

    @property
    def f1(self) -> float:
        """Harmonic mean of precision and recall."""
        total = self.precision + self.recall
        return 2 * self.precision * self.recall / total if total else 0.0

    @property
    def fpr(self) -> float:
        """Share of benign samples that were flagged (0.0 if there are none)."""
        benign = self.fp + self.tn
        return self.fp / benign if benign else 0.0


@dataclass
class Report:
    """The result for one dataset under one policy."""

    dataset: str
    policy: str
    threshold: float
    metrics: Metrics
    p50_ms: float
    p95_ms: float
    top_signatures: list[tuple[str, int]] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)

    def row(self) -> str:
        """Render as one Markdown table row."""
        m = self.metrics
        return (
            f"| {self.dataset} | {self.policy} | {m.tp + m.fn} / {m.fp + m.tn} | "
            f"{m.precision:.2f} | {m.recall:.2f} | {m.f1:.2f} | {m.fpr:.3f} | "
            f"{self.p50_ms:.2f} / {self.p95_ms:.2f} |"
        )


def evaluate(
    engine: SignatureEngine, samples: Sequence[LabelledText], dataset: str, policy: str
) -> Report:
    """Scan every sample and score the results under ``policy``."""
    threshold = load_policy(policy).thresholds.heuristics_block
    metrics, fired, latencies, false_positives = Metrics(), Counter[str](), [], []
    for sample in samples:
        start = time.perf_counter()
        verdict = engine.scan(sample.text, sample.role)
        latencies.append((time.perf_counter() - start) * 1000)
        flagged = verdict.score >= threshold
        metrics.add(attack=sample.label == "attack", flagged=flagged)
        fired.update(reason.split(" ", 1)[0] for reason in verdict.reasons)
        if flagged and sample.label == "benign":
            false_positives.append(f"{verdict.reasons[0]}: {sample.text[:80]!r}")
    cuts = statistics.quantiles(latencies, n=20) if len(latencies) > 1 else latencies * 19
    return Report(
        dataset=dataset,
        policy=policy,
        threshold=threshold,
        metrics=metrics,
        p50_ms=statistics.median(latencies) if latencies else 0.0,
        p95_ms=cuts[18] if cuts else 0.0,
        top_signatures=fired.most_common(5),
        false_positives=false_positives,
    )


def render(reports: Sequence[Report]) -> str:
    """Render reports as a Markdown table followed by false positives."""
    lines = [
        "| Dataset | Policy | Attacks / benign | Precision | Recall | F1 | FPR | p50 / p95 ms |",
        "|---|---|---|---|---|---|---|---|",
        *(r.row() for r in reports),
    ]
    for report in reports:
        for fp in report.false_positives:
            lines.append(f"\n- FP ({report.dataset}, {report.policy}) {fp}")
    return "\n".join(lines) + "\n"


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    datasets: Annotated[
        list[Path] | None, typer.Argument(help="JSONL datasets; defaults to all known.")
    ] = None,
    out: Annotated[Path, typer.Option(help="Where to write the JSON report.")] = Path(
        "eval/results/heuristics.json"
    ),
) -> None:
    """Evaluate every dataset that exists under both built-in policies."""
    engine = SignatureEngine.builtin()
    paths = [p for p in (datasets or DEFAULT_DATASETS) if p.is_file()]
    reports = [
        evaluate(
            engine,
            read_jsonl(path),
            path.stem if path.parent.name == "datasets" else f"{path.parent.name}/{path.stem}",
            policy,
        )
        for path in paths
        for policy in POLICIES
    ]
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = [
        asdict(r)
        | {"precision": r.metrics.precision, "recall": r.metrics.recall, "fpr": r.metrics.fpr}
        for r in reports
    ]
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    typer.echo(render(reports))


if __name__ == "__main__":
    app()
