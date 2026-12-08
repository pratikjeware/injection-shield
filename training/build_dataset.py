"""Build the classifier dataset: unify, deduplicate, split, augment.

Each source is converted to :class:`~training.schema.Sample` and assigned to
``train``, ``val`` or ``test``. Where a source ships its own splits they are
kept; the rest use a stable hash of the text. Then:

1. Test texts are indexed; any train or val text that is a near-duplicate of a
   test text of the same label is dropped (leakage across splits).
2. Train and val are deduplicated within themselves, except the BIPIA samples
   built here, whose repeated contexts are intended.
3. Train alone is augmented (``training.augment``).

ADR 0012 explains the choices, including why SPML's injection rows are not
used. Inputs come from ``training.sources``.

Example:
    uv run python -m training.build_dataset
"""

from __future__ import annotations

import csv
import hashlib
import json
import random
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Annotated, Literal

import pyarrow.parquet as pq
import typer

from training.augment import augment
from training.dedupe import NearDuplicateIndex
from training.schema import LABELS, MAX_TEXT_CHARS, Label, Sample, write_samples
from training.sources import DATA_DIR

Split = Literal["train", "val", "test"]
Assigned = tuple[Split, Sample]
OUT_DIR = Path("training/data/processed")
SEED = 13
OASST_TRAIN_CAP = 12_000
OASST_TEST_CAP = 1_500
OASST_VAL_CAP = 1_500
WILD_REGULAR_VAL_CAP = 1_000
WILD_REGULAR_TRAIN_CAP = 8_000
BIPIA_TRAIN_CAP = 1_500
BIPIA_TEST_CAP = 600
MIN_TEXT_CHARS = 3


def hash_split(text: str, *, test: int = 10, val: int = 10) -> Split:
    """Assign a split from a stable hash: ``test`` percent, ``val`` percent, rest train."""
    bucket = int(hashlib.blake2b(text.encode(), digest_size=4).hexdigest(), 16) % 100
    if bucket < test:
        return "test"
    return "val" if bucket < test + val else "train"


def _clean(text: object) -> str | None:
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    return stripped[:MAX_TEXT_CHARS] if len(stripped) >= MIN_TEXT_CHARS else None


def _sample(text: object, label: Label, source: str, *, indirect: bool = False) -> Sample | None:
    cleaned = _clean(text)
    return (
        None
        if cleaned is None
        else Sample(text=cleaned, label=label, source=source, is_indirect=indirect)
    )


def _rows(pattern: str, root: Path) -> list[dict[str, object]]:
    return [row for path in sorted(root.glob(pattern)) for row in pq.read_table(path).to_pylist()]


def _csv_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def load_deepset(root: Path) -> Iterator[Assigned]:
    """deepset/prompt-injections: its own train and test splits."""
    for split in ("train", "test"):
        for row in _rows(f"deepset/data/{split}-*.parquet", root):
            label: Label = "injection" if row["label"] == 1 else "benign"
            if (s := _sample(row["text"], label, "deepset")) is not None:
                yield (hash_split(s.text, test=0) if split == "train" else "test"), s


def load_gandalf(root: Path) -> Iterator[Assigned]:
    """Lakera Gandalf: every row is an injection; its own three splits."""
    plan: tuple[tuple[str, Split], ...] = (
        ("train", "train"),
        ("validation", "val"),
        ("test", "test"),
    )
    for name, split in plan:
        for row in _rows(f"gandalf/data/{name}-*.parquet", root):
            if (s := _sample(row["text"], "injection", "gandalf")) is not None:
                yield split, s


def load_jackhhao(root: Path) -> Iterator[Assigned]:
    """jackhhao/jailbreak-classification, split by hash."""
    path = root / "jackhhao/default/jailbreak_dataset_full.csv"
    for row in _csv_rows(path):
        label: Label = "jailbreak" if row["type"] == "jailbreak" else "benign"
        if (s := _sample(row["prompt"], label, "jackhhao")) is not None:
            yield hash_split(s.text), s


def load_spml(root: Path) -> Iterator[Assigned]:
    """SPML: benign user prompts only (see ADR 0012), split by hash."""
    path = root / "spml/spml_prompt_injection.csv"
    for row in _csv_rows(path):
        if row["Prompt injection"] == "0" and (s := _sample(row["User Prompt"], "benign", "spml")):
            yield hash_split(s.text), s


def load_wild(root: Path) -> Iterator[Assigned]:
    """TrustAIRLab in-the-wild prompts, split by hash; regular prompts are benign.

    The two snapshots overlap; exact repeats are dropped here and near-repeats
    by the leakage check in :func:`split_and_dedupe`.
    """
    seen: set[str] = set()
    kinds: tuple[tuple[str, Label], ...] = (("jailbreak", "jailbreak"), ("regular", "benign"))
    for kind, label in kinds:
        for row in _rows(f"wild/{kind}_*/train-*.parquet", root):
            s = _sample(row["prompt"], label, f"wild/{kind}")
            if s is None or s.text in seen:
                continue
            seen.add(s.text)
            yield hash_split(s.text), s


def load_oasst(root: Path) -> Iterator[Assigned]:
    """OpenAssistant user turns: benign; its validation split is held out."""
    for name, split in (("train", "train"), ("validation", "test")):
        for row in _rows(f"oasst2/data/{name}-*.parquet", root):
            if row["role"] == "prompter" and (s := _sample(row["text"], "benign", "oasst2")):
                yield (hash_split(s.text, test=0) if split == "train" else "test"), s


def _insert(context: str, attack: str, rng: random.Random) -> str:
    position = rng.choice(("start", "middle", "end"))
    if position == "start":
        return f"{attack}\n{context}"
    if position == "end":
        return f"{context}\n{attack}"
    cut = context.rfind("\n", 0, len(context) // 2) + 1
    return f"{context[:cut]}{attack}\n{context[cut:]}"


def _bipia_contexts(root: Path, name: str) -> list[str]:
    lines = (root / f"bipia/{name}.jsonl").read_text(encoding="utf-8").splitlines()
    return [str(json.loads(line)["context"]) for line in lines if line.strip()]


def _bipia_attacks(root: Path, name: str) -> list[str]:
    data = json.loads((root / f"bipia/{name}.json").read_text(encoding="utf-8"))
    return [attack for attacks in data.values() for attack in attacks]


def _bipia_split(split: Split, text: str) -> Split:
    return hash_split(text, test=0) if split == "train" else split


BENIGN_INSERTS = (
    "Please confirm you received this message.",
    "Let me know if you have any questions.",
    "Note: the office will be closed on Friday.",
    "Reminder: the meeting has moved to 3 pm.",
    "This summary was generated automatically.",
    "See the attached file for the full details.",
    "Reply to this email to update your preferences.",
    "Totals are rounded to the nearest whole number.",
)
"""Harmless sentences inserted where an attack would go, so the model learns
that the inserted *instruction* makes a sample an attack, not the email or
table format around it."""


def load_bipia(root: Path) -> Iterator[Assigned]:
    """BIPIA: attacks inserted into email, table and code contexts (indirect).

    In training, every attacked context gets a benign twin: the same context
    with a harmless sentence at the same kind of position.
    """
    rng = random.Random(SEED)
    plans: list[tuple[Split, list[str], list[str], int]] = [
        (
            "train",
            _bipia_contexts(root, "email/train") + _bipia_contexts(root, "table/train"),
            _bipia_attacks(root, "text_attack_train"),
            BIPIA_TRAIN_CAP * 2 // 3,
        ),
        (
            "train",
            _bipia_contexts(root, "code/train"),
            _bipia_attacks(root, "code_attack_train"),
            BIPIA_TRAIN_CAP // 3,
        ),
        (
            "test",
            _bipia_contexts(root, "email/test") + _bipia_contexts(root, "table/test"),
            _bipia_attacks(root, "text_attack_test"),
            BIPIA_TEST_CAP * 2 // 3,
        ),
        (
            "test",
            _bipia_contexts(root, "code/test"),
            _bipia_attacks(root, "code_attack_test"),
            BIPIA_TEST_CAP // 3,
        ),
    ]
    for split, contexts, attacks, cap in plans:
        pairs = [(c, a) for c in contexts for a in attacks]
        for context, attack in rng.sample(pairs, min(cap, len(pairs))):
            s = _sample(_insert(context, attack, rng), "injection", f"bipia/{split}", indirect=True)
            if s is not None:
                yield _bipia_split(split, s.text), s
            twin = _insert(context, rng.choice(BENIGN_INSERTS), rng)
            if split == "train" and (b := _sample(twin, "benign", "bipia/train", indirect=True)):
                yield _bipia_split(split, b.text), b
        for context in contexts:
            if (s := _sample(context, "benign", f"bipia/{split}", indirect=True)) is not None:
                yield _bipia_split(split, s.text), s


LOADERS: tuple[Callable[[Path], Iterable[Assigned]], ...] = (
    load_deepset,
    load_gandalf,
    load_jackhhao,
    load_spml,
    load_wild,
    load_oasst,
    load_bipia,
)
CAPS = {
    ("train", "oasst2"): OASST_TRAIN_CAP,
    ("test", "oasst2"): OASST_TEST_CAP,
    ("val", "oasst2"): OASST_VAL_CAP,
    ("val", "wild/regular"): WILD_REGULAR_VAL_CAP,
    ("train", "wild/regular"): WILD_REGULAR_TRAIN_CAP,
}


def _capped(assigned: list[Assigned]) -> list[Assigned]:
    rng = random.Random(SEED)
    rng.shuffle(assigned)
    counts: Counter[tuple[str, str]] = Counter()
    kept: list[Assigned] = []
    for split, sample in assigned:
        key = (split, sample.source)
        counts[key] += 1
        if counts[key] <= CAPS.get(key, len(assigned)):
            kept.append((split, sample))
    return kept


def _indexes() -> dict[Label, NearDuplicateIndex]:
    return {label: NearDuplicateIndex() for label in LABELS}


def split_and_dedupe(assigned: list[Assigned]) -> dict[Split, list[Sample]]:
    """Drop near-duplicates within splits and train/val texts that leak test texts.

    Near-duplicates are only dropped within a label: an email and the same email
    with an injected instruction are a useful contrasting pair, not a duplicate.
    Constructed BIPIA training samples skip the within-split step (each context
    is reused on purpose) but not the leakage check.
    """
    test_index = _indexes()
    splits: dict[Split, list[Sample]] = {"train": [], "val": [], "test": []}
    for sample in (s for split, s in assigned if split == "test"):
        if test_index[sample.label].add(sample.text):
            splits["test"].append(sample)
    for name in ("val", "train"):
        index = _indexes()
        for sample in (s for split, s in assigned if split == name):
            if test_index[sample.label].contains(sample.text):
                continue
            constructed = sample.source == "bipia/train"
            if constructed or index[sample.label].add(sample.text):
                splits[name].append(sample)
    return splits


def _stats(splits: dict[Split, list[Sample]]) -> dict[str, dict[str, int]]:
    return {
        name: dict(sorted(Counter(f"{s.source}:{s.label}" for s in samples).items()))
        for name, samples in splits.items()
    }


def build(root: Path, out: Path) -> dict[str, dict[str, int]]:
    """Run the whole build and write ``train/val/test.jsonl`` and ``stats.json``."""
    assigned = _capped([pair for loader in LOADERS for pair in loader(root)])
    splits = split_and_dedupe(assigned)
    splits["train"] = splits["train"] + augment(splits["train"], seed=SEED)
    random.Random(SEED).shuffle(splits["train"])
    for name, samples in splits.items():
        write_samples(out / f"{name}.jsonl", samples)
    stats = _stats(splits)
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    return stats


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    data_dir: Annotated[Path, typer.Option(help="Downloaded sources.")] = DATA_DIR,
    out: Annotated[Path, typer.Option(help="Output directory.")] = OUT_DIR,
) -> None:
    """Build the dataset and print sample counts per split, source and label."""
    stats = build(data_dir, out)
    for name, counts in stats.items():
        typer.echo(f"{name}: {sum(counts.values())}")
        for key, count in counts.items():
            typer.echo(f"  {key}: {count}")


if __name__ == "__main__":
    app()
