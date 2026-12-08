"""Fine-tune DeBERTa-v3-small as the three-class injection classifier.

Reads ``training/data/processed/{train,val}.jsonl`` (from
``training.build_dataset``), applies the same text normalisation the shield
uses at inference time, and fine-tunes the pinned base model with a weighted
cross-entropy loss. The best epoch by validation ROC-AUC is saved as
safetensors in ``models/classifier/torch``; ``training.export_onnx`` turns it
into the int8 ONNX model the shield loads.

ADR 0013 records why this is a local script rather than a notebook, and the
choices below (base model, epochs, class weights, truncation).

Run it with ``uv run python -m training.train`` (about an hour on an Apple
M-series GPU).
"""

from __future__ import annotations

import json
import logging
import math
import random
import time
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import torch
import typer
from transformers import PreTrainedTokenizerBase

from shield.layers.classifier import classifier_text
from training.local import enable_activation_checkpointing, load_classifier, load_tokenizer
from training.metrics import roc_auc
from training.schema import LABELS, Sample, read_samples
from training.sources import MODELS_DIR

log = logging.getLogger(__name__)

BASE_MODEL = MODELS_DIR / "deberta-v3-small"
DATA = Path("training/data/processed")
OUT = Path("models/classifier/torch")
CACHE_RELEASE_STEPS = 50
MAX_LEN = 512
"""Tokens per training example; longer texts keep their head (ADR 0013)."""


@dataclass(frozen=True)
class TrainConfig:
    """Hyperparameters, saved next to the model as ``train_config.json``."""

    epochs: int = 2
    batch_tokens: int = 2_048
    """Upper bound on padded tokens per batch (batches are length-bucketed)."""
    max_batch: int = 16
    learning_rate: float = 3e-5
    warmup_share: float = 0.06
    weight_decay: float = 0.01
    seed: int = 13


@dataclass(frozen=True)
class Encoded:
    """A tokenised split: token ids per example and integer labels."""

    ids: list[list[int]]
    labels: list[int]


def pick_device() -> torch.device:
    """Apple GPU when present, then CUDA, then CPU."""
    if torch.backends.mps.is_available():
        return torch.device("mps")
    return torch.device("cuda" if torch.cuda.is_available() else "cpu")


def encode(samples: Sequence[Sample], tokenizer: PreTrainedTokenizerBase) -> Encoded:
    """Normalise and tokenise samples, truncating to ``MAX_LEN`` tokens."""
    texts = [classifier_text(s.text) for s in samples]
    ids = tokenizer(texts, truncation=True, max_length=MAX_LEN)["input_ids"]
    return Encoded(ids=ids, labels=[LABELS.index(s.label) for s in samples])


def class_weights(labels: Sequence[int]) -> torch.Tensor:
    """Square-root inverse-frequency weights, scaled to average one."""
    counts = Counter(labels)
    raw = [1.0 / math.sqrt(counts[i]) for i in range(len(LABELS))]
    mean = sum(raw) / len(raw)
    return torch.tensor([w / mean for w in raw], dtype=torch.float32)


def batches(
    data: Encoded, config: TrainConfig, rng: random.Random | None = None
) -> Iterator[list[int]]:
    """Yield index batches of similar length within the token budget.

    With ``rng`` the order is shuffled within length buckets and across
    batches (training); without it batches come in length order (evaluation).
    """
    order = sorted(range(len(data.ids)), key=lambda i: len(data.ids[i]))
    if rng is not None:
        order = sorted(order, key=lambda i: (len(data.ids[i]) // 32, rng.random()))
    out: list[list[int]] = []
    current: list[int] = []
    for i in order:
        width = max(len(data.ids[i]), *(len(data.ids[j]) for j in current)) if current else 0
        if current and (
            len(current) >= config.max_batch or width * (len(current) + 1) > config.batch_tokens
        ):
            out.append(current)
            current = []
        current.append(i)
    if current:
        out.append(current)
    if rng is not None:
        rng.shuffle(out)
    yield from out


def collate(data: Encoded, index: Sequence[int], pad_id: int) -> dict[str, torch.Tensor]:
    """Right-pad one batch into ``input_ids``, ``attention_mask`` and ``labels``."""
    width = max(len(data.ids[i]) for i in index)
    ids = torch.full((len(index), width), pad_id, dtype=torch.long)
    mask = torch.zeros((len(index), width), dtype=torch.long)
    for row, i in enumerate(index):
        seq = data.ids[i]
        ids[row, : len(seq)] = torch.tensor(seq, dtype=torch.long)
        mask[row, : len(seq)] = 1
    labels = torch.tensor([data.labels[i] for i in index], dtype=torch.long)
    return {"input_ids": ids, "attention_mask": mask, "labels": labels}


def attack_scores(probabilities: np.ndarray) -> np.ndarray:
    """Attack score per row: one minus the benign probability."""
    return np.asarray(1.0 - probabilities[:, LABELS.index("benign")])


@torch.no_grad()
def predict(model: torch.nn.Module, data: Encoded, config: TrainConfig, pad_id: int) -> np.ndarray:
    """Class probabilities for every example, in input order."""
    model.eval()
    device = next(model.parameters()).device
    out = np.zeros((len(data.ids), len(LABELS)), dtype=np.float32)
    for index in batches(data, config):
        batch = collate(data, index, pad_id)
        logits = model(
            input_ids=batch["input_ids"].to(device),
            attention_mask=batch["attention_mask"].to(device),
        ).logits
        out[index] = torch.softmax(logits.float(), dim=-1).cpu().numpy()
    return out


def validation_auc(probabilities: np.ndarray, labels: Sequence[int]) -> float:
    """ROC-AUC of the attack score against attack-or-not labels."""
    benign = LABELS.index("benign")
    truth = np.array([label != benign for label in labels], dtype=int)
    return roc_auc(truth, attack_scores(probabilities))


def _schedule(
    optimizer: torch.optim.Optimizer, total: int, warmup: int
) -> torch.optim.lr_scheduler.LambdaLR:
    def factor(step: int) -> float:
        if step < warmup:
            return (step + 1) / warmup
        return max(0.0, (total - step) / max(1, total - warmup))

    return torch.optim.lr_scheduler.LambdaLR(optimizer, factor)


def train_epoch(
    model: torch.nn.Module,
    data: Encoded,
    config: TrainConfig,
    parts: tuple[torch.optim.Optimizer, torch.optim.lr_scheduler.LambdaLR, torch.nn.Module, int],
) -> float:
    """Run one epoch and return the mean training loss."""
    optimizer, scheduler, loss_fn, pad_id = parts
    model.train()
    device = next(model.parameters()).device
    rng = random.Random(config.seed + scheduler.last_epoch)
    total, steps, started = 0.0, 0, time.monotonic()
    for index in batches(data, config, rng):
        batch = {k: v.to(device) for k, v in collate(data, index, pad_id).items()}
        logits = model(input_ids=batch["input_ids"], attention_mask=batch["attention_mask"]).logits
        loss = loss_fn(logits.float(), batch["labels"])
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        optimizer.step()
        scheduler.step()
        optimizer.zero_grad()
        total, steps = total + loss.item(), steps + 1
        if steps % CACHE_RELEASE_STEPS == 0 and device.type == "mps":
            # Variable batch shapes leave freed blocks in the MPS cache; on a
            # 16 GB machine that cache alone can push the system into swap.
            torch.mps.empty_cache()
        if steps % 100 == 0:
            log.info("step %d loss %.4f (%.0fs)", steps, total / steps, time.monotonic() - started)
    return total / max(1, steps)


def train(config: TrainConfig, data_dir: Path = DATA, out: Path = OUT) -> dict[str, float]:
    """Fine-tune, keep the best epoch by validation ROC-AUC, and save it."""
    torch.manual_seed(config.seed)
    device = pick_device()
    tokenizer = load_tokenizer(BASE_MODEL)
    # float32 explicitly: the checkpoint is stored in float16, and training in
    # float16 with AdamW diverges to NaN.
    model = load_classifier(BASE_MODEL, LABELS)
    module: torch.nn.Module = model
    module.to(device)
    # Recompute activations in the backward pass: 512-token batches otherwise
    # need over 6 GB of GPU memory, too much next to other apps on 16 GB.
    enable_activation_checkpointing(model)
    train_set = encode(read_samples(data_dir / "train.jsonl"), tokenizer)
    val_set = encode(read_samples(data_dir / "val.jsonl"), tokenizer)
    steps = config.epochs * sum(1 for _ in batches(train_set, config, random.Random(0)))
    optimizer = torch.optim.AdamW(
        model.parameters(), lr=config.learning_rate, weight_decay=config.weight_decay
    )
    scheduler = _schedule(optimizer, steps, int(steps * config.warmup_share))
    loss_fn = torch.nn.CrossEntropyLoss(weight=class_weights(train_set.labels).to(device))
    pad_id = int(tokenizer.pad_token_id)
    history: dict[str, float] = {}
    best = -1.0
    for epoch in range(1, config.epochs + 1):
        loss = train_epoch(model, train_set, config, (optimizer, scheduler, loss_fn, pad_id))
        auc = validation_auc(predict(model, val_set, config, pad_id), val_set.labels)
        log.info("epoch %d: train loss %.4f, val ROC-AUC %.4f", epoch, loss, auc)
        history[f"epoch{epoch}_loss"], history[f"epoch{epoch}_val_auc"] = loss, auc
        if auc > best:
            best = auc
            model.save_pretrained(out, safe_serialization=True)
            tokenizer.save_pretrained(out)
    history["best_val_auc"] = best
    (out / "train_config.json").write_text(
        json.dumps({"config": asdict(config), "history": history}, indent=2) + "\n",
        encoding="utf-8",
    )
    return history


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(epochs: int = 2, learning_rate: float = 3e-5) -> None:
    """Fine-tune the classifier and print the training history."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    history = train(TrainConfig(epochs=epochs, learning_rate=learning_rate))
    typer.echo(json.dumps(history, indent=2))


if __name__ == "__main__":
    app()
