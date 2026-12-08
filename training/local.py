"""Load checkpoints from local directories only, as safetensors only.

Every Hugging Face download goes through ``training.sources``, pinned to a
commit. Everything after that reads local directories, so these helpers pass
``local_files_only=True`` (no network, ever) and ``use_safetensors=True``
(never a pickle checkpoint, which could run code on load). The threat model
allows models only as safetensors or ONNX.

Bandit's B615 asks for a pinned revision on every ``from_pretrained`` call;
it does not apply to local directories, so these calls are exempted
(https://github.com/pratikjeware/injection-shield/issues/2) and
``tests/training/test_local.py`` checks that every such call stays local.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

import torch
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    PreTrainedModel,
    PreTrainedTokenizerBase,
)


class _Checkpointable(Protocol):
    """The part of ``PreTrainedModel`` used here, typed (transformers leaves it untyped)."""

    def activation_checkpointing_enable(self) -> object:
        """Recompute activations in the backward pass instead of storing them."""


def enable_activation_checkpointing(model: _Checkpointable) -> None:
    """Trade compute for memory: recompute activations during the backward pass."""
    model.activation_checkpointing_enable()


def load_tokenizer(directory: Path) -> PreTrainedTokenizerBase:
    """Load the tokenizer saved in ``directory``."""
    # Local directory only, so a revision pin does not apply; see issue 2.
    return AutoTokenizer.from_pretrained(directory, local_files_only=True)  # nosec B615


def load_classifier(directory: Path, labels: Sequence[str] | None = None) -> PreTrainedModel:
    """Load a sequence classifier in float32 from ``directory``.

    Args:
        directory: A checkpoint directory with ``model.safetensors``.
        labels: Class names for a new classification head, or ``None`` to
            keep the checkpoint's own head.

    Returns:
        The model, on the CPU.
    """
    if labels is None:
        # Local directory only, so a revision pin does not apply; see issue 2.
        model: PreTrainedModel = AutoModelForSequenceClassification.from_pretrained(  # nosec B615
            directory, local_files_only=True, use_safetensors=True, dtype=torch.float32
        )
        return model
    # Local directory only, so a revision pin does not apply; see issue 2.
    fresh: PreTrainedModel = AutoModelForSequenceClassification.from_pretrained(  # nosec B615
        directory,
        local_files_only=True,
        use_safetensors=True,
        dtype=torch.float32,
        num_labels=len(labels),
        id2label=dict(enumerate(labels)),
        label2id={label: i for i, label in enumerate(labels)},
    )
    return fresh
