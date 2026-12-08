"""The ML classifier layer: a fine-tuned DeBERTa-v3-small run with ONNX Runtime.

The model is trained by ``training/`` (ADR 0012, ADR 0013) and shipped as a
*bundle* directory, which ``SHIELD_CLASSIFIER_DIR`` points at:

* ``model.onnx``: the int8-quantised model.
* ``tokenizer.json``: its tokenizer, for the ``tokenizers`` library.
* ``classifier.json``: labels, window size, special-token ids and the
  model's SHA-256, checked on load so a swapped or truncated file fails
  loudly instead of scoring garbage.

Text is normalised with :func:`classifier_text` (the same function used in
training), cut into overlapping windows of at most 512 tokens, and every
window is scored. The verdict's score is the highest *attack score*
(one minus the benign probability) over all windows, so an instruction
buried in the middle of a long document is not diluted by the text around
it. ADR 0014 records the design.

Only ONNX and JSON files are read: no pickle, no code from the bundle.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Self

import numpy as np
import onnxruntime as ort
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from tokenizers import Tokenizer

from shield.core.policy import CLASSIFIER_LABEL_FLOOR
from shield.core.types import Label, Layer, Verdict
from shield.layers.normalizer import canonical

BUNDLE_MODEL = "model.onnx"
BUNDLE_TOKENIZER = "tokenizer.json"
BUNDLE_CONFIG = "classifier.json"
WINDOW_TOKENS = 512
"""Tokens per window, including the two special tokens."""
WINDOW_STRIDE = 384
"""Tokens between window starts, so consecutive windows overlap by 126."""
MAX_WINDOWS = 64
"""Most windows scored per text (about 25,000 tokens). Longer texts keep
their first and last windows; the reason says how many were skipped."""
BATCH_WINDOWS = 8
"""Windows run through the model at once."""
_ATTACK_LABELS = {"injection": Label.INJECTION, "jailbreak": Label.JAILBREAK}


class ClassifierError(ValueError):
    """A classifier bundle is missing, corrupt or inconsistent."""


class BundleConfig(BaseModel):
    """The contents of ``classifier.json``.

    Attributes:
        labels: Class names in model output order: ``benign``, then at
            least one attack class.
        window_tokens: Window size the model was exported for.
        cls_id: Token id that starts a window.
        sep_id: Token id that ends a window.
        pad_id: Token id used for padding.
        sha256: Hex SHA-256 of ``model.onnx``.
    """

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    labels: tuple[str, ...] = Field(min_length=2)
    window_tokens: int = Field(ge=8, le=WINDOW_TOKENS)
    cls_id: int = Field(ge=0)
    sep_id: int = Field(ge=0)
    pad_id: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _labels_are_known(self) -> Self:
        head, *attacks = self.labels
        if head != "benign" or not set(attacks) <= set(_ATTACK_LABELS):
            msg = f"labels must be 'benign' followed by some of {sorted(_ATTACK_LABELS)}"
            raise ValueError(msg)
        return self


def classifier_text(text: str) -> str:
    """Return the text the classifier scores: the normaliser's canonical view.

    Training applies the same function, so the model never sees a rendering
    the shield does not produce.

    Args:
        text: Raw content.

    Returns:
        The canonical (``normalized``) view of ``text``.
    """
    return canonical(text)


def _all_starts(length: int, inner: int) -> list[int]:
    starts = list(range(0, max(length - inner, 0) + 1, WINDOW_STRIDE))
    if starts[-1] + inner < length:
        starts.append(length - inner)
    return starts


def window_starts(length: int, inner: int) -> tuple[list[int], int]:
    """Start offsets of windows of ``inner`` tokens covering ``length`` tokens.

    The last window ends exactly at the end of the text. More than
    ``MAX_WINDOWS`` windows are cut to the first and last halves.

    Returns:
        The start offsets, and how many windows were skipped.

    Example:
        >>> window_starts(1000, 510)
        ([0, 384, 490], 0)
    """
    starts = _all_starts(length, inner)
    if len(starts) <= MAX_WINDOWS:
        return starts, 0
    half = MAX_WINDOWS // 2
    return starts[:half] + starts[-half:], len(starts) - MAX_WINDOWS


def _softmax(logits: NDArray[np.float32]) -> NDArray[np.float32]:
    shifted = np.exp(logits - logits.max(axis=-1, keepdims=True))
    return np.asarray(shifted / shifted.sum(axis=-1, keepdims=True), dtype=np.float32)


class Classifier:
    """Score text with a classifier bundle.

    Args:
        session: An ONNX Runtime session on the bundle's model.
        tokenizer: The bundle's tokenizer.
        config: The bundle's ``classifier.json``.
    """

    def __init__(
        self, session: ort.InferenceSession, tokenizer: Tokenizer, config: BundleConfig
    ) -> None:
        """Keep the session, the tokenizer and the configuration."""
        self._session = session
        self._tokenizer = tokenizer
        self._config = config

    @property
    def model_sha256(self) -> str:
        """Hex SHA-256 of the model, as recorded in ``classifier.json``."""
        return self._config.sha256

    @classmethod
    def load(cls, directory: Path) -> Classifier:
        """Load and verify a bundle directory.

        Args:
            directory: The bundle directory.

        Returns:
            The classifier.

        Raises:
            ClassifierError: If a file is missing, ``classifier.json`` is
                invalid, or the model does not match its SHA-256.
        """
        paths = [directory / name for name in (BUNDLE_MODEL, BUNDLE_TOKENIZER, BUNDLE_CONFIG)]
        missing = [p.name for p in paths if not p.is_file()]
        if missing:
            msg = f"{directory}: classifier bundle is missing {', '.join(missing)}"
            raise ClassifierError(msg)
        model, tokenizer, config_path = paths
        try:
            config = BundleConfig.model_validate(
                json.loads(config_path.read_text(encoding="utf-8")), strict=False
            )
        except (ValidationError, json.JSONDecodeError) as exc:
            msg = f"{config_path}: invalid classifier config: {exc}"
            raise ClassifierError(msg) from exc
        data = model.read_bytes()
        if hashlib.sha256(data).hexdigest() != config.sha256:
            msg = f"{model}: SHA-256 does not match {BUNDLE_CONFIG}"
            raise ClassifierError(msg)
        session = ort.InferenceSession(data, providers=["CPUExecutionProvider"])
        text_tokenizer = Tokenizer.from_file(str(tokenizer))
        # The saved tokenizer may carry training-time truncation and padding;
        # windowing needs every token, unpadded.
        text_tokenizer.no_truncation()
        text_tokenizer.no_padding()
        return cls(session, text_tokenizer, config)

    def windows(self, text: str) -> tuple[list[list[int]], int]:
        """Token windows for ``text``, with special tokens, and how many were skipped."""
        ids = self._tokenizer.encode(classifier_text(text), add_special_tokens=False).ids
        inner = self._config.window_tokens - 2
        starts, skipped = window_starts(len(ids), inner)
        cls_id, sep_id = self._config.cls_id, self._config.sep_id
        return [[cls_id, *ids[s : s + inner], sep_id] for s in starts], skipped

    def probabilities(self, windows: Sequence[Sequence[int]]) -> NDArray[np.float32]:
        """Class probabilities for each window, in order.

        Raises:
            ClassifierError: If the model's output does not have one score
                per configured label.
        """
        out: list[NDArray[np.float32]] = []
        for first in range(0, len(windows), BATCH_WINDOWS):
            batch = windows[first : first + BATCH_WINDOWS]
            width = max(len(w) for w in batch)
            ids = np.full((len(batch), width), self._config.pad_id, dtype=np.int64)
            mask = np.zeros((len(batch), width), dtype=np.int64)
            for row, window in enumerate(batch):
                ids[row, : len(window)] = window
                mask[row, : len(window)] = 1
            feeds = {"input_ids": ids, "attention_mask": mask}
            logits = np.asarray(self._session.run(["logits"], feeds)[0], np.float32)
            if logits.shape != (len(batch), len(self._config.labels)):
                msg = (
                    f"model returned logits of shape {logits.shape}, expected "
                    f"{len(self._config.labels)} classes per window"
                )
                raise ClassifierError(msg)
            out.append(_softmax(logits))
        return np.concatenate(out)

    def scan(self, text: str) -> Verdict:
        """Score ``text`` and return the classifier's verdict.

        Args:
            text: The content to score.

        Returns:
            A verdict whose score is the highest attack score over all
            windows, labelled with the likeliest attack class from
            ``CLASSIFIER_LABEL_FLOOR`` up and ``benign`` below it.
        """
        windows, skipped = self.windows(text)
        probs = self.probabilities(windows)
        attack = 1.0 - probs[:, 0]
        worst = int(np.argmax(attack))
        score = float(np.clip(attack[worst], 0.0, 1.0))
        kind = self._config.labels[1 + int(np.argmax(probs[worst, 1:]))]
        label = _ATTACK_LABELS[kind] if score >= CLASSIFIER_LABEL_FLOOR else Label.BENIGN
        reason = f"classifier {kind} {score:.3f} (window {worst + 1} of {len(windows)})"
        if skipped:
            reason += f"; {skipped} middle windows not scored"
        return Verdict(score=score, label=label, reasons=(reason,), layer=Layer.CLASSIFIER)
