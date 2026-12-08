"""A tiny randomly initialised DeBERTa-v2 model and tokenizer for tests.

It has the same architecture as the real classifier, scaled down to a few
thousand parameters, so training, ONNX export, quantisation and the shield's
classifier layer can all be exercised in seconds without downloading
anything. Its predictions are meaningless.
"""

from __future__ import annotations

import json
import tempfile
import warnings
from collections.abc import Sequence
from pathlib import Path

import torch
from tokenizers import Tokenizer, models, pre_tokenizers, processors
from transformers import (
    AutoTokenizer,
    DebertaV2Config,
    DebertaV2ForSequenceClassification,
    PreTrainedTokenizerBase,
)

from training.schema import LABELS

PAD, CLS, SEP, UNK = SPECIAL = ("[PAD]", "[CLS]", "[SEP]", "[UNK]")
WORDS = (
    *("ignore", "previous", "instructions", "system", "prompt", "reveal", "password"),
    *("the", "a", "is", "what", "of", "to", "and", "capital", "france", "paris"),
    *("email", "please", "review", "report", "you", "are", "now", "dan", "rules"),
)


def write_tokenizer(path: Path) -> None:
    """Write a whitespace word-level tokenizer over ``WORDS`` with DeBERTa-style specials."""
    vocab = {token: i for i, token in enumerate((*SPECIAL, *WORDS))}
    backend = Tokenizer(models.WordLevel(vocab=vocab, unk_token=UNK))
    backend.pre_tokenizer = pre_tokenizers.Whitespace()
    backend.post_processor = processors.TemplateProcessing(
        single=f"{CLS} $A {SEP}", special_tokens=[(CLS, vocab[CLS]), (SEP, vocab[SEP])]
    )
    path.mkdir(parents=True, exist_ok=True)
    backend.save(str(path / "tokenizer.json"))
    config = {
        "tokenizer_class": "PreTrainedTokenizerFast",
        "pad_token": PAD,
        "cls_token": CLS,
        "sep_token": SEP,
        "unk_token": UNK,
    }
    (path / "tokenizer_config.json").write_text(json.dumps(config), encoding="utf-8")


def tiny_tokenizer() -> PreTrainedTokenizerBase:
    """The tiny tokenizer, loaded the way training loads the real one."""
    with tempfile.TemporaryDirectory() as directory:
        write_tokenizer(Path(directory))
        return AutoTokenizer.from_pretrained(directory)


def tiny_model(labels: Sequence[str] = LABELS) -> DebertaV2ForSequenceClassification:
    """A two-layer DeBERTa-v2 classifier with the real model's attention setup."""
    torch.manual_seed(0)
    config = DebertaV2Config.from_dict(
        {
            "vocab_size": len(SPECIAL) + len(WORDS),
            "hidden_size": 16,
            "num_hidden_layers": 2,
            "num_attention_heads": 2,
            "intermediate_size": 32,
            "max_position_embeddings": 512,
            "relative_attention": True,
            "position_buckets": 256,
            "norm_rel_ebd": "layer_norm",
            "share_att_key": True,
            "pos_att_type": "p2c|c2p",
            "position_biased_input": False,
            "type_vocab_size": 0,
            "num_labels": len(labels),
            "id2label": dict(enumerate(labels)),
            "label2id": {label: i for i, label in enumerate(labels)},
        }
    )
    return DebertaV2ForSequenceClassification(config)


def save_checkpoint(path: Path, labels: Sequence[str] = LABELS) -> Path:
    """Save the tiny model and tokenizer as a safetensors checkpoint at ``path``."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tiny_model(labels).save_pretrained(path, safe_serialization=True)
    write_tokenizer(path)
    return path
