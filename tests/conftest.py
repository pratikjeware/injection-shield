"""Fixtures shared across test packages."""

from __future__ import annotations

import warnings
from pathlib import Path

import pytest

from tests.tiny_model import save_checkpoint
from training.export_onnx import write_bundle


@pytest.fixture(scope="session")
def tiny_checkpoint(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A saved tiny DeBERTa-v2 checkpoint (safetensors and tokenizer)."""
    return save_checkpoint(tmp_path_factory.mktemp("checkpoint"))


def _export(checkpoint: Path, out: Path) -> Path:
    with warnings.catch_warnings():
        # The TorchScript exporter warns about traced shape arithmetic in
        # DeBERTa's attention; the export is checked by the tests instead.
        warnings.simplefilter("ignore")
        write_bundle(checkpoint, out)
    return out


@pytest.fixture(scope="session")
def tiny_bundle(tiny_checkpoint: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A classifier bundle exported and quantised from the tiny checkpoint."""
    return _export(tiny_checkpoint, tmp_path_factory.mktemp("bundle"))


@pytest.fixture(scope="session")
def tiny_binary_onnx(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A two-class (safe, injection) export shaped like the ProtectAI baseline."""
    checkpoint = save_checkpoint(tmp_path_factory.mktemp("binary"), ("SAFE", "INJECTION"))
    return _export(checkpoint, tmp_path_factory.mktemp("binary-onnx"))
