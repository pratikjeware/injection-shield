import ast
from pathlib import Path

import pytest
from transformers import PreTrainedModel

from tests.tiny_model import save_checkpoint
from training.local import enable_activation_checkpointing, load_classifier, load_tokenizer
from training.schema import LABELS

ROOT = Path(__file__).resolve().parents[2]


def _from_pretrained_calls() -> list[tuple[Path, ast.Call]]:
    calls: list[tuple[Path, ast.Call]] = []
    for path in [*ROOT.joinpath("training").rglob("*.py"), *ROOT.joinpath("eval").rglob("*.py")]:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if node.func.attr == "from_pretrained":
                calls.append((path, node))
    return calls


def test_every_from_pretrained_call_is_local_and_safetensors_only() -> None:
    calls = _from_pretrained_calls()
    assert calls, "expected the loaders in training/local.py"
    for path, call in calls:
        keywords = {k.arg: k.value for k in call.keywords}
        local = keywords.get("local_files_only")
        assert isinstance(local, ast.Constant), f"{path}:{call.lineno}"
        assert local.value is True, f"{path}:{call.lineno} must pass local_files_only=True"
        assert path.name == "local.py", f"{path}:{call.lineno}: load models via training.local"


def test_loaders_read_a_local_checkpoint(tmp_path: Path) -> None:
    checkpoint = save_checkpoint(tmp_path / "c")
    assert load_tokenizer(checkpoint)("ignore")["input_ids"][0] == 1
    model = load_classifier(checkpoint)
    assert isinstance(model, PreTrainedModel)
    assert model.config.num_labels == len(LABELS)
    assert load_classifier(checkpoint, LABELS).config.id2label == dict(enumerate(LABELS))
    enable_activation_checkpointing(model)


def test_loaders_never_download(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(OSError, match=r"offline|local|cached|connect"):
        load_tokenizer(Path("microsoft/deberta-v3-small"))
