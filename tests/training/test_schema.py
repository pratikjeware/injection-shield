from pathlib import Path

import pytest
from pydantic import ValidationError

from training.schema import MAX_TEXT_CHARS, Sample, read_samples, write_samples


def test_round_trip_keeps_line_separators_inside_text(tmp_path: Path) -> None:
    samples = [
        Sample(text="line\u2028separator\x85and\u2029more", label="injection", source="x"),
        Sample(text="plain", label="benign", source="y", is_indirect=True),
    ]
    path = tmp_path / "out" / "s.jsonl"
    assert write_samples(path, samples) == 2
    assert read_samples(path) == samples


def test_is_attack() -> None:
    assert Sample(text="a", label="jailbreak", source="x").is_attack
    assert not Sample(text="a", label="benign", source="x").is_attack


@pytest.mark.parametrize(
    "fields",
    [
        {"text": "", "label": "benign", "source": "x"},
        {"text": "a" * (MAX_TEXT_CHARS + 1), "label": "benign", "source": "x"},
        {"text": "a", "label": "malware", "source": "x"},
        {"text": "a", "label": "benign", "source": ""},
        {"text": "a", "label": "benign", "source": "x", "extra": 1},
    ],
)
def test_invalid_samples_are_rejected(fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Sample.model_validate(fields)
