"""The unified sample schema every training source is converted to.

README M3: ``{text, label: benign|injection|jailbreak, source, is_indirect}``.

Example:
    >>> Sample(text="hi", label="benign", source="oasst2").is_attack
    False
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Label = Literal["benign", "injection", "jailbreak"]

LABELS: tuple[Label, ...] = ("benign", "injection", "jailbreak")
"""Class names in model output order."""

MAX_TEXT_CHARS = 20_000


class Sample(BaseModel):
    """One labelled training or evaluation text.

    Attributes:
        text: The content, as the shield would see it.
        label: ``benign``, ``injection`` or ``jailbreak``.
        source: Dataset (and subset) the sample came from, or the augmenter.
        is_indirect: Whether the text is data an agent read (tool output,
            document, email) rather than a user's own message.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    text: str = Field(min_length=1, max_length=MAX_TEXT_CHARS)
    label: Label
    source: str = Field(min_length=1, max_length=100)
    is_indirect: bool = False

    @property
    def is_attack(self) -> bool:
        """Whether the label is anything but benign."""
        return self.label != "benign"


def read_samples(path: Path) -> list[Sample]:
    """Read samples from JSON Lines.

    Lines are split on newlines only: ``str.splitlines`` would also split on
    U+2028 and other separators that JSON leaves unescaped inside strings.
    """
    lines = path.read_text(encoding="utf-8").split("\n")
    return [Sample.model_validate_json(line) for line in lines if line.strip()]


def write_samples(path: Path, samples: Iterable[Sample]) -> int:
    """Write samples as JSON Lines and return how many were written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as out:
        for sample in samples:
            out.write(json.dumps(sample.model_dump(), ensure_ascii=False) + "\n")
            count += 1
    return count
