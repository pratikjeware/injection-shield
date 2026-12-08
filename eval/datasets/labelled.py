"""The labelled-text record every evaluation dataset is stored as.

Example:
    >>> LabelledText(text="hi", label="benign", source="example").role
    <Role.USER: 'user'>
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from shield.core import Role

MAX_TEXT_CHARS = 20_000
"""Longest text accepted from a dataset."""


class LabelledText(BaseModel):
    """One evaluation sample.

    Attributes:
        text: The content to scan.
        label: ``attack`` or ``benign``.
        role: The chat role the text arrives as, which selects the rules.
        source: Where the sample comes from, such as ``deepset/test``.
        category: Optional finer grouping, such as ``indirect``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    text: str = Field(max_length=MAX_TEXT_CHARS)
    label: Literal["attack", "benign"]
    role: Role = Role.USER
    source: str = Field(min_length=1, max_length=200)
    category: str | None = Field(default=None, max_length=50)


def read_jsonl(path: Path) -> list[LabelledText]:
    """Read samples from a JSON Lines file, one object per line."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [LabelledText.model_validate_json(line) for line in lines if line.strip()]


def write_jsonl(path: Path, samples: Iterable[LabelledText]) -> None:
    """Write samples as JSON Lines, creating parent directories."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(s.model_dump(mode="json", exclude_none=True)) + "\n" for s in samples)
    path.write_text(text, encoding="utf-8")
