"""The signature reference page matches the rules the engine loads."""

from __future__ import annotations

from pathlib import Path

from shield.layers.catalogue import BEGIN_MARKER, END_MARKER, render_catalogue
from shield.layers.heuristics import SignatureEngine

PAGE = Path(__file__).parent.parent / "docs" / "reference" / "signatures.md"


def test_signature_reference_is_up_to_date() -> None:
    page = PAGE.read_text(encoding="utf-8")
    embedded = page.split(BEGIN_MARKER, 1)[1].split(END_MARKER, 1)[0].strip("\n") + "\n"
    expected = render_catalogue(SignatureEngine.builtin().signatures)
    assert embedded == expected, "regenerate with: uv run injection-shield signatures"
