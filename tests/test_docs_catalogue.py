"""Reference pages match the code: signatures and spotlighting text."""

from __future__ import annotations

from pathlib import Path

from shield.layers.catalogue import BEGIN_MARKER, END_MARKER, render_catalogue
from shield.layers.heuristics import SignatureEngine
from shield.layers.spotlight import Spotlight, SpotlightMode
from shield.proxy.rewrite import SANITIZED_CONTENT

PAGE = Path(__file__).parent.parent / "docs" / "reference" / "signatures.md"


def test_signature_reference_is_up_to_date() -> None:
    page = PAGE.read_text(encoding="utf-8")
    embedded = page.split(BEGIN_MARKER, 1)[1].split(END_MARKER, 1)[0].strip("\n") + "\n"
    expected = render_catalogue(SignatureEngine.builtin().signatures)
    assert embedded == expected, "regenerate with: uv run injection-shield signatures"


def test_spotlighting_reference_quotes_the_text_the_model_sees() -> None:
    reference = (PAGE.parent / "spotlighting.md").read_text(encoding="utf-8")
    for mode in SpotlightMode:
        assert Spotlight(mode, "3f9c2a7d41b8e6c0").notice() in reference
    assert SANITIZED_CONTENT in reference
