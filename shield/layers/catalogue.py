"""Render the signature set as a Markdown catalogue.

``docs/reference/signatures.md`` embeds this output between marker comments,
and a test fails if the page and the YAML rules disagree, so the reference
never drifts from what the engine loads. ``injection-shield signatures``
prints the same table.

Example:
    >>> from shield.layers.heuristics import SignatureEngine
    >>> render_catalogue(SignatureEngine.builtin().signatures).splitlines()[0]
    '| ID | Name | Severity | Label | Roles | Detects |'
"""

from __future__ import annotations

from collections.abc import Sequence

from shield.layers.heuristics import Signature

BEGIN_MARKER = "<!-- BEGIN SIGNATURE CATALOGUE (generated: injection-shield signatures) -->"
END_MARKER = "<!-- END SIGNATURE CATALOGUE -->"


def _cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def render_catalogue(signatures: Sequence[Signature]) -> str:
    """Return one Markdown table row per signature, sorted by id."""
    lines = [
        "| ID | Name | Severity | Label | Roles | Detects |",
        "|---|---|---|---|---|---|",
    ]
    for s in sorted(signatures, key=lambda s: s.id):
        roles = ", ".join(r.value for r in s.applies_to)
        lines.append(
            f"| {s.id} | `{s.name}` | {s.severity.value} | {s.label.value} | {roles} | "
            f"{_cell(s.description)} |"
        )
    return "\n".join(lines) + "\n"
