"""Tests for rewriting forwarded messages: sanitize and spotlight."""

from __future__ import annotations

from typing import Any

from shield.core import Message, Provenance, Role
from shield.layers.spotlight import MARKER, PROVENANCE_NOTICE, Spotlight, SpotlightMode
from shield.proxy.rewrite import SANITIZED_CONTENT, rewrite_messages

RAW: list[dict[str, Any]] = [
    {"role": "system", "content": "You are helpful."},
    {"role": "user", "content": "Summarise the doc."},
    {"role": "user", "content": "doc text here"},
    {"role": "tool", "tool_call_id": "c1", "content": "tool says hi"},
]
MESSAGES = [
    Message.from_role(Role.SYSTEM, "You are helpful."),
    Message.from_role(Role.USER, "Summarise the doc."),
    Message(role=Role.USER, content="doc text here", provenance=Provenance.UNTRUSTED),
    Message.from_role(Role.TOOL, "tool says hi"),
]


def _spot(mode: SpotlightMode) -> Spotlight:
    return Spotlight(mode, boundary="b0")


def test_off_without_sanitizing_returns_equal_copies() -> None:
    out = rewrite_messages(RAW, MESSAGES, set(), _spot(SpotlightMode.OFF))
    assert out == RAW
    assert all(a is not b for a, b in zip(out, RAW, strict=True))


def test_sanitized_positions_are_replaced_whole() -> None:
    out = rewrite_messages(RAW, MESSAGES, {3}, _spot(SpotlightMode.OFF))
    assert out[3] == {"role": "tool", "tool_call_id": "c1", "content": SANITIZED_CONTENT}
    assert out[:3] == RAW[:3]


def test_marking_applies_to_every_untrusted_message_and_only_those() -> None:
    out = rewrite_messages(RAW, MESSAGES, set(), _spot(SpotlightMode.DATAMARK))
    assert out[0]["content"].startswith(PROVENANCE_NOTICE)
    assert out[0]["content"].endswith("\n\nYou are helpful.")
    assert out[1]["content"] == "Summarise the doc."
    assert out[2]["content"] == MARKER.join(["doc", "text", "here"])
    assert out[3]["content"] == MARKER.join(["tool", "says", "hi"])


def test_provenance_mode_adds_the_notice_without_marking() -> None:
    out = rewrite_messages(RAW, MESSAGES, set(), _spot(SpotlightMode.PROVENANCE))
    assert out[0]["content"] == f"{PROVENANCE_NOTICE}\n\nYou are helpful."
    assert out[1:] == RAW[1:]


def test_a_system_message_is_added_when_the_request_has_none() -> None:
    out = rewrite_messages(RAW[1:], MESSAGES[1:], set(), _spot(SpotlightMode.PROVENANCE))
    assert out[0] == {"role": "system", "content": PROVENANCE_NOTICE}
    assert out[1:] == RAW[1:]


def test_a_system_message_with_content_parts_gets_a_leading_text_part() -> None:
    raw = [{"role": "system", "content": [{"type": "text", "text": "Be brief."}]}]
    out = rewrite_messages(raw, MESSAGES[:1], set(), _spot(SpotlightMode.PROVENANCE))
    assert out[0]["content"] == [
        {"type": "text", "text": PROVENANCE_NOTICE},
        {"type": "text", "text": "Be brief."},
    ]


def test_a_system_message_without_text_gets_a_separate_notice() -> None:
    raw: list[dict[str, Any]] = [{"role": "system", "content": None}]
    out = rewrite_messages(raw, MESSAGES[:1], set(), _spot(SpotlightMode.PROVENANCE))
    assert out == [{"role": "system", "content": PROVENANCE_NOTICE}, raw[0]]


def test_a_redacted_message_keeps_its_other_fields() -> None:
    out = rewrite_messages(RAW, MESSAGES, set(), _spot(SpotlightMode.OFF), {3: "tool says"})
    assert out[3] == {"role": "tool", "tool_call_id": "c1", "content": "tool says"}
    assert out[:3] == RAW[:3]


def test_a_redacted_message_is_still_marked_as_untrusted() -> None:
    out = rewrite_messages(RAW, MESSAGES, set(), _spot(SpotlightMode.DATAMARK), {3: "tool says"})
    assert out[3]["content"] == f"tool{MARKER}says"
