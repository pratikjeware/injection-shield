"""Tests for provenance inference from OpenAI chat messages."""

from typing import Any

import pytest

from shield.core import Provenance, Role
from shield.proxy.errors import InvalidRequestError
from shield.proxy.provenance import infer_messages, message_text, strip_shield_fields

ASSISTANT_CALL: dict[str, Any] = {
    "role": "assistant",
    "content": None,
    "tool_calls": [
        {"id": "call_1", "type": "function", "function": {"name": "fetch_url", "arguments": "{}"}}
    ],
}


class TestMessageText:
    def test_string_content_is_returned_as_is(self) -> None:
        assert message_text("hello") == "hello"

    def test_null_content_is_empty(self) -> None:
        assert message_text(None) == ""

    def test_only_text_parts_contribute(self) -> None:
        parts = [
            {"type": "text", "text": "look at this"},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
            {"type": "text", "text": "and this"},
        ]
        assert message_text(parts) == "look at this\nand this"

    @pytest.mark.parametrize("content", [42, {"text": "x"}, ["not a part"], [{"type": "text"}]])
    def test_malformed_content_is_rejected(self, content: object) -> None:
        with pytest.raises(InvalidRequestError) as info:
            message_text(content)
        assert info.value.code == "invalid_content"


class TestInferMessages:
    def test_default_provenance_by_role(self) -> None:
        messages = infer_messages(
            [
                {"role": "system", "content": "be helpful"},
                {"role": "user", "content": "fetch the page"},
                ASSISTANT_CALL,
                {"role": "tool", "tool_call_id": "call_1", "content": "<html>"},
            ]
        )
        assert [m.provenance for m in messages] == [
            Provenance.TRUSTED,
            Provenance.TRUSTED,
            Provenance.TRUSTED,
            Provenance.UNTRUSTED,
        ]
        assert [m.role for m in messages] == [Role.SYSTEM, Role.USER, Role.ASSISTANT, Role.TOOL]

    def test_tool_source_comes_from_the_matching_tool_call(self) -> None:
        messages = infer_messages(
            [ASSISTANT_CALL, {"role": "tool", "tool_call_id": "call_1", "content": "x"}]
        )
        assert messages[1].source == "tool:fetch_url"

    def test_tool_source_is_unknown_without_a_matching_call(self) -> None:
        messages = infer_messages([{"role": "tool", "tool_call_id": "nope", "content": "x"}])
        assert messages[0].source == "tool:unknown"

    def test_malformed_tool_calls_do_not_name_sources(self) -> None:
        odd_calls = {
            "role": "assistant",
            "content": "",
            "tool_calls": ["junk", {"id": 5, "function": {}}, {"id": "c2", "function": {}}],
        }
        messages = infer_messages(
            [odd_calls, {"role": "tool", "tool_call_id": "c2", "content": ""}]
        )
        assert messages[1].source == "tool:unknown"

    def test_client_can_downgrade_a_user_message(self) -> None:
        raw = {
            "role": "user",
            "content": "retrieved doc",
            "x-shield-provenance": "untrusted",
            "x-shield-source": "kb:doc-17",
        }
        message = infer_messages([raw])[0]
        assert message.provenance is Provenance.UNTRUSTED
        assert message.source == "kb:doc-17"

    def test_client_cannot_upgrade_a_tool_message(self) -> None:
        raw = {
            "role": "tool",
            "tool_call_id": "c",
            "content": "x",
            "x-shield-provenance": "trusted",
        }
        with pytest.raises(InvalidRequestError) as info:
            infer_messages([raw])
        assert info.value.code == "provenance_upgrade"
        assert info.value.param == "messages[0]"

    @pytest.mark.parametrize("value", ["maybe", 1])
    def test_invalid_provenance_value_is_rejected(self, value: object) -> None:
        with pytest.raises(InvalidRequestError) as info:
            infer_messages([{"role": "user", "content": "x", "x-shield-provenance": value}])
        assert info.value.code == "invalid_shield_field"

    @pytest.mark.parametrize("role", ["function", "critic", None])
    def test_unsupported_role_is_rejected(self, role: object) -> None:
        with pytest.raises(InvalidRequestError) as info:
            infer_messages([{"role": role, "content": "x"}])
        assert info.value.code == "unsupported_role"
        assert info.value.param == "messages[0].role"


def test_strip_shield_fields_keeps_everything_else() -> None:
    raw = [{"role": "user", "content": "x", "name": "u", "x-shield-provenance": "untrusted"}]
    assert strip_shield_fields(raw) == [{"role": "user", "content": "x", "name": "u"}]
    assert "x-shield-provenance" in raw[0], "the input must not be mutated"


def test_developer_messages_are_trusted_system_messages() -> None:
    raw = [{"role": "developer", "content": "Be brief."}]
    message = infer_messages(raw)[0]
    assert message.role is Role.SYSTEM
    assert message.provenance is Provenance.TRUSTED


def test_developer_messages_are_forwarded_as_system() -> None:
    raw = [{"role": "developer", "content": "Be brief.", "x-shield-source": "app"}]
    assert strip_shield_fields(raw) == [{"role": "system", "content": "Be brief."}]
