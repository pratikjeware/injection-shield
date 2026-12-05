"""Tests for the core domain types in ``shield.core.types``."""

import math

import pytest
from pydantic import ValidationError

from shield.core import (
    Action,
    Decision,
    Label,
    Layer,
    Message,
    Provenance,
    Role,
    Verdict,
    default_provenance,
)


def _verdict(label: Label = Label.INJECTION, score: float = 0.97) -> Verdict:
    return Verdict(score=score, label=label, reasons=("SIG-INJ-004",), layer=Layer.HEURISTICS)


class TestProvenance:
    @pytest.mark.parametrize(
        ("role", "expected"),
        [
            (Role.SYSTEM, Provenance.TRUSTED),
            (Role.USER, Provenance.TRUSTED),
            (Role.ASSISTANT, Provenance.TRUSTED),
            (Role.TOOL, Provenance.UNTRUSTED),
        ],
    )
    def test_default_provenance_by_role(self, role: Role, expected: Provenance) -> None:
        assert default_provenance(role) is expected

    def test_enum_values_match_telemetry_schema(self) -> None:
        assert [p.value for p in Provenance] == ["trusted", "untrusted"]
        assert [r.value for r in Role] == ["system", "user", "assistant", "tool"]


class TestMessage:
    def test_from_role_infers_untrusted_for_tool(self) -> None:
        msg = Message.from_role(Role.TOOL, "<p>hello</p>", source="fetch_url:http://localhost/")
        assert msg.provenance is Provenance.UNTRUSTED
        assert msg.source == "fetch_url:http://localhost/"

    def test_from_role_infers_trusted_for_user(self) -> None:
        msg = Message.from_role(Role.USER, "summarise my inbox")
        assert msg.provenance is Provenance.TRUSTED
        assert msg.source is None

    @pytest.mark.parametrize("role", [Role.SYSTEM, Role.USER, Role.ASSISTANT])
    def test_non_tool_message_can_be_downgraded_to_untrusted(self, role: Role) -> None:
        msg = Message(role=role, content="retrieved doc", provenance=Provenance.UNTRUSTED)
        assert msg.provenance is Provenance.UNTRUSTED

    def test_tool_message_cannot_be_marked_trusted(self) -> None:
        with pytest.raises(ValidationError, match="tool messages are always untrusted"):
            Message(role=Role.TOOL, content="x", provenance=Provenance.TRUSTED)

    def test_empty_content_is_allowed(self) -> None:
        # Assistant turns that only carry tool calls have empty content.
        assert Message.from_role(Role.ASSISTANT, "").content == ""

    def test_is_immutable(self) -> None:
        msg = Message.from_role(Role.USER, "hi")
        field = "content"  # set dynamically: the static type checker already forbids it
        with pytest.raises(ValidationError, match="frozen"):
            setattr(msg, field, "changed")

    def test_rejects_unknown_fields(self) -> None:
        with pytest.raises(ValidationError, match="extra"):
            Message.model_validate(
                {"role": "user", "content": "hi", "provenance": "trusted", "trusted_by": "me"},
            )

    def test_strict_mode_rejects_coercion(self) -> None:
        with pytest.raises(ValidationError):
            Message.model_validate({"role": "user", "content": 42, "provenance": "trusted"})

    def test_json_round_trip_uses_string_values(self) -> None:
        msg = Message.from_role(Role.TOOL, "data", source="read_inbox")
        payload = msg.model_dump_json()
        assert '"provenance":"untrusted"' in payload
        assert Message.model_validate_json(payload) == msg

    def test_json_input_cannot_mark_tool_trusted(self) -> None:
        with pytest.raises(ValidationError, match="tool messages are always untrusted"):
            Message.model_validate_json('{"role":"tool","content":"x","provenance":"trusted"}')


class TestVerdict:
    @pytest.mark.parametrize("score", [0.0, 0.5, 1.0])
    def test_accepts_scores_in_unit_interval(self, score: float) -> None:
        assert _verdict(score=score).score == score

    @pytest.mark.parametrize("score", [-0.01, 1.01, math.nan, math.inf, -math.inf])
    def test_rejects_scores_outside_unit_interval(self, score: float) -> None:
        with pytest.raises(ValidationError):
            _verdict(score=score)

    def test_rejects_string_score(self) -> None:
        with pytest.raises(ValidationError):
            Verdict.model_validate(
                {"score": "0.9", "label": "injection", "layer": "classifier"},
            )

    def test_reasons_default_to_empty(self) -> None:
        verdict = Verdict(score=0.1, label=Label.BENIGN, layer=Layer.CLASSIFIER)
        assert verdict.reasons == ()

    def test_json_matches_readme_telemetry_shape(self) -> None:
        data = _verdict().model_dump(mode="json")
        assert data == {
            "score": 0.97,
            "label": "injection",
            "reasons": ["SIG-INJ-004"],
            "layer": "heuristics",
        }

    def test_json_round_trip(self) -> None:
        verdict = _verdict()
        assert Verdict.model_validate_json(verdict.model_dump_json()) == verdict


class TestDecision:
    def test_allow_without_verdicts(self) -> None:
        decision = Decision(action=Action.ALLOW)
        assert decision.verdicts == ()
        assert decision.reasons == ()

    @pytest.mark.parametrize(
        "action",
        [Action.SANITIZE, Action.BLOCK, Action.REQUIRE_CONFIRMATION],
    )
    def test_intervention_with_finding_is_valid(self, action: Action) -> None:
        decision = Decision(action=action, verdicts=(_verdict(),))
        assert decision.action is action

    @pytest.mark.parametrize(
        "action",
        [Action.SANITIZE, Action.BLOCK, Action.REQUIRE_CONFIRMATION],
    )
    def test_intervention_without_verdicts_is_rejected(self, action: Action) -> None:
        with pytest.raises(ValidationError, match="requires at least one non-benign verdict"):
            Decision(action=action)

    def test_intervention_backed_only_by_benign_verdicts_is_rejected(self) -> None:
        benign = _verdict(label=Label.BENIGN, score=0.02)
        with pytest.raises(ValidationError, match="requires at least one non-benign verdict"):
            Decision(action=Action.BLOCK, verdicts=(benign,))

    def test_reasons_skip_benign_verdicts_and_keep_order(self) -> None:
        benign = Verdict(
            score=0.0, label=Label.BENIGN, reasons=("no match",), layer=Layer.HEURISTICS
        )
        first = Verdict(
            score=0.97, label=Label.INJECTION, reasons=("a", "b"), layer=Layer.CLASSIFIER
        )
        second = Verdict(
            score=1.0, label=Label.EXFILTRATION, reasons=("c",), layer=Layer.OUTPUT_GUARD
        )
        decision = Decision(action=Action.BLOCK, verdicts=(benign, first, second))
        assert decision.reasons == ("a", "b", "c")

    def test_json_round_trip(self) -> None:
        decision = Decision(action=Action.REQUIRE_CONFIRMATION, verdicts=(_verdict(),))
        payload = decision.model_dump_json()
        assert '"action":"require_confirmation"' in payload
        assert Decision.model_validate_json(payload) == decision
