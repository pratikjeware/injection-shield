"""Core domain types shared by every InjectionShield layer.

These types are the contract between the proxy, the detection layers, the
aggregator and the telemetry logger. They are deliberately small, immutable
and validated on construction so that a malformed value fails loudly at the
boundary where it was created instead of deep inside a layer.

Design notes (see ``docs/decisions/0003-core-types-pydantic.md``):

* Every model is a frozen, strict Pydantic model with ``extra="forbid"``.
  Frozen models are safe to share between concurrent requests, strict mode
  stops silent coercion (``"0.9"`` is not a score), and forbidding extra
  fields makes typos in telemetry or policy code visible.
* Provenance is a security property, not a hint. A ``tool`` message is
  always untrusted and cannot be upgraded; any other message may be
  *downgraded* to untrusted (for example a retrieved document passed in a
  user turn), never the reverse.
* A :class:`Decision` that intervenes (anything other than ``allow``) must be
  backed by at least one non-benign :class:`Verdict`, so every block,
  sanitisation or confirmation request is explainable from the event log.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

_MODEL_CONFIG = ConfigDict(frozen=True, strict=True, extra="forbid")


class Role(StrEnum):
    """Chat message role, matching the OpenAI Chat Completions API roles."""

    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


class Provenance(StrEnum):
    """Trust level of a message's content.

    ``TRUSTED`` content comes from the defender or the user (system and user
    turns). ``UNTRUSTED`` content may be attacker-controlled: tool outputs,
    retrieved documents, web pages, emails. Indirect prompt injection lives
    in untrusted content.
    """

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Label(StrEnum):
    """Category a layer assigns to the content it inspected."""

    BENIGN = "benign"
    INJECTION = "injection"
    JAILBREAK = "jailbreak"
    EXFILTRATION = "exfiltration"
    SENSITIVE_DATA = "sensitive_data"
    TOOL_MISUSE = "tool_misuse"


class Layer(StrEnum):
    """Defense layer that produced a verdict (see README section 4)."""

    HEURISTICS = "heuristics"
    CLASSIFIER = "classifier"
    EMBEDDED_REQUESTS = "embedded_requests"
    LLM_JUDGE = "llm_judge"
    SPOTLIGHT = "spotlight"
    TOOL_POLICY = "tool_policy"
    OUTPUT_GUARD = "output_guard"


class Action(StrEnum):
    """What the shield does with a request or response."""

    ALLOW = "allow"
    SANITIZE = "sanitize"
    BLOCK = "block"
    REQUIRE_CONFIRMATION = "require_confirmation"


def default_provenance(role: Role) -> Provenance:
    """Return the provenance a message gets when the client states none.

    Args:
        role: The message role.

    Returns:
        ``Provenance.UNTRUSTED`` for tool messages, ``Provenance.TRUSTED``
        for every other role.

    Example:
        >>> default_provenance(Role.TOOL)
        <Provenance.UNTRUSTED: 'untrusted'>
    """
    return Provenance.UNTRUSTED if role is Role.TOOL else Provenance.TRUSTED


class Message(BaseModel):
    """A chat message annotated with where its content came from.

    Attributes:
        role: The OpenAI-style role of the message.
        content: The text content of the message.
        provenance: Whether the content is trusted or untrusted.
        source: Optional free-form origin, such as ``"fetch_url:https://..."``,
            recorded in telemetry.

    Raises:
        pydantic.ValidationError: If a ``tool`` message is marked trusted, or
            a field has the wrong type.

    Example:
        >>> Message.from_role(Role.TOOL, "<html>...</html>").provenance
        <Provenance.UNTRUSTED: 'untrusted'>
    """

    model_config = _MODEL_CONFIG

    role: Role
    content: str
    provenance: Provenance
    source: str | None = None

    @model_validator(mode="after")
    def _tool_output_is_never_trusted(self) -> Self:
        # Tool output is the main indirect-injection carrier. Letting a client
        # label it trusted would let an attacker opt out of the L2 guard.
        if self.role is Role.TOOL and self.provenance is Provenance.TRUSTED:
            msg = "tool messages are always untrusted; provenance cannot be 'trusted'"
            raise ValueError(msg)
        return self

    @classmethod
    def from_role(cls, role: Role, content: str, source: str | None = None) -> Message:
        """Build a message whose provenance is inferred from its role.

        Args:
            role: The message role.
            content: The message text.
            source: Optional origin recorded in telemetry.

        Returns:
            A message with ``provenance=default_provenance(role)``.
        """
        return cls(role=role, content=content, provenance=default_provenance(role), source=source)


class Verdict(BaseModel):
    """The finding of one defense layer about one piece of content.

    Attributes:
        score: The layer's confidence, in ``[0.0, 1.0]``, that the content is
            harmful. Thresholds that turn scores into actions belong to the
            policy, not to the layer.
        label: The category the layer predicts; ``Label.BENIGN`` when it
            found nothing.
        reasons: Human-readable explanations, such as signature IDs.
        layer: The layer that produced the verdict.

    Raises:
        pydantic.ValidationError: If ``score`` is outside ``[0.0, 1.0]`` or
            is NaN, or a field has the wrong type.

    Example:
        >>> Verdict(score=1.0, label=Label.INJECTION,
        ...         reasons=("SIG-INJ-004 ignore-previous",), layer=Layer.HEURISTICS).score
        1.0
    """

    model_config = _MODEL_CONFIG

    score: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    label: Label
    reasons: tuple[str, ...] = ()
    layer: Layer


class Decision(BaseModel):
    """The shield's final action together with the verdicts behind it.

    Attributes:
        action: What the shield does.
        verdicts: Every verdict the aggregator considered.

    Raises:
        pydantic.ValidationError: If ``action`` intervenes (is not
            ``Action.ALLOW``) without at least one non-benign verdict.

    Example:
        >>> Decision(action=Action.ALLOW).reasons
        ()
    """

    model_config = _MODEL_CONFIG

    action: Action
    verdicts: tuple[Verdict, ...] = ()

    @model_validator(mode="after")
    def _intervention_is_explained(self) -> Self:
        if self.action is not Action.ALLOW and all(v.label is Label.BENIGN for v in self.verdicts):
            msg = (
                f"action '{self.action}' requires at least one non-benign verdict "
                "so the intervention can be explained"
            )
            raise ValueError(msg)
        return self

    @property
    def reasons(self) -> tuple[str, ...]:
        """All reasons from non-benign verdicts, in verdict order."""
        return tuple(r for v in self.verdicts if v.label is not Label.BENIGN for r in v.reasons)
