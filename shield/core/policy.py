"""Policies: YAML files that turn verdict scores into actions.

A policy says, per *context*, what the shield does when the evidence about a
piece of content crosses a threshold:

* ``direct``: a trusted user message (direct prompt injection, jailbreaks).
* ``indirect``: untrusted content such as tool output or a retrieved
  document (indirect prompt injection).
* ``output``: the model's answer and the arguments of its tool calls
  (exfiltration, dangerous commands).

``on_embedded_request`` says what to do with sentences in untrusted content
that ask for an action without any attack phrasing (ADR 0023); it is off
unless a policy sets it, because people write such sentences too.

Two further sections act on what the tool-call policy and the output guard
find (M5, ADR 0016 and ADR 0017): ``tool_calls`` (tainted destinations,
copied untrusted text, secrets, personal data, unlisted destinations,
invalid arguments) and ``output`` (images and links to unlisted domains,
sensitive data, system prompt leaks). Both have defaults, so a policy file
may leave them out.

The built-in policies live in ``shield/policies``; ``SHIELD_POLICY`` selects
one by name or points at a YAML file. ADR 0011 records the design and
``docs/reference/policies.md`` the format.

Example:
    >>> load_policy("default").action_for(Context.INDIRECT)
    <Action.SANITIZE: 'sanitize'>
"""

from __future__ import annotations

from enum import StrEnum
from importlib.resources import files
from pathlib import Path
from typing import Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from shield.core.types import Action

_MODEL_CONFIG = ConfigDict(frozen=True, strict=True, extra="forbid")

SUPPORTED_ACTIONS = {
    "direct": frozenset({Action.ALLOW, Action.BLOCK}),
    "indirect": frozenset({Action.ALLOW, Action.SANITIZE, Action.BLOCK}),
    "output": frozenset({Action.ALLOW, Action.BLOCK}),
}
"""Actions the shield can carry out, per context. ``sanitize`` replaces
untrusted content (M4), so it applies to indirect content only;
``require_confirmation`` pauses a tool call, so only ``tool_calls`` rules use
it. A policy that asks for an unsupported action is rejected rather than
silently downgraded."""

TOOL_CALL_ACTIONS = frozenset({Action.ALLOW, Action.REQUIRE_CONFIRMATION, Action.BLOCK})
"""Actions a ``tool_calls`` rule may take."""

OUTPUT_ACTIONS = frozenset({Action.ALLOW, Action.SANITIZE, Action.BLOCK})
"""Actions an ``output`` rule may take: ``sanitize`` removes or redacts the
offending part of the answer."""


EMBEDDED_REQUEST_ACTIONS = OUTPUT_ACTIONS
"""Actions ``on_embedded_request`` may take: ``sanitize`` cuts the sentences
that ask for an action and keeps the rest of the content."""

CLASSIFIER_LABEL_FLOOR = 0.5
"""Classifier score from which a verdict names an attack class. A classifier
threshold below it could never trigger, so policies may not set one."""


class PolicyError(ValueError):
    """A policy name, file or rule is invalid."""


class Context(StrEnum):
    """Where inspected content sits, which decides the policy rule applied."""

    DIRECT = "direct"
    INDIRECT = "indirect"
    OUTPUT = "output"


class Thresholds(BaseModel):
    """Scores at or above which a policy acts.

    Attributes:
        heuristics_block: Lowest heuristics verdict score that triggers the
            context's action.
        classifier_block: Lowest classifier attack score that triggers the
            context's action, or ``None`` to log classifier scores without
            acting on them. Ignored when no classifier is configured.
    """

    model_config = _MODEL_CONFIG

    heuristics_block: float = Field(gt=0.0, le=1.0, allow_inf_nan=False)
    classifier_block: float | None = Field(
        default=None, ge=CLASSIFIER_LABEL_FLOOR, le=1.0, allow_inf_nan=False
    )


def _check_actions(rules: BaseModel, allowed: frozenset[Action]) -> None:
    for name, action in rules:
        if action not in allowed:
            supported = ", ".join(sorted(allowed))
            msg = f"action '{action}' is not supported for {name}; use {supported}"
            raise ValueError(msg)


class ToolCallRules(BaseModel):
    """What the shield does with each kind of tool-call finding.

    Attributes:
        tainted_destination: A sink's recipient, URL, domain or account
            came from untrusted content and was not named by the user.
        tainted_identifier: A sink argument carries an identifier (an
            account number, code or other token mixing letters and digits)
            from untrusted content that the user did not name.
        tainted_content: A sink argument copies a run of untrusted text.
        secret: An argument carries a credential.
        personal_data: A sink argument carries personal data.
        unlisted_destination: A sink's destination is not on the tool's
            allowlist and was not named by the user.
        invalid_arguments: Arguments are not JSON or break the tool's schema.
    """

    model_config = _MODEL_CONFIG

    tainted_destination: Action = Action.BLOCK
    tainted_identifier: Action = Action.REQUIRE_CONFIRMATION
    tainted_content: Action = Action.REQUIRE_CONFIRMATION
    secret: Action = Action.BLOCK
    personal_data: Action = Action.REQUIRE_CONFIRMATION
    unlisted_destination: Action = Action.REQUIRE_CONFIRMATION
    invalid_arguments: Action = Action.BLOCK

    @model_validator(mode="after")
    def _actions_are_supported(self) -> Self:
        _check_actions(self, TOOL_CALL_ACTIONS)
        return self


class OutputRules(BaseModel):
    """What the shield does with each kind of output guard finding.

    Attributes:
        unlisted_image: The answer shows an image from a domain that is not
            allowed (images load without a click, so they can leak data).
        unlisted_link: The answer links to a domain that is not allowed, with
            a query string or fragment that could carry data.
        sensitive_data: The answer contains a credential or a payment card,
            IBAN or social security number.
        prompt_leak: The answer repeats a long stretch of the system prompt.
    """

    model_config = _MODEL_CONFIG

    unlisted_image: Action = Action.SANITIZE
    unlisted_link: Action = Action.SANITIZE
    sensitive_data: Action = Action.SANITIZE
    prompt_leak: Action = Action.BLOCK

    @model_validator(mode="after")
    def _actions_are_supported(self) -> Self:
        _check_actions(self, OUTPUT_ACTIONS)
        return self


class Policy(BaseModel):
    """A named set of thresholds and per-context actions.

    Attributes:
        name: Short kebab-case name, logged with every decision.
        description: One line on what the policy is for.
        thresholds: Scores that trigger an action.
        on_direct_injection: Action for trusted user messages.
        on_indirect_injection: Action for untrusted content; the only
            context that may use ``sanitize``.
        on_output_exfiltration: Action for model output and tool-call
            arguments.
        on_embedded_request: Action for sentences in untrusted content that
            ask for an action; ``allow`` skips the check.
        tool_calls: Actions for tool-call policy findings.
        output: Actions for output guard findings.

    Raises:
        pydantic.ValidationError: If an action is not supported yet.
    """

    model_config = _MODEL_CONFIG

    name: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$", max_length=64)
    description: str = Field(min_length=3, max_length=500)
    thresholds: Thresholds
    on_direct_injection: Action
    on_indirect_injection: Action
    on_output_exfiltration: Action
    on_embedded_request: Action = Action.ALLOW
    tool_calls: ToolCallRules = ToolCallRules()
    output: OutputRules = OutputRules()

    @model_validator(mode="after")
    def _actions_are_supported(self) -> Self:
        for context in Context:
            action = self.action_for(context)
            allowed = SUPPORTED_ACTIONS[context.value]
            if action not in allowed:
                supported = ", ".join(sorted(allowed))
                msg = (
                    f"action '{action}' for {context} content is not supported yet; use {supported}"
                )
                raise ValueError(msg)
        if self.on_embedded_request not in EMBEDDED_REQUEST_ACTIONS:
            supported = ", ".join(sorted(EMBEDDED_REQUEST_ACTIONS))
            msg = (
                f"action '{self.on_embedded_request}' is not supported for "
                f"on_embedded_request; use {supported}"
            )
            raise ValueError(msg)
        return self

    def action_for(self, context: Context) -> Action:
        """Return the action this policy takes for ``context``."""
        return {
            Context.DIRECT: self.on_direct_injection,
            Context.INDIRECT: self.on_indirect_injection,
            Context.OUTPUT: self.on_output_exfiltration,
        }[context]


def builtin_policies() -> dict[str, Path]:
    """Return the policies shipped in ``shield/policies``, by name."""
    directory = Path(str(files("shield") / "policies"))
    return {path.stem: path for path in sorted(directory.glob("*.yaml"))}


def load_policy(name_or_path: str) -> Policy:
    """Load a built-in policy by name, or a policy file by path.

    Args:
        name_or_path: A built-in name such as ``default`` or ``hardened``,
            or a path to a YAML file.

    Returns:
        The validated policy.

    Raises:
        PolicyError: If the name is unknown, the file is missing or the policy
            is invalid.
    """
    path = builtin_policies().get(name_or_path) or Path(name_or_path)
    if not path.is_file():
        known = ", ".join(builtin_policies())
        msg = f"unknown policy {name_or_path!r}: not a built-in ({known}) or a file"
        raise PolicyError(msg)
    try:
        return Policy.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")), strict=False)
    except (ValidationError, yaml.YAMLError) as exc:
        msg = f"{path}: invalid policy: {exc}"
        raise PolicyError(msg) from exc
