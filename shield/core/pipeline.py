"""Pipeline: run the defense layers on a request or a response.

Which text is scanned, and as which role, follows the provenance model
(ADR 0008) and README section 4:

* Untrusted content (tool output, retrieved documents marked untrusted) is
  scanned with the rules for untrusted data (role ``tool``) and judged under
  the policy's ``indirect`` rule, whatever its chat role.
* Trusted user messages are scanned with the ``user`` rules (``direct``).
* Trusted system and assistant messages are not scanned: the system prompt
  is the defender's own, and earlier assistant turns were inspected when the
  model produced them.
* The model's answer and every tool-call argument string are scanned with
  the ``assistant`` rules (``output``).

Example:
    >>> pipeline = Pipeline.builtin("default")
    >>> pipeline.inspect_response("Paris is the capital of France.", ()).action
    <Action.ALLOW: 'allow'>
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from shield.core.aggregator import aggregate
from shield.core.policy import Context, Policy, load_policy
from shield.core.types import Action, Decision, Message, Provenance, Role, Verdict
from shield.layers.heuristics import SignatureEngine


class Pipeline:
    """Apply the heuristics layer and the policy to messages.

    Args:
        engine: The signature engine.
        policy: The active policy.
    """

    def __init__(self, engine: SignatureEngine, policy: Policy) -> None:
        """Store the layer and the policy."""
        self._engine = engine
        self._policy = policy

    @classmethod
    def builtin(cls, policy: str, signatures_dir: Path | None = None) -> Pipeline:
        """Build a pipeline from a policy name or path and the signatures.

        Args:
            policy: A built-in policy name or a policy file path.
            signatures_dir: A directory of signature YAML files that replaces
                the built-in set, or ``None`` for the built-in set.

        Returns:
            The pipeline.
        """
        engine = (
            SignatureEngine.builtin()
            if signatures_dir is None
            else SignatureEngine.from_directory(signatures_dir)
        )
        return cls(engine, load_policy(policy))

    @property
    def policy(self) -> Policy:
        """The active policy."""
        return self._policy

    def inspect_message(self, message: Message) -> Decision:
        """Decide about one request message.

        Args:
            message: The message, with its provenance.

        Returns:
            ``allow`` with no verdicts for trusted system and assistant
            messages; otherwise the policy's decision about the scan.
        """
        if message.provenance is Provenance.UNTRUSTED:
            return self._decide([message.content], Role.TOOL, Context.INDIRECT)
        if message.role is Role.USER:
            return self._decide([message.content], Role.USER, Context.DIRECT)
        return Decision(action=Action.ALLOW)

    def inspect_request(self, messages: Sequence[Message]) -> list[Decision]:
        """Decide about every message of a request, in order."""
        return [self.inspect_message(m) for m in messages]

    def inspect_response(self, content: str, tool_arguments: Sequence[str]) -> Decision:
        """Decide about one response choice.

        Args:
            content: The assistant's text.
            tool_arguments: The raw argument strings of its tool calls.

        Returns:
            The policy's decision about the answer and the arguments.
        """
        return self._decide([content, *tool_arguments], Role.ASSISTANT, Context.OUTPUT)

    def _decide(self, texts: Sequence[str], role: Role, context: Context) -> Decision:
        verdicts = [self._engine.scan(text, role) for text in texts if text]
        return aggregate(_merge(verdicts), self._policy, context)


def _merge(verdicts: Sequence[Verdict]) -> list[Verdict]:
    """Keep the non-benign verdicts, or one benign verdict if all are benign."""
    findings = [v for v in verdicts if v.score > 0]
    return findings or list(verdicts[:1])
