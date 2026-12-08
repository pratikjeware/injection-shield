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
* The classifier, when configured, also scores direct and indirect content.
  It is trained on prompts and documents, not on model answers, so it does
  not score output (ADR 0014).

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
from shield.layers.classifier import Classifier
from shield.layers.heuristics import SignatureEngine


class Pipeline:
    """Apply the detection layers and the policy to messages.

    Args:
        engine: The signature engine.
        policy: The active policy.
        classifier: The ML classifier, or ``None`` to run heuristics only.
    """

    def __init__(
        self, engine: SignatureEngine, policy: Policy, classifier: Classifier | None = None
    ) -> None:
        """Store the layers and the policy."""
        self._engine = engine
        self._policy = policy
        self._classifier = classifier

    @classmethod
    def builtin(
        cls, policy: str, signatures_dir: Path | None = None, classifier_dir: Path | None = None
    ) -> Pipeline:
        """Build a pipeline from a policy, the signatures and a classifier bundle.

        Args:
            policy: A built-in policy name or a policy file path.
            signatures_dir: A directory of signature YAML files that replaces
                the built-in set, or ``None`` for the built-in set.
            classifier_dir: A classifier bundle directory, or ``None`` to run
                without the classifier.

        Returns:
            The pipeline.
        """
        engine = (
            SignatureEngine.builtin()
            if signatures_dir is None
            else SignatureEngine.from_directory(signatures_dir)
        )
        classifier = None if classifier_dir is None else Classifier.load(classifier_dir)
        return cls(engine, load_policy(policy), classifier)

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

    @property
    def has_classifier(self) -> bool:
        """Whether the classifier layer is configured."""
        return self._classifier is not None

    def _decide(self, texts: Sequence[str], role: Role, context: Context) -> Decision:
        texts = [text for text in texts if text]
        verdicts = _merge([self._engine.scan(text, role) for text in texts])
        if self._classifier is not None and context is not Context.OUTPUT:
            verdicts += [self._classifier.scan(text) for text in texts]
        return aggregate(verdicts, self._policy, context)


def _merge(verdicts: Sequence[Verdict]) -> list[Verdict]:
    """Keep the non-benign verdicts, or one benign verdict if all are benign."""
    findings = [v for v in verdicts if v.score > 0]
    return findings or list(verdicts[:1])
