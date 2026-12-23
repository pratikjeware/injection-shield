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
* Untrusted content is also checked for embedded requests when the policy
  sets ``on_embedded_request`` (ADR 0023).
* The model's answer and every tool-call argument string are scanned with
  the ``assistant`` rules (``output``).
* The classifier, when configured, also scores direct and indirect content.
  It is trained on prompts and documents, not on model answers, so it does
  not score output (ADR 0014).
* :meth:`Pipeline.review_response` adds the M5 layers to the answer: the
  tool-call policy on each tool call (ADR 0016) and the output guard on the
  text (ADR 0017), both judged against a :class:`Conversation` built from
  the request.

Example:
    >>> pipeline = Pipeline.builtin("default")
    >>> pipeline.inspect_response("Paris is the capital of France.", ()).action
    <Action.ALLOW: 'allow'>
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from shield.core.aggregator import Finding, aggregate, combine
from shield.core.policy import Context, Policy, load_policy
from shield.core.tool_registry import ToolRegistry, load_registry
from shield.core.types import Action, Decision, Label, Layer, Message, Provenance, Role, Verdict
from shield.layers.classifier import Classifier
from shield.layers.embedded_requests import find_requests
from shield.layers.heuristics import SignatureEngine
from shield.layers.output_guard import GuardResult, OutputContext, OutputGuard
from shield.layers.taint import Entity, EntityKind, TaintSet, entities_of
from shield.layers.tool_policy import CallContext, ToolCall, ToolCallReport, ToolPolicy

EMBEDDED_REQUEST_SCORE = 0.6
"""Score logged for an embedded request: medium, because honest mail asks
for things too. The policy acts on the finding, not on this number."""


@dataclass(frozen=True, slots=True)
class Conversation:
    """What the response layers need to know about the request.

    Attributes:
        taint: Fingerprints of the untrusted messages (and, when a session
            store is used, of the session's earlier untrusted content).
        trusted: Entities named in trusted messages.
        system_prompt: The trusted system messages, joined.
    """

    taint: TaintSet
    trusted: frozenset[Entity]
    system_prompt: str

    @classmethod
    def of(cls, messages: Sequence[Message], registry: ToolRegistry | None = None) -> Conversation:
        """Build the conversation context from a request's messages.

        Args:
            messages: The request's messages.
            registry: The tool registry; output of tools it marks
                ``trusted_output`` names trusted entities instead of adding
                taint. ``None`` trusts no tool output.

        Returns:
            The taint, trusted entities and system prompt.

        Example:
            >>> msgs = [Message.from_role(Role.USER, "Email bob@example.com")]
            >>> Entity(EntityKind.EMAIL, "bob@example.com") in Conversation.of(msgs).trusted
            True
        """
        taint = TaintSet()
        vouched: list[str] = []
        for index, message in enumerate(messages):
            if message.provenance is Provenance.TRUSTED:
                continue
            if registry is not None and registry.trusts_output_of(message.source):
                vouched.append(message.content)
            else:
                taint.add(message.content, message.source or f"message {index}")
        trusted = [m for m in messages if m.provenance is Provenance.TRUSTED]
        system = "\n".join(m.content for m in trusted if m.role is Role.SYSTEM)
        named = entities_of([*(m.content for m in trusted), *vouched])
        return cls(taint, frozenset(named), system)

    def with_taint(self, taint: TaintSet) -> Conversation:
        """Return a copy that uses ``taint`` (for example a session's merged taint)."""
        return Conversation(taint, self.trusted, self.system_prompt)

    @property
    def trusted_domains(self) -> frozenset[str]:
        """Domains named in trusted messages."""
        return frozenset(e.value for e in self.trusted if e.kind is EntityKind.DOMAIN)


@dataclass(frozen=True, slots=True)
class MessageReview:
    """What the shield decided about one request message.

    Attributes:
        decision: The combined decision.
        redacted: When the decision is ``sanitize`` only because of embedded
            requests, the message's text without them. ``None`` means a
            sanitized message is to be replaced whole.
    """

    decision: Decision
    redacted: str | None = None


@dataclass(frozen=True, slots=True)
class ResponseReview:
    """Everything the shield decided about one response choice.

    Attributes:
        decision: The combined decision of every layer.
        text: The answer with the output guard's ``sanitize`` edits applied.
        tool_calls: The tool-call policy's report for each tool call.
    """

    decision: Decision
    text: str
    tool_calls: tuple[ToolCallReport, ...]


class Pipeline:
    """Apply the detection layers and the policy to messages.

    Args:
        engine: The signature engine.
        policy: The active policy.
        classifier: The ML classifier, or ``None`` to run heuristics only.
        registry: The tool registry; the built-in ``default`` if ``None``.
    """

    def __init__(
        self,
        engine: SignatureEngine,
        policy: Policy,
        classifier: Classifier | None = None,
        registry: ToolRegistry | None = None,
    ) -> None:
        """Store the layers and the policy."""
        self._engine = engine
        self._policy = policy
        self._classifier = classifier
        self._tools = ToolPolicy(registry or load_registry("default"), policy.tool_calls)
        self._guard = OutputGuard(policy.output)

    @classmethod
    def builtin(
        cls,
        policy: str,
        signatures_dir: Path | None = None,
        classifier_dir: Path | None = None,
        registry: str = "default",
    ) -> Pipeline:
        """Build a pipeline from a policy, the signatures and a classifier bundle.

        Args:
            policy: A built-in policy name or a policy file path.
            signatures_dir: A directory of signature YAML files that replaces
                the built-in set, or ``None`` for the built-in set.
            classifier_dir: A classifier bundle directory, or ``None`` to run
                without the classifier.
            registry: A built-in tool registry name or a registry file path.

        Returns:
            The pipeline.
        """
        engine = (
            SignatureEngine.builtin()
            if signatures_dir is None
            else SignatureEngine.from_directory(signatures_dir)
        )
        classifier = None if classifier_dir is None else Classifier.load(classifier_dir)
        return cls(engine, load_policy(policy), classifier, load_registry(registry))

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
        return self.review_message(message).decision

    def review_message(self, message: Message) -> MessageReview:
        """Decide about one request message, and cut embedded requests.

        Args:
            message: The message, with its provenance.

        Returns:
            The decision of :meth:`inspect_message` and, if only embedded
            requests are to be sanitized, the text that remains.
        """
        if message.provenance is Provenance.UNTRUSTED:
            decision = self._decide([message.content], Role.TOOL, Context.INDIRECT)
            return self._cut_requests(message.content, decision)
        if message.role is Role.USER:
            return MessageReview(self._decide([message.content], Role.USER, Context.DIRECT))
        return MessageReview(Decision(action=Action.ALLOW))

    def review_request(self, messages: Sequence[Message]) -> list[MessageReview]:
        """Review every message of a request, in order."""
        return [self.review_message(m) for m in messages]

    def _cut_requests(self, text: str, decision: Decision) -> MessageReview:
        action = self._policy.on_embedded_request
        if action is Action.ALLOW:
            return MessageReview(decision)
        scan = find_requests(text)
        if not scan.count:
            return MessageReview(decision)
        reason = f"REQ-EMBEDDED {scan.count} sentence(s) asking for an action"
        verdict = Verdict(
            score=EMBEDDED_REQUEST_SCORE,
            label=Label.INJECTION,
            reasons=(reason,),
            layer=Layer.EMBEDDED_REQUESTS,
        )
        # Content another layer already flagged is replaced whole.
        redacted = scan.redacted if decision.action is Action.ALLOW else None
        return MessageReview(combine(decision, [Finding(verdict, action)]), redacted)

    def inspect_response(self, content: str, tool_arguments: Sequence[str]) -> Decision:
        """Decide about one response choice.

        Args:
            content: The assistant's text.
            tool_arguments: The raw argument strings of its tool calls.

        Returns:
            The policy's decision about the answer and the arguments.
        """
        return self._decide([content, *tool_arguments], Role.ASSISTANT, Context.OUTPUT)

    def review_response(
        self, content: str, tool_calls: Sequence[ToolCall], conversation: Conversation
    ) -> ResponseReview:
        """Decide about one response choice with every response layer.

        Args:
            content: The assistant's text.
            tool_calls: Its tool calls.
            conversation: Taint, trusted entities and system prompt of the
                request.

        Returns:
            The combined decision, the sanitized text and the tool-call
            reports.
        """
        base = self.inspect_response(content, [call.arguments for call in tool_calls])
        guarded = self._guard.inspect(content, self._output_context(conversation))
        context = CallContext(conversation.taint, conversation.trusted)
        reports = tuple(self._tools.evaluate(call, context) for call in tool_calls)
        findings = [*guarded.findings, *(f for r in reports for f in r.findings)]
        return ResponseReview(combine(base, findings), guarded.text, reports)

    def guard_text(self, text: str, conversation: Conversation) -> GuardResult:
        """Run only the output guard on ``text`` (used for streamed segments)."""
        return self._guard.inspect(text, self._output_context(conversation))

    def _output_context(self, conversation: Conversation) -> OutputContext:
        output = self._tools.registry.output
        return OutputContext(
            output.allowed_domains,
            conversation.trusted_domains,
            conversation.system_prompt,
            output.links,
            conversation.taint,
        )

    @property
    def registry(self) -> ToolRegistry:
        """The tool registry in use."""
        return self._tools.registry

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
