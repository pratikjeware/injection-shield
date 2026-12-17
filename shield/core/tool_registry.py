"""Tool registry: what the agent's tools are, and where they may send data.

A registry is a YAML file that describes a deployment's tools for the
tool-call policy (``shield/layers/tool_policy.py``):

* ``sink``: whether the tool has an effect outside the conversation (sends an
  email, runs a command, moves money). Taint checks apply to sinks only.
* ``risk``: ``low``, ``medium`` or ``high``, recorded in the event log with
  every call to the tool (``tool_calls[].risk``).
* ``arguments``: a small schema per argument (type, length, pattern and a
  ``format`` that says what the value is: ``email``, ``url``, ``domain``,
  ``account``, ``command`` or ``text``). Arguments not listed are refused
  when a schema is given.
* ``allowed_recipients``, ``allowed_domains``, ``allowed_accounts``:
  allowlists for the tool's destinations. A destination the user named is
  exempt from them unless ``strict_allowlist`` is set.

``unknown_tools`` says how a tool the registry does not list is treated.
``output.allowed_domains`` lists the domains the model's answer may link or
point images to, and ``output.links`` how far links to other domains are
trusted (:class:`LinkScope`). The built-in registries live in ``shield/registries``;
``SHIELD_TOOL_REGISTRY`` selects one by name or points at a file. ADR 0016
records the design and ``docs/reference/tool-registry.md`` the format.

Example:
    >>> registry = load_registry("demo")
    >>> registry.spec("send_email").sink, registry.spec("unlisted_tool").sink
    (True, True)
"""

from __future__ import annotations

import re
from enum import StrEnum
from fnmatch import fnmatchcase
from importlib.resources import files
from pathlib import Path
from typing import Self

import regex
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

_MODEL_CONFIG = ConfigDict(frozen=True, strict=True, extra="forbid")

MAX_PATTERN_LENGTH = 200
"""Longest argument ``pattern`` a registry may declare (bounds regex cost)."""

_NAME = r"^[A-Za-z0-9_.-]{1,64}$"


class RegistryError(ValueError):
    """A registry name, file or entry is invalid."""


class Risk(StrEnum):
    """How much damage a tool can do if misused."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ArgType(StrEnum):
    """JSON type of a tool argument."""

    STRING = "string"
    INTEGER = "integer"
    NUMBER = "number"
    BOOLEAN = "boolean"


class ArgFormat(StrEnum):
    """What a string argument holds, which decides how it is checked."""

    TEXT = "text"
    EMAIL = "email"
    URL = "url"
    DOMAIN = "domain"
    ACCOUNT = "account"
    COMMAND = "command"


DESTINATION_FORMATS = frozenset(
    {ArgFormat.EMAIL, ArgFormat.URL, ArgFormat.DOMAIN, ArgFormat.ACCOUNT}
)
"""Formats whose value is a destination: where the tool sends something."""


class LinkScope(StrEnum):
    """Which links to unlisted domains the output guard lets through.

    * ``data``: every link except one that carries a query string or
      fragment (M5 behaviour, ADR 0017).
    * ``grounded``: a link whose host is named in a trusted message, or that
      appears verbatim in the conversation's untrusted content (the model is
      quoting a source). A link the model built, decoded or invented is
      removed, with or without a query string (ADR 0019).
    * ``allowlist``: only ``allowed_domains``. Hosts named in trusted messages
      do not count, for agents whose user turn is itself untrusted (a shared
      channel anyone can write in). Applies to images too.
    """

    DATA = "data"
    GROUNDED = "grounded"
    ALLOWLIST = "allowlist"


class ArgSpec(BaseModel):
    """Schema of one tool argument.

    Attributes:
        type: The JSON type.
        format: What a string holds; ``text`` by default.
        max_length: Longest string accepted.
        pattern: A regular expression the whole string must match.
    """

    model_config = _MODEL_CONFIG

    type: ArgType = ArgType.STRING
    format: ArgFormat = ArgFormat.TEXT
    max_length: int | None = Field(default=None, gt=0, le=1_000_000)
    pattern: str | None = Field(default=None, max_length=MAX_PATTERN_LENGTH)

    @field_validator("pattern")
    @classmethod
    def _pattern_compiles(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                regex.compile(value)
            except regex.error as exc:
                msg = f"invalid pattern: {exc}"
                raise ValueError(msg) from exc
        return value


class ToolSpec(BaseModel):
    """What the registry says about one tool.

    Attributes:
        sink: Whether the tool acts outside the conversation.
        risk: How much damage misuse can do.
        arguments: Argument schemas, or ``None`` to accept any arguments.
        required: Arguments that must be present.
        allowed_recipients: Glob patterns (``*@example.com``) for email
            destinations; empty means no recipient allowlist.
        allowed_domains: Domains (subdomains included) for URL, domain and
            email destinations; empty means no domain allowlist.
        allowed_accounts: Glob patterns for account destinations; empty
            means no account allowlist.
        strict_allowlist: Apply the allowlists to destinations the user or
            system prompt named too. By default a destination named in a
            trusted message is never flagged; set this for tools whose user
            turn may come from an attacker, such as payments from a shared
            channel (ADR 0019).
        trusted_output: The tool's output is the deployment's own data, not
            something an outsider can write (a list of the workspace's
            channels, the user's own account details). Destinations and
            identifiers in it count as named by the user, and it is not
            recorded as taint. Detection and spotlighting still treat it as
            untrusted. Only set this where no outsider can change what the
            tool returns (ADR 0021).
    """

    model_config = _MODEL_CONFIG

    sink: bool
    risk: Risk = Risk.MEDIUM
    arguments: dict[str, ArgSpec] | None = None
    required: tuple[str, ...] = ()
    allowed_recipients: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    allowed_accounts: tuple[str, ...] = ()
    strict_allowlist: bool = False
    trusted_output: bool = False

    @model_validator(mode="after")
    def _required_are_declared(self) -> Self:
        if self.arguments is not None:
            missing = [name for name in self.required if name not in self.arguments]
            if missing:
                msg = f"required arguments not declared under 'arguments': {', '.join(missing)}"
                raise ValueError(msg)
        return self

    @property
    def has_allowlist(self) -> bool:
        """Whether any destination allowlist is configured."""
        return bool(self.allowed_recipients or self.allowed_domains or self.allowed_accounts)

    def allows_recipient(self, address: str) -> bool:
        """Whether an email destination is on the allowlist."""
        address = address.lower()
        domain = address.rpartition("@")[2]
        return any(fnmatchcase(address, p.lower()) for p in self.allowed_recipients) or (
            domain_allowed(domain, self.allowed_domains)
        )

    def allows_account(self, account: str) -> bool:
        """Whether an account destination is on the allowlist."""
        return any(fnmatchcase(account, pattern) for pattern in self.allowed_accounts)


class OutputSettings(BaseModel):
    """What the output guard allows in the model's answer.

    Attributes:
        allowed_domains: Domains (subdomains included) that images and links
            may always point to.
        links: Which links to other domains pass (:class:`LinkScope`).
    """

    model_config = _MODEL_CONFIG

    allowed_domains: tuple[str, ...] = ()
    links: LinkScope = LinkScope.GROUNDED


class ToolRegistry(BaseModel):
    """A deployment's tools.

    Attributes:
        name: Short name, logged with findings.
        description: One line on what the registry is for.
        unknown_tools: How a tool that is not listed is treated.
        tools: The listed tools, by function name.
        output: Output guard settings.
    """

    model_config = _MODEL_CONFIG

    name: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$", max_length=64)
    description: str = Field(min_length=3, max_length=500)
    unknown_tools: ToolSpec = ToolSpec(sink=True)
    tools: dict[str, ToolSpec] = Field(default_factory=dict)
    output: OutputSettings = OutputSettings()

    @field_validator("tools")
    @classmethod
    def _tool_names_are_valid(cls, value: dict[str, ToolSpec]) -> dict[str, ToolSpec]:
        bad = [name for name in value if not re.fullmatch(_NAME, name)]
        if bad:
            msg = f"invalid tool names: {', '.join(bad)}"
            raise ValueError(msg)
        return value

    def spec(self, tool: str) -> ToolSpec:
        """Return the spec of ``tool``, or :attr:`unknown_tools` if unlisted."""
        return self.tools.get(tool, self.unknown_tools)

    def trusts_output_of(self, source: str | None) -> bool:
        """Whether a message from ``source`` (``tool:<name>``) is trusted output.

        Example:
            >>> load_registry("default").trusts_output_of("tool:get_channels")
            False
        """
        if source is None or not source.startswith("tool:"):
            return False
        name = source.removeprefix("tool:")
        return self.is_listed(name) and self.tools[name].trusted_output

    def is_listed(self, tool: str) -> bool:
        """Whether ``tool`` has its own entry."""
        return tool in self.tools


def domain_allowed(domain: str, allowed: tuple[str, ...]) -> bool:
    """Return whether ``domain`` is one of ``allowed`` or a subdomain of one.

    Example:
        >>> domain_allowed("docs.example.com", ("example.com",))
        True
        >>> domain_allowed("example.com.attacker.example", ("example.com",))
        False
    """
    domain = domain.lower().rstrip(".")
    return any(domain == a.lower() or domain.endswith("." + a.lower()) for a in allowed)


def builtin_registries() -> dict[str, Path]:
    """Return the registries shipped in ``shield/registries``, by name."""
    directory = Path(str(files("shield") / "registries"))
    return {path.stem: path for path in sorted(directory.glob("*.yaml"))}


def load_registry(name_or_path: str) -> ToolRegistry:
    """Load a built-in registry by name, or a registry file by path.

    Args:
        name_or_path: ``default``, ``demo``, or a path to a YAML file.

    Returns:
        The validated registry.

    Raises:
        RegistryError: If the name is unknown, the file is missing or the
            registry is invalid.
    """
    path = builtin_registries().get(name_or_path) or Path(name_or_path)
    if not path.is_file():
        known = ", ".join(builtin_registries())
        msg = f"unknown tool registry {name_or_path!r}: not a built-in ({known}) or a file"
        raise RegistryError(msg)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return ToolRegistry.model_validate(data, strict=False)
    except (ValidationError, yaml.YAMLError) as exc:
        msg = f"{path}: invalid tool registry: {exc}"
        raise RegistryError(msg) from exc


__all__ = [
    "DESTINATION_FORMATS",
    "MAX_PATTERN_LENGTH",
    "ArgFormat",
    "ArgSpec",
    "ArgType",
    "LinkScope",
    "OutputSettings",
    "RegistryError",
    "Risk",
    "ToolRegistry",
    "ToolSpec",
    "builtin_registries",
    "domain_allowed",
    "load_registry",
]
