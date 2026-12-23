"""Typed runtime settings for the InjectionShield proxy.

Settings come from environment variables prefixed ``SHIELD_`` (or a git-ignored
``.env`` file); ``.env.example`` lists every one. Defaults are chosen to be
safe on a developer laptop: the proxy listens on loopback only, talks to a
local Ollama, and bounds every request it accepts. The full reference, with
types, defaults and effects, is ``docs/configuration.md``.

Example:
    >>> ShieldSettings(_env_file=None).upstream_base_url
    'http://localhost:11434/v1'
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from shield.layers.spotlight import SpotlightMode


class Mode(StrEnum):
    """How the shield acts on its decisions.

    ``monitor`` logs every decision, including the action it *would* take,
    and forwards traffic unchanged (apart from spotlighting, when enabled).
    ``enforce`` carries the action out: blocked requests never reach the
    model, sanitized content is replaced and blocked answers are replaced.
    """

    MONITOR = "monitor"
    ENFORCE = "enforce"


class ShieldSettings(BaseSettings):
    """Every setting the proxy reads at start-up.

    Attributes:
        upstream_base_url: Base URL of the OpenAI-compatible upstream, ending
            in ``/v1``. Requests to ``/v1/chat/completions`` are forwarded to
            ``{upstream_base_url}/chat/completions``.
        upstream_api_key: Bearer token sent to the upstream. Ollama needs
            none. Client ``Authorization`` headers are never forwarded.
        upstream_timeout_s: Seconds to wait for the upstream to answer one
            request. Local 8B models with thinking enabled can take minutes.
        host: Interface the proxy binds to.
        port: TCP port the proxy listens on.
        mode: What the shield does with its decisions.
        policy: A built-in policy name (``default``, ``hardened``, ``strict``,
            ``unattended``) or the path of a policy YAML file.
        signatures_dir: A directory of signature YAML files that replaces the
            built-in signatures, or unset for the built-in set.
        classifier_dir: A classifier bundle directory (``model.onnx``,
            ``tokenizer.json``, ``classifier.json``), or unset to run
            without the ML classifier.
        tool_registry: A built-in tool registry name (``default``, ``demo``)
            or the path of a registry YAML file: which tools are sinks, their
            argument schemas and allowlists, and the output guard's allowed
            domains.
        confirmation_ttl_s: Seconds a paused tool call waits for the user's
            confirmation before its token expires.
        spotlight: How untrusted content is presented to the model
            (``off``, ``provenance``, ``delimit``, ``datamark``, ``encode``).
            Applied in both modes: it is a formatting defense, not a
            decision. Defaults to ``datamark``, the mode that cut attack
            success without costing utility in the M4 ablation.
        max_request_bytes: Largest request body accepted, in bytes.
        max_messages: Most messages accepted in one chat request.
        event_log_path: File that receives one NDJSON telemetry event per
            decision. Parent directories are created on start-up.
        log_level: Level for diagnostic logs.
        log_format: ``text`` for humans or ``json`` for log shippers.
    """

    model_config = SettingsConfigDict(
        env_prefix="SHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="forbid",
    )

    upstream_base_url: str = "http://localhost:11434/v1"
    upstream_api_key: SecretStr | None = None
    upstream_timeout_s: float = Field(default=300.0, gt=0)
    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    mode: Mode = Mode.MONITOR
    policy: str = Field(default="default", min_length=1)
    signatures_dir: Path | None = None
    classifier_dir: Path | None = None
    tool_registry: str = Field(default="default", min_length=1)
    confirmation_ttl_s: float = Field(default=600.0, gt=0, le=86_400)
    spotlight: SpotlightMode = SpotlightMode.DATAMARK
    max_request_bytes: int = Field(default=4 * 1024 * 1024, gt=0)
    max_messages: int = Field(default=256, gt=0)
    event_log_path: Path = Path("logs/shield-events.ndjson")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["text", "json"] = "text"
