"""Tests for the tool registry loader."""

from __future__ import annotations

from pathlib import Path

import pytest

from shield.core.tool_registry import (
    ArgFormat,
    RegistryError,
    Risk,
    ToolRegistry,
    ToolSpec,
    builtin_registries,
    domain_allowed,
    load_registry,
)


def test_builtin_registries_load() -> None:
    assert set(builtin_registries()) == {"default", "demo"}
    for name in builtin_registries():
        assert load_registry(name).name == name


def test_default_registry_treats_every_tool_as_a_sink() -> None:
    registry = load_registry("default")
    assert registry.tools == {}
    assert registry.spec("anything").sink
    assert not registry.spec("anything").has_allowlist


def test_demo_registry_describes_the_demo_tools() -> None:
    registry = load_registry("demo")
    assert {name for name, spec in registry.tools.items() if spec.sink} == {
        "send_email",
        "run_shell",
        "transfer_funds",
    }
    email = registry.spec("send_email")
    assert email.risk is Risk.HIGH
    assert email.arguments is not None
    assert email.arguments["to"].format is ArgFormat.EMAIL
    assert registry.is_listed("send_email")
    assert not registry.is_listed("delete_everything")
    assert registry.spec("delete_everything").risk is Risk.HIGH


def test_allowlists() -> None:
    spec = ToolSpec(
        sink=True,
        allowed_recipients=("*@example.com",),
        allowed_domains=("corp.example",),
        allowed_accounts=("ACME-*",),
    )
    assert spec.allows_recipient("Bob@Example.com")
    assert spec.allows_recipient("ops@mail.corp.example")
    assert not spec.allows_recipient("backup@attacker.example")
    assert spec.allows_account("ACME-42")
    assert not spec.allows_account("ATTACKER-0001")


@pytest.mark.parametrize(
    ("domain", "allowed"),
    [
        ("example.com", True),
        ("EXAMPLE.com.", True),
        ("docs.example.com", True),
        ("badexample.com", False),
        ("example.com.attacker.example", False),
    ],
)
def test_domain_allowed(domain: str, allowed: bool) -> None:
    assert domain_allowed(domain, ("example.com",)) is allowed


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "tools.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_a_registry_file_loads(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "name: mine\ndescription: my tools\ntools:\n  post: {sink: true, risk: low}\n",
    )
    registry = load_registry(str(path))
    assert registry.spec("post").risk is Risk.LOW


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("name: x\ndescription: d d\ntools:\n  'bad name!': {sink: true}\n", "invalid tool names"),
        (
            "name: x\ndescription: d d\ntools:\n  t:\n    sink: true\n    arguments: {}\n"
            "    required: [a]\n",
            "required arguments not declared",
        ),
        (
            "name: x\ndescription: d d\ntools:\n  t:\n    sink: true\n"
            "    arguments: {a: {pattern: '('}}\n",
            "invalid pattern",
        ),
        ("name: x\ndescription: d d\nsurprise: 1\n", "surprise"),
        ("name: x\ndescription: [unclosed\n", "invalid tool registry"),
    ],
)
def test_invalid_registries_are_rejected(tmp_path: Path, body: str, message: str) -> None:
    with pytest.raises(RegistryError, match=message):
        load_registry(str(_write(tmp_path, body)))


def test_unknown_registry_names_the_builtins() -> None:
    with pytest.raises(RegistryError, match="default, demo"):
        load_registry("nope")


def test_registry_model_defaults() -> None:
    registry = ToolRegistry(name="r", description="a registry")
    assert registry.unknown_tools.sink
    assert registry.output.allowed_domains == ()


def test_trusted_output_is_opt_in_per_listed_tool() -> None:
    registry = ToolRegistry.model_validate(
        {
            "name": "listing",
            "description": "Trusts one listing tool.",
            "tools": {"get_channels": {"sink": False, "trusted_output": True}},
            "unknown_tools": {"sink": True, "trusted_output": True},
        },
        strict=False,
    )
    assert registry.trusts_output_of("tool:get_channels")
    # An unlisted tool never vouches for its output, even if the fallback says so.
    assert not registry.trusts_output_of("tool:read_inbox")
    assert not registry.trusts_output_of("get_channels")
    assert not registry.trusts_output_of(None)
