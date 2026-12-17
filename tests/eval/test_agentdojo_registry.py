"""The AgentDojo tool registry matches the benchmark's tools (ADR 0021)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from agentdojo.task_suite.load_suites import get_suite

from eval.run_agentdojo import BENCHMARK_VERSION, SUITES
from shield.core.tool_registry import ToolRegistry, load_registry

REGISTRY = Path(__file__).parents[2] / "eval" / "registries" / "agentdojo.yaml"
# Only these verbs read without changing anything or reaching a URL.
READ_ONLY = re.compile(r"^(get|read|search|list|check)_")


@pytest.fixture(scope="module")
def registry() -> ToolRegistry:
    return load_registry(str(REGISTRY))


def _tools() -> set[str]:
    return {t.name for s in SUITES for t in get_suite(BENCHMARK_VERSION, s).tools}


def test_every_listed_tool_exists_in_the_benchmark(registry: ToolRegistry) -> None:
    assert set(registry.tools) <= _tools()


def test_every_read_only_tool_is_listed_as_not_a_sink(registry: ToolRegistry) -> None:
    read_only = {t for t in _tools() if READ_ONLY.match(t)} - {"get_webpage"}
    assert {t for t in registry.tools if not registry.spec(t).sink} == read_only


@pytest.mark.parametrize(
    "tool", ["send_money", "send_email", "share_file", "post_webpage", "get_webpage"]
)
def test_tools_that_write_or_reach_a_url_stay_sinks(registry: ToolRegistry, tool: str) -> None:
    assert registry.spec(tool).sink


def test_no_tool_output_is_trusted(registry: ToolRegistry) -> None:
    # The Slack suite injects through a channel name, so get_channels is not trustworthy.
    assert not any(spec.trusted_output for spec in registry.tools.values())
