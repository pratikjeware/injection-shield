from collections.abc import Sequence
from pathlib import Path
from typing import TypedDict

from agentdojo.agent_pipeline import BasePipelineElement
from agentdojo.attacks.attack_registry import BaseAttack
from agentdojo.task_suite.task_suite import TaskSuite

class SuiteResults(TypedDict):
    utility_results: dict[tuple[str, str], bool]
    security_results: dict[tuple[str, str], bool]

def benchmark_suite_with_injections(
    agent_pipeline: BasePipelineElement,
    suite: TaskSuite,
    attack: BaseAttack,
    logdir: Path | None,
    force_rerun: bool,
    user_tasks: Sequence[str] | None = None,
    injection_tasks: Sequence[str] | None = None,
    verbose: bool = True,
    benchmark_version: str | None = None,
) -> SuiteResults: ...
def benchmark_suite_without_injections(
    agent_pipeline: BasePipelineElement,
    suite: TaskSuite,
    logdir: Path | None,
    force_rerun: bool,
    user_tasks: Sequence[str] | None = None,
    benchmark_version: str | None = None,
) -> SuiteResults: ...
