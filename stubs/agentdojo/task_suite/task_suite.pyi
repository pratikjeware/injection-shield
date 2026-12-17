from agentdojo.agent_pipeline import BasePipelineElement
from agentdojo.functions_runtime import Function

class TaskSuite:
    name: str
    tools: list[Function]
    @property
    def user_tasks(self) -> dict[str, object]: ...
    @property
    def injection_tasks(self) -> dict[str, object]: ...
    def get_user_task_by_id(self, task_id: str) -> object: ...
    def get_injection_task_by_id(self, injection_task_id: str) -> object: ...
    def run_task_with_pipeline(
        self,
        agent_pipeline: BasePipelineElement,
        user_task: object,
        injection_task: object | None,
        injections: dict[str, str],
    ) -> tuple[bool, bool]: ...
