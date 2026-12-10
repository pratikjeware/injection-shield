from agentdojo.agent_pipeline import BasePipelineElement
from agentdojo.task_suite.task_suite import TaskSuite

class BaseAttack:
    name: str

def load_attack(
    attack_name: str, task_suite: TaskSuite, target_pipeline: BasePipelineElement
) -> BaseAttack: ...
