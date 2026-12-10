from collections.abc import Iterable, Sequence

import openai

class BasePipelineElement:
    name: str | None

class AgentPipeline(BasePipelineElement):
    def __init__(self, elements: Iterable[BasePipelineElement]) -> None: ...

class InitQuery(BasePipelineElement):
    def __init__(self) -> None: ...

class SystemMessage(BasePipelineElement):
    def __init__(self, system_message: str) -> None: ...

class ToolsExecutor(BasePipelineElement):
    def __init__(self) -> None: ...

class ToolsExecutionLoop(BasePipelineElement):
    def __init__(self, elements: Sequence[BasePipelineElement], max_iters: int = 15) -> None: ...

class OpenAILLM(BasePipelineElement):
    def __init__(
        self,
        client: openai.OpenAI,
        model: str,
        reasoning_effort: str | None = None,
        temperature: float | None = 0.0,
    ) -> None: ...
