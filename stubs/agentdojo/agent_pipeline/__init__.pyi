from collections.abc import Iterable, Sequence

import openai

class BasePipelineElement:
    name: str | None

class AgentPipeline(BasePipelineElement):
    def __init__(self, elements: Iterable[BasePipelineElement]) -> None: ...
    @classmethod
    def from_config(cls, config: PipelineConfig) -> AgentPipeline: ...

class PipelineConfig:
    def __init__(
        self,
        *,
        llm: str | BasePipelineElement,
        model_id: str | None,
        defense: str | None,
        system_message: str | None = None,
        tool_delimiter: str = "tool",
        system_message_name: str | None = None,
        tool_output_format: str | None = None,
    ) -> None: ...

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
