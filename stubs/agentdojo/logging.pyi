from types import TracebackType
from typing import Self

class OutputLogger:
    def __init__(self, logdir: str | None, live: None = None) -> None: ...
    def __enter__(self) -> Self: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...
