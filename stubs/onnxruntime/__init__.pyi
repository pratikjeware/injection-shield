# Minimal type stubs for the parts of onnxruntime InjectionShield uses.
# onnxruntime ships no type information (see docs/decisions/0014-classifier-layer.md).
from collections.abc import Mapping, Sequence

import numpy as np
from numpy.typing import NDArray

class InferenceSession:
    def __init__(
        self,
        path_or_bytes: str | bytes,
        sess_options: object | None = None,
        providers: Sequence[str] | None = None,
    ) -> None: ...
    def run(
        self,
        output_names: Sequence[str] | None,
        input_feed: Mapping[str, NDArray[np.int64]],
    ) -> list[NDArray[np.float32]]: ...

def get_available_providers() -> list[str]: ...
