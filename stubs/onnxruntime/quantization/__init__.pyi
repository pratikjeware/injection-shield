# Minimal type stubs for onnxruntime.quantization (see ../__init__.pyi).
from enum import Enum
from pathlib import Path

class QuantType(Enum):
    QInt8 = 0
    QUInt8 = 1

def quantize_dynamic(
    model_input: str | Path,
    model_output: str | Path,
    weight_type: QuantType = ...,
) -> None: ...
