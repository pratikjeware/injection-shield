"""Shared test doubles.

An in-memory event sink, a scriptable upstream, and a classifier whose model
always returns the same logits.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import httpx2
import numpy as np
import onnxruntime as ort
import uvicorn
from fastapi import FastAPI
from numpy.typing import NDArray
from tokenizers import Tokenizer

from shield.layers.classifier import BUNDLE_CONFIG, BUNDLE_TOKENIZER, BundleConfig, Classifier
from shield.telemetry import GuardEvent


class MemorySink:
    """Collect telemetry events in a list."""

    def __init__(self) -> None:
        """Start with no events."""
        self.events: list[GuardEvent] = []

    def emit(self, event: GuardEvent) -> None:
        self.events.append(event)


def completion(content: str | None = "Hello!", tool_calls: object = None) -> dict[str, Any]:
    """Build a minimal OpenAI chat completion body."""
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    return {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1,
        "model": "qwen3:8b",
        "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }


MODELS = {"object": "list", "data": [{"id": "qwen3:8b", "object": "model", "owned_by": "library"}]}


@dataclass
class FakeUpstream:
    """An httpx transport that answers like Ollama and records requests."""

    chat: Callable[[httpx2.Request], httpx2.Response] = field(
        default=lambda _: httpx2.Response(200, json=completion())
    )
    requests: list[httpx2.Request] = field(default_factory=list)

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if request.url.path.endswith("/models"):
            return httpx2.Response(200, json=MODELS)
        return self.chat(request)

    @property
    def transport(self) -> httpx2.MockTransport:
        return httpx2.MockTransport(self.handle)

    def last_json(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.requests[-1].content)
        return data


@contextmanager
def running_server(app: FastAPI, startup_timeout_s: float = 10.0) -> Iterator[str]:
    """Serve ``app`` with uvicorn on a free loopback port; yield its base URL."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="on"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + startup_timeout_s
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            msg = "uvicorn did not start in time"
            raise RuntimeError(msg)
        time.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=startup_timeout_s)
        sock.close()


class FixedSession:
    """Stands in for an ONNX session: every window gets the same logits."""

    def __init__(self, logits: Sequence[float]) -> None:
        """Remember the logits; ``batches`` records each batch's shape."""
        self.logits = np.array(logits, dtype=np.float32)
        self.batches: list[tuple[int, ...]] = []

    def run(
        self, _names: Sequence[str] | None, feeds: Mapping[str, NDArray[np.int64]]
    ) -> list[NDArray[np.float32]]:
        """Return the fixed logits for every row of the batch."""
        self.batches.append(feeds["input_ids"].shape)
        return [np.tile(self.logits, (feeds["input_ids"].shape[0], 1))]


def classifier_with_fixed_logits(
    bundle: Path, logits: Sequence[float]
) -> tuple[Classifier, FixedSession]:
    """A classifier using ``bundle``'s tokenizer and config and a fixed-logit model."""
    config = BundleConfig.model_validate_json((bundle / BUNDLE_CONFIG).read_text())
    tokenizer = Tokenizer.from_file(str(bundle / BUNDLE_TOKENIZER))
    tokenizer.no_truncation()
    session = FixedSession(logits)
    return Classifier(cast(ort.InferenceSession, session), tokenizer, config), session
