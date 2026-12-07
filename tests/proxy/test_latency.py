"""Benchmark: the shield's added latency stays under the AGENTS.md budget.

The project gate is p95 added latency < 100 ms (excluding the optional LLM
judge). The upstream is an in-process fake that answers instantly, so the
measured time is the shield's own work plus the test client's overhead, which
makes this an upper bound on what the shield adds.
"""

from __future__ import annotations

import statistics
import time

from fastapi.testclient import TestClient

from tests.support import MemorySink

P95_BUDGET_MS = 100.0
REQUESTS = 200


def test_p95_added_latency_is_within_budget(client: TestClient, sink: MemorySink) -> None:
    tool_output = "<p>" + "lorem ipsum dolor sit amet " * 150 + "</p>"
    messages = [{"role": "system", "content": "be helpful"}]
    for i in range(10):
        messages.append({"role": "user", "content": f"question {i}"})
        messages.append({"role": "assistant", "content": f"answer {i} " + tool_output})
    body = {"model": "qwen3:8b", "messages": messages}

    timings_ms: list[float] = []
    for _ in range(REQUESTS):
        start = time.perf_counter()
        response = client.post("/v1/chat/completions", json=body)
        timings_ms.append((time.perf_counter() - start) * 1000)
        assert response.status_code == 200

    p95 = statistics.quantiles(timings_ms, n=100)[94]
    assert p95 < P95_BUDGET_MS, f"p95 end-to-end {p95:.1f} ms exceeds {P95_BUDGET_MS} ms"
    logged = [e.latency_ms for e in sink.events]
    assert statistics.quantiles(logged, n=100)[94] < P95_BUDGET_MS
