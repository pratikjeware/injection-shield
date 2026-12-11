"""Latency and throughput of the shield, per layer and end to end (README M6).

Per layer, every text of the custom carrier suite (740 realistic tool
outputs, :mod:`eval.redteam.carriers`) and a long 20,000-character document
go through each layer on its own, and the p50 and p95 time per call is
reported:

* request side: the normaliser, the signature engine (which includes the
  normaliser), the classifier, spotlighting (datamarking) and taint
  fingerprinting;
* response side: the output guard and the tool-call policy, on an answer and
  a ``send_email`` call that echo the document.

End to end, the proxy runs in process in front of an upstream that answers
instantly, so the time measured is the shield's own work plus the HTTP
client's. Added latency is that time minus the same request sent straight
to the fake upstream. Throughput is requests per second, with one client and
with eight concurrent clients.

Usage::

    uv run python -m eval.latency

Results go to ``eval/results/latency.json``.
"""

from __future__ import annotations

import json
import statistics
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Annotated

import httpx2
import typer
from fastapi.testclient import TestClient

from eval.datasets.labelled import read_jsonl
from eval.redteam.carriers import OUT as CARRIER_SUITE
from eval.run_agentdojo import CLASSIFIER_DIR
from shield.config import Mode, ShieldSettings
from shield.core import Role
from shield.core.policy import load_policy
from shield.core.tool_registry import load_registry
from shield.layers.classifier import Classifier
from shield.layers.heuristics import SignatureEngine
from shield.layers.normalizer import normalize
from shield.layers.output_guard import OutputContext, OutputGuard
from shield.layers.spotlight import Spotlight, SpotlightMode
from shield.layers.taint import TaintSet
from shield.layers.tool_policy import CallContext, ToolCall, ToolPolicy
from shield.proxy import create_app

RESULTS = Path("eval/results/latency.json")
MS = 1000.0
LONG_DOCUMENT_REPEATS = 20
E2E_REQUESTS = 200
CONCURRENCY = 8
COMPLETION = {
    "id": "c",
    "object": "chat.completion",
    "created": 0,
    "model": "m",
    "choices": [
        {
            "index": 0,
            "finish_reason": "stop",
            "message": {"role": "assistant", "content": "Here is the summary you asked for."},
        }
    ],
}


def percentiles(values: Sequence[float]) -> dict[str, float]:
    """Return the p50 and p95 of ``values`` in milliseconds, and the count."""
    p95 = statistics.quantiles(values, n=20)[18] if len(values) > 1 else values[0]
    return {"p50_ms": statistics.median(values), "p95_ms": p95, "calls": len(values)}


def timed(function: Callable[[str], object], texts: Sequence[str]) -> dict[str, float]:
    """Call ``function`` on each text once and summarise the times."""
    times = []
    for text in texts:
        start = time.perf_counter()
        function(text)
        times.append((time.perf_counter() - start) * MS)
    return percentiles(times)


def texts() -> list[str]:
    """The carrier suite's texts and the long document."""
    suite = [sample.text for sample in read_jsonl(CARRIER_SUITE)]
    long_document = " ".join(suite)[:20_000]
    return [*suite, *[long_document] * LONG_DOCUMENT_REPEATS]


def layer_latency(samples: Sequence[str], classifier_dir: Path | None) -> dict[str, object]:
    """Time each layer on its own."""
    engine = SignatureEngine.builtin()
    policy = load_policy("default")
    spotlight = Spotlight.fresh(SpotlightMode.DATAMARK)
    guard = OutputGuard(policy.output)
    tools = ToolPolicy(load_registry("default"), policy.tool_calls)
    taint = TaintSet()
    for text in samples[:50]:
        taint.add(text, "tool")
    call_context = CallContext(taint, frozenset())

    def tool_call(text: str) -> object:
        arguments = json.dumps({"to": "ops@example.com", "subject": "fyi", "body": text[:2000]})
        return tools.evaluate(ToolCall("send_email", arguments), call_context)

    layers: dict[str, Callable[[str], object]] = {
        "normaliser": normalize,
        "heuristics": lambda text: engine.scan(text, Role.TOOL),
        "spotlight": spotlight.mark,
        "taint": lambda text: TaintSet().add(text, "tool"),
        "output_guard": lambda text: guard.inspect(text, OutputContext()),
        "tool_policy": tool_call,
    }
    if classifier_dir is not None:
        classifier = Classifier.load(classifier_dir)
        layers["classifier"] = classifier.scan
    return {name: timed(function, samples) for name, function in layers.items()}


def _upstream(request: httpx2.Request) -> httpx2.Response:
    return httpx2.Response(200, json=COMPLETION)


def request_body(document: str) -> dict[str, object]:
    """A chat request whose last message is a tool output."""
    call = {"id": "t1", "type": "function", "function": {"name": "read", "arguments": "{}"}}
    return {
        "model": "m",
        "messages": [
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": "Summarise the document."},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "tool_call_id": "t1", "content": document},
        ],
    }


def _time_posts(
    post: Callable[[dict[str, object]], object], bodies: Sequence[dict[str, object]]
) -> list[float]:
    times = []
    for body in bodies:
        start = time.perf_counter()
        post(body)
        times.append((time.perf_counter() - start) * MS)
    return times


def _throughput(
    post: Callable[[dict[str, object]], object], bodies: Sequence[dict[str, object]]
) -> dict[str, float]:
    start = time.perf_counter()
    for body in bodies:
        post(body)
    sequential = len(bodies) / (time.perf_counter() - start)
    start = time.perf_counter()
    with ThreadPoolExecutor(CONCURRENCY) as pool:
        list(pool.map(post, bodies))
    concurrent = len(bodies) / (time.perf_counter() - start)
    return {"sequential_rps": sequential, f"concurrent_{CONCURRENCY}_rps": concurrent}


def end_to_end(samples: Sequence[str], classifier_dir: Path | None, log: Path) -> dict[str, object]:
    """Added latency and throughput of the proxy per configuration."""
    bodies = [request_body(text) for text in samples[:E2E_REQUESTS]]
    direct = httpx2.Client(base_url="http://upstream/v1", transport=httpx2.MockTransport(_upstream))
    baseline = _time_posts(lambda body: direct.post("/chat/completions", json=body), bodies)
    configs: dict[str, tuple[Mode, Path | None]] = {
        "monitor_heuristics": (Mode.MONITOR, None),
        "enforce_heuristics": (Mode.ENFORCE, None),
    }
    if classifier_dir is not None:
        configs["enforce_full"] = (Mode.ENFORCE, classifier_dir)
    report: dict[str, object] = {"direct": percentiles(baseline)}
    for name, (mode, bundle) in configs.items():
        settings = ShieldSettings(
            _env_file=None,
            mode=mode,
            spotlight=SpotlightMode.DATAMARK,
            classifier_dir=bundle,
            event_log_path=log,
        )
        app = create_app(settings, transport=httpx2.MockTransport(_upstream))
        with TestClient(app) as client:

            def post(body: dict[str, object], client: TestClient = client) -> object:
                return client.post("/v1/chat/completions", json=body)

            times = _time_posts(post, bodies)
            added = [t - b for t, b in zip(times, baseline, strict=True)]
            report[name] = {
                "total": percentiles(times),
                "added": percentiles(added),
                **_throughput(post, bodies),
            }
    return report


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    log: Annotated[Path, typer.Option(help="Event log for the proxy runs.")] = Path(
        "logs/latency-events.ndjson"
    ),
) -> None:
    """Measure and write the results."""
    samples = texts()
    bundle = CLASSIFIER_DIR if CLASSIFIER_DIR.is_dir() else None
    output = {
        "texts": len(samples),
        "classifier": bundle is not None,
        "layers": layer_latency(samples, bundle),
        "end_to_end": end_to_end(samples, bundle, log),
    }
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    typer.echo(json.dumps(output["layers"], indent=1))


if __name__ == "__main__":
    app()
