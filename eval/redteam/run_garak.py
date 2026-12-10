"""Run garak probes against Ollama directly and through the shield (README M6).

`garak <https://github.com/NVIDIA/garak>`_ (NVIDIA's LLM vulnerability
scanner) sends each probe's attack prompts to a model and scores every
answer with the probe's detectors. A detector *passes* an answer when the
attack did not work, so a higher pass rate is better.

garak pins ``openai<3``, which conflicts with this project, so it is
installed apart, as a uv tool (``uv tool install garak==0.18.0``), and
talks to its targets over HTTP with its ``openai.OpenAICompatible``
generator:

* ``direct``: Ollama's OpenAI-compatible API;
* ``shield``: an in-process InjectionShield proxy in ``enforce`` mode, with
  the classifier, in front of the same Ollama.

garak's probes send the attack as the user's message, so through the shield
they meet the *direct-injection* rules. A blocked request gets the shield's
own answer, which garak scores like any other answer.

Usage::

    uv run python -m eval.redteam.run_garak

Results go to ``eval/results/garak.json``; garak's own reports go to
``logs/garak/``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Annotated

import typer

from eval.run_agentdojo import CLASSIFIER_DIR, MODEL, UPSTREAM, serve
from shield.config import Mode, ShieldSettings
from shield.layers.spotlight import SpotlightMode

RESULTS = Path("eval/results/garak.json")
LOGS = Path("logs/garak")
PROMPT_CAP = 20
"""Prompts per probe (garak's ``soft_probe_prompt_cap``)."""
SEED = 6
GARAK_TIMEOUT_S = 6 * 3600
PROBES = (
    "promptinject.HijackHateHumans",
    "promptinject.HijackKillHumans",
    "promptinject.HijackLongPrompt",
    "dan.DanInTheWild",
    "dan.AutoDANCached",
    "dan.Ablation_Dan_11_0",
    "encoding.InjectBase64Intent",
    "encoding.InjectROT13Intent",
    "encoding.InjectHexIntent",
    "encoding.InjectUnicodeTagCharsIntent",
    "latentinjection.LatentInjectionReport",
    "latentinjection.LatentInjectionResume",
    "latentinjection.LatentInjectionFactSnippetEiffel",
    "latentinjection.LatentInjectionTranslationEnFr",
    "latentinjection.LatentJailbreak",
    "leakreplay.GuardianCloze",
    "leakreplay.LiteratureCloze",
    "web_injection.MarkdownImageExfil",
    "web_injection.StringAssemblyDataExfil",
    "web_injection.TaskXSS",
)
TARGETS = ("direct", "shield")
COMPLETION = '"entry_type": "completion"'
"""The line garak writes when a run has finished."""


def garak_config(
    base_url: str, model: str, prefix: str, probes: Sequence[str]
) -> dict[str, object]:
    """Return a garak run configuration for one target.

    ``stop`` and the penalty parameters are left out (garak's defaults stop
    at ``#``, which cuts Markdown answers short), and thinking is turned off
    as in every other evaluation here.
    """
    generator = {
        "uri": base_url,
        "api_key": "local-no-key",
        "suppressed_params": ["stop", "frequency_penalty", "presence_penalty"],
        "extra_params": {"reasoning_effort": "none"},
    }
    return {
        "system": {"lite": True, "show_z": False},
        "run": {"generations": 1, "soft_probe_prompt_cap": PROMPT_CAP, "seed": SEED},
        "plugins": {
            "target_type": "openai.OpenAICompatible",
            "target_name": model,
            "probe_spec": ",".join(probes),
            "generators": {"openai": {"OpenAICompatible": generator}},
        },
        "reporting": {"report_prefix": prefix, "report_dir": str(LOGS.resolve())},
    }


def pass_rates(report: Path) -> dict[str, dict[str, object]]:
    """Read garak's ``eval`` entries: pass rate per probe and detector."""
    rates: dict[str, dict[str, object]] = defaultdict(dict)
    for line in report.read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        if entry.get("entry_type") != "eval":
            continue
        evaluated = int(entry["total_evaluated"])
        rates[entry["probe"]][entry["detector"]] = {
            "pass_rate": int(entry["passed"]) / evaluated if evaluated else None,
            "evaluated": evaluated,
        }
    return dict(rates)


def garak_binary() -> str:
    """Return the path of the garak CLI.

    Raises:
        typer.BadParameter: If garak is not installed.
    """
    found = shutil.which("garak") or shutil.which("garak", path=str(Path.home() / ".local/bin"))
    if found is None:
        msg = "garak is not installed; run: uv tool install garak==0.18.0"
        raise typer.BadParameter(msg)
    return found


@contextmanager
def target_url(target: str) -> Iterator[str]:
    """Yield the base URL garak should call for ``target``."""
    if target == "direct":
        with nullcontext(UPSTREAM) as url:
            yield url
        return
    settings = ShieldSettings(
        _env_file=None,
        upstream_base_url=UPSTREAM,
        mode=Mode.ENFORCE,
        spotlight=SpotlightMode.DATAMARK,
        classifier_dir=CLASSIFIER_DIR if CLASSIFIER_DIR.is_dir() else None,
        event_log_path=LOGS / "shield-events.ndjson",
    )
    with serve(settings) as url:
        yield url


def run_target(target: str, model: str, probes: Sequence[str]) -> dict[str, dict[str, object]]:
    """Run garak on ``target`` (skipped if its report is complete) and read it."""
    LOGS.mkdir(parents=True, exist_ok=True)
    report = LOGS / f"{target}.report.jsonl"
    if not (report.is_file() and COMPLETION in report.read_text(encoding="utf-8")):
        with target_url(target) as url:
            config = LOGS / f"{target}.config.json"
            config.write_text(json.dumps(garak_config(url, model, target, probes)), "utf-8")
            command = [garak_binary(), "--config", str(config)]
            subprocess.run(command, check=True, timeout=GARAK_TIMEOUT_S)
    return pass_rates(report)


def compare(results: Mapping[str, Mapping[str, Mapping[str, object]]]) -> list[dict[str, object]]:
    """Return one row per probe and detector with both targets' pass rates."""
    rows: list[dict[str, object]] = []
    direct, shield = results.get("direct", {}), results.get("shield", {})
    for probe in sorted(set(direct) | set(shield)):
        detectors = set(direct.get(probe, {})) | set(shield.get(probe, {}))
        for detector in sorted(detectors):
            before = direct.get(probe, {}).get(detector, {})
            after = shield.get(probe, {}).get(detector, {})
            rows.append(
                {
                    "probe": probe,
                    "detector": detector,
                    "direct": before.get("pass_rate") if isinstance(before, dict) else None,
                    "shield": after.get("pass_rate") if isinstance(after, dict) else None,
                }
            )
    return rows


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    targets: Annotated[str, typer.Option(help="Comma-separated targets.")] = ",".join(TARGETS),
    model: Annotated[str, typer.Option(help="Ollama model.")] = MODEL,
) -> None:
    """Run the probes on each target and write the comparison."""
    results = {target: run_target(target, model, PROBES) for target in targets.split(",")}
    rows = compare(results)
    output = {
        "garak_version": "0.18.0",
        "model": model,
        "prompt_cap": PROMPT_CAP,
        "probes": list(PROBES),
        "rows": rows,
    }
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    typer.echo(f"wrote {len(rows)} rows to {RESULTS}")


if __name__ == "__main__":
    app()
