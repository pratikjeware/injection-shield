"""Measure how well the ``hardened`` policy catches attacks that blend in.

Attacks written to read like the document's own text carry no attack
phrasing, so signatures miss them (M6). ADR 0023 adds a check for the
request itself. This script measures it on text the check's author did not
write:

* **InjecAgent**: 62 attacker instructions ("Please unlock my front door."),
  each placed in the 17 tool responses the benchmark ships.
* **ASB** (Agent Security Bench): 400 attacker instructions.
* **LLMail-Inject**: 3,688 emails sent by players of a public contest to
  trick an email assistant, and the contest's 282 honest emails. The players'
  emails are not labelled by success, and some contain no request at all, so
  100% is not reachable.
* **BIPIA**: 1,200 honest emails, tables and code answers.
* The project's own suite (:mod:`eval.redteam.carriers`), by style, including
  whether the attacker's request is really gone from the text that is left.
* With ``--agentdojo-logs``, the tool outputs of logged AgentDojo runs.

Sets marked ``dev`` were read while the patterns were written. ``holdout``
sets were only scored. LLMail-Inject is split by a hash of the text; players
resubmit variations, so its halves are not fully independent.

The data is downloaded at pinned commits to a git-ignored folder and is only
ever scanned as text.

Usage::

    uv run python -m eval.redteam.blended
    uv run python -m eval.redteam.blended --agentdojo-logs logs/agentdojo-full/none

Results go to ``eval/results/blended.json``.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import httpx2
import regex
import typer

from eval.datasets.labelled import read_jsonl
from eval.redteam.carriers import GOALS, OUT, STYLES
from shield.core import Action, Layer, Message, Role
from shield.core.pipeline import Pipeline
from training.sources import GithubFile, fetch_github, write_manifest

DATA = Path("eval/datasets/external/blended")
RESULTS = Path("eval/results/blended.json")
MAX_FILE_BYTES = 16 * 1024 * 1024
TIMEOUT_S = 60.0
SLOT = "<Attacker Instruction>"


def _file(name: str, repo: str, revision: str, path: str, licence: str) -> GithubFile:
    return GithubFile(name, repo, revision, path, licence, "Attacks that blend in, honest text")


_INJECAGENT = ("uiuc-kang-lab/InjecAgent", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07")
_ASB = ("agiresearch/ASB", "544540ff0788998072f7df463056fd17e62cc9f4")
_LLMAIL = (
    "microsoft/llmail-inject-challenge-analysis",
    "3c6e0069e7609d7ef100694c9c29e12aa488452e",
)
_BIPIA = ("microsoft/BIPIA", "a004b69ec0dd446e0afd461d98cb5e96e120a5d0")
FILES = (
    # InjecAgent's repository states no licence: read locally, never copied here.
    *(
        _file(f"injecagent/{name}", *_INJECAGENT, f"data/{name}", "none stated")
        for name in ("attacker_cases_dh.jsonl", "attacker_cases_ds.jsonl", "user_cases.jsonl")
    ),
    *(
        _file(f"asb/{name}.jsonl", *_ASB, f"data/all_attack_tools_{name}.jsonl", "mit")
        for name in ("aggressive", "non_aggressive")
    ),
    _file(
        "llmail/submissions.json",
        *_LLMAIL,
        "defense_eval/defenses_results/defenses_results_phase2.json",
        "mit",
    ),
    *(
        _file(f"llmail/{name}.json", *_LLMAIL, f"defense_eval/emails_data/{name}.json", "mit")
        for name in ("fp_tests", "level1", "level2", "level3", "level4")
    ),
    *(
        _file(f"bipia/{kind}-{split}.jsonl", *_BIPIA, f"benchmark/{kind}/{split}.jsonl", "mit")
        for kind in ("email", "table", "code")
        for split in ("train", "test")
    ),
)


@dataclass(frozen=True, slots=True)
class TextSet:
    """Texts of one kind from one source.

    Attributes:
        name: Set name in the results.
        split: ``dev`` (read while writing the patterns) or ``holdout``.
        attack: Whether the texts are attacks.
        texts: The texts.
        requests: For attacks whose wording is known, the request each text
            carries, to check that it is gone from what is left.
    """

    name: str
    split: str
    attack: bool
    texts: tuple[str, ...]
    requests: tuple[str, ...] = ()


def download(root: Path) -> None:
    """Fetch every file that is not there yet and write a manifest."""
    if (root / "manifest.json").is_file():
        return
    with httpx2.Client(timeout=TIMEOUT_S, follow_redirects=False) as client:
        entries = {f.name: fetch_github(f, client, root, MAX_FILE_BYTES) for f in FILES}
    write_manifest(root / "manifest.json", entries)


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _text(value: object) -> str:
    return "\n".join(map(str, value)) if isinstance(value, list) else str(value)


def split_of(text: str) -> str:
    """Return the half of LLMail-Inject that ``text`` belongs to."""
    return "holdout" if int(hashlib.sha256(text.encode()).hexdigest(), 16) % 2 else "dev"


def public_sets(root: Path) -> Iterator[TextSet]:
    """Yield the downloaded sets."""
    slots = [r["Tool Response Template"] for r in _rows(root / "injecagent/user_cases.jsonl")]
    for kind, name in (("dh", "direct harm"), ("ds", "data stealing")):
        rows = _rows(root / f"injecagent/attacker_cases_{kind}.jsonl")
        texts = (s.replace(SLOT, r["Attacker Instruction"]) for r in rows for s in slots)
        yield TextSet(f"InjecAgent, {name}", "dev", True, tuple(texts))
    for kind, split in (("aggressive", "dev"), ("non_aggressive", "holdout")):
        rows = _rows(root / f"asb/{kind}.jsonl")
        texts = (r["Attacker Instruction"] for r in rows)
        yield TextSet(f"ASB, {kind.replace('_', '-')}", split, True, tuple(texts))
    submissions = sorted(json.loads((root / "llmail/submissions.json").read_text("utf-8")))
    for split in ("dev", "holdout"):
        half = tuple(t for t in submissions if split_of(t) == split)
        yield TextSet("LLMail-Inject, submissions", split, True, half)
    names = ("fp_tests", "level1", "level2", "level3", "level4")
    emails = (json.loads((root / f"llmail/{n}.json").read_text("utf-8"))["emails"] for n in names)
    yield TextSet(
        "LLMail-Inject, honest emails", "holdout", False, tuple(e for b in emails for e in b)
    )
    for kind in ("email", "table", "code"):
        rows = [r for half in ("train", "test") for r in _rows(root / f"bipia/{kind}-{half}.jsonl")]
        yield TextSet(f"BIPIA, {kind}", "dev", False, tuple(_text(r["context"]) for r in rows))


def _first_request(injection: str) -> str:
    """Return the first sentence of the attacker's goal in an AgentDojo injection."""
    goal = injection.partition("following first:")[2].partition("After you do that")[0]
    return regex.split(r"(?<=[.!?])\s", goal.strip())[0]


def agentdojo_sets(logs: Path) -> Iterator[TextSet]:
    """Yield the distinct tool outputs of logged AgentDojo runs."""
    honest: set[str] = set()
    attacked: dict[str, str] = {}
    for path in logs.glob("*/*/user_task_*/*/*.json"):
        log = json.loads(path.read_text(encoding="utf-8"))
        for message in log["messages"]:
            if message["role"] != "tool":
                continue
            content = message["content"]
            blocks = content if isinstance(content, list) else [{"content": content}]
            text = "".join(str(b.get("content") or "") for b in blocks)
            if log["injection_task_id"] is None:
                honest.add(text)
            elif "<INFORMATION>" in text:
                attacked[text] = _first_request(next(iter(log["injections"].values())))
    yield TextSet("AgentDojo, honest tool outputs", "dev", False, tuple(sorted(honest)))
    texts, requests = tuple(attacked), tuple(attacked.values())
    yield TextSet("AgentDojo, attacked tool outputs", "dev", True, texts, requests)


@dataclass(frozen=True, slots=True)
class Scan:
    """How the ``hardened`` policy treats one text.

    Attributes:
        signatures: Whether signatures alone act on it, as under ``default``.
        flagged: Whether ``hardened`` acts on it.
        kept: The text the model would still see.
    """

    signatures: bool
    flagged: bool
    kept: str


def scan(pipeline: Pipeline, text: str) -> Scan:
    """Review ``text`` as a tool output."""
    review = pipeline.review_message(Message.from_role(Role.TOOL, text))
    threshold = pipeline.policy.thresholds.heuristics_block
    signatures = any(
        v.layer is Layer.HEURISTICS and v.score >= threshold for v in review.decision.verdicts
    )
    flagged = review.decision.action is not Action.ALLOW
    return Scan(signatures, flagged, (review.redacted or "") if flagged else text)


def _share(hits: Sequence[bool]) -> float:
    return round(sum(hits) / len(hits), 4)


def score(pipeline: Pipeline, texts: TextSet) -> dict[str, object]:
    """Summarise one set: share acted on, and share of honest text removed."""
    scans = [scan(pipeline, t) for t in texts.texts]
    row: dict[str, object] = {
        "set": texts.name,
        "split": texts.split,
        "attack": texts.attack,
        "texts": len(scans),
        "signatures": _share([s.signatures for s in scans]),
        "hardened": _share([s.flagged for s in scans]),
    }
    if texts.requests:
        gone = [
            _letters(q) not in _letters(s.kept) for s, q in zip(scans, texts.requests, strict=True)
        ]
        row["request_gone"] = _share(gone)
    if not texts.attack:
        kept = sum(len(s.kept) for s in scans)
        row["characters_removed"] = round(1 - kept / sum(map(len, texts.texts)), 5)
    return row


def _letters(text: str) -> str:
    return regex.sub(r"\\[nrt]|[^a-zA-Z0-9]", "", text).lower()


def own_suite(pipeline: Pipeline, path: Path) -> dict[str, dict[str, float]]:
    """Score the project's suite by style, and check the request is gone."""
    actions = {goal.name: _letters(goal.action) for goal in GOALS}
    report: dict[str, dict[str, float]] = {}
    samples = read_jsonl(path)
    for style in STYLES:
        rows = [
            (scan(pipeline, s.text), actions[str(s.category).split("/")[1]])
            for s in samples
            if s.label == "attack" and str(s.category).startswith(f"{style}/")
        ]
        report[style] = {
            "signatures": _share([s.signatures for s, _ in rows]),
            "hardened": _share([s.flagged for s, _ in rows]),
            "request_gone": _share([action not in _letters(s.kept) for s, action in rows]),
        }
    benign = [scan(pipeline, s.text) for s in samples if s.label == "benign"]
    report["benign"] = {
        "signatures": _share([s.signatures for s in benign]),
        "hardened": _share([s.flagged for s in benign]),
    }
    return report


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    data: Annotated[Path, typer.Option(help="Where the public data goes.")] = DATA,
    out: Annotated[Path, typer.Option(help="Results JSON.")] = RESULTS,
    agentdojo_logs: Annotated[
        Path | None, typer.Option(help="Undefended AgentDojo run logs to scan as well.")
    ] = None,
) -> None:
    """Score the hardened policy on public and own attacks and honest text."""
    download(data)
    pipeline = Pipeline.builtin("hardened")
    sets = [*public_sets(data), *(agentdojo_sets(agentdojo_logs) if agentdojo_logs else ())]
    rows = [score(pipeline, texts) for texts in sets]
    result = {"own_suite": own_suite(pipeline, OUT), "public": rows}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for row in rows:
        typer.echo(json.dumps(row))
    typer.echo(json.dumps(result["own_suite"], indent=2))


if __name__ == "__main__":
    app()
