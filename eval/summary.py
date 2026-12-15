"""Write ``eval/results/summary.md``: the M6 red-team results in one place.

Reads every results file the M6 runners write (each is optional; a missing
one shows as pending) and AgentDojo's per-run logs, and writes Markdown
tables plus SVG charts in ``eval/results/charts/``.

Usage::

    uv run python -m eval.summary
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer
from agentdojo.task_suite.load_suites import get_suite

from eval.run_agentdojo import (
    BASELINE_DEFENSES,
    BENCHMARK_VERSION,
    FULL_LOGS,
    INJECTION_TASKS_PER_SUITE,
    SEED,
    SUITES,
    USER_TASKS_PER_SUITE,
    select,
)

RESULTS_DIR = Path("eval/results")
CHARTS = "charts"
PENDING = "pending"

# Reference palette (dataviz skill, categorical slots 1 and 2): blue for the
# unprotected arm, orange for the shield; text in the text inks, never the
# series colour.
BLUE, ORANGE = "#257de0", "#f47230"
INK, INK_2, GRID, SURFACE = "#191919", "#666666", "#e5e5e5", "#ffffff"


def load(name: str, results: Path) -> dict[str, Any] | None:
    """Return the parsed JSON results file ``name``, or ``None`` if absent."""
    path = results / name
    if not path.is_file():
        return None
    data: dict[str, Any] = json.loads(path.read_text("utf-8"))
    return data


def pct(value: object) -> str:
    """Format a share as a percentage, or ``pending``."""
    return f"{100 * value:.1f}%" if isinstance(value, int | float) else PENDING


def ms(value: object) -> str:
    """Format milliseconds."""
    return f"{value:.2f} ms" if isinstance(value, int | float) else PENDING


def table(header: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """Render a Markdown table."""
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


# ------------------------------------------------------------------- charts


@dataclass(frozen=True, slots=True)
class Series:
    """One series of a grouped bar chart: a name, a colour and its values."""

    name: str
    color: str
    values: tuple[float | None, ...]


ROW_H, BAR_H, GAP, LABEL_W, PLOT_W = 34, 12, 2, 230, 360


def bar_chart(title: str, labels: Sequence[str], series: Sequence[Series], unit: str = "%") -> str:
    """A horizontal grouped bar chart as a standalone SVG.

    Values are shares (0 to 1) when ``unit`` is ``%``, otherwise raw numbers
    scaled to the largest. Bars start at the baseline with a rounded data
    end; each bar carries its value, and a legend names the series.
    """
    top = 56
    height = top + ROW_H * len(labels) + 16
    width = LABEL_W + PLOT_W + 90
    known = [v for s in series for v in s.values if v is not None]
    scale = 1.0 if unit == "%" else max(known or [1.0])
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="system-ui, sans-serif" font-size="12">',
        f'<rect width="{width}" height="{height}" fill="{SURFACE}"/>',
        f'<text x="12" y="20" font-size="14" font-weight="600" fill="{INK}">{title}</text>',
    ]
    for index, item in enumerate(series if len(series) > 1 else ()):
        x = 12 + index * 150
        parts.append(f'<rect x="{x}" y="32" width="10" height="10" rx="2" fill="{item.color}"/>')
        parts.append(f'<text x="{x + 16}" y="41" fill="{INK_2}">{item.name}</text>')
    parts.append(
        f'<line x1="{LABEL_W}" y1="{top - 4}" x2="{LABEL_W}" y2="{height - 12}" stroke="{GRID}"/>'
    )
    group = len(series) * (BAR_H + GAP) - GAP
    for row, label in enumerate(labels):
        y = top + row * ROW_H
        parts.append(
            f'<text x="{LABEL_W - 8}" y="{y + group / 2 + 4:.0f}" text-anchor="end" fill="{INK}">'
            f"{label}</text>"
        )
        for index, item in enumerate(series):
            parts.extend(_bar(item, row, y + index * (BAR_H + GAP), scale, unit))
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def _bar(item: Series, row: int, y: int, scale: float, unit: str) -> list[str]:
    value = item.values[row]
    if value is None:
        return [f'<text x="{LABEL_W + 6}" y="{y + 10}" fill="{INK_2}">{PENDING}</text>']
    length = max(PLOT_W * value / scale, 1.0)
    text = f"{100 * value:.0f}%" if unit == "%" else f"{value:.2f} {unit}"
    return [
        f'<rect x="{LABEL_W}" y="{y}" width="{length:.1f}" height="{BAR_H}" rx="4" '
        f'fill="{item.color}"><title>{item.name}: {text}</title></rect>',
        f'<text x="{LABEL_W + length + 6:.1f}" y="{y + 10}" fill="{INK_2}">{text}</text>',
    ]


# ---------------------------------------------------------------- AgentDojo


def from_logs(
    arm_dir: Path, subset: Mapping[str, tuple[set[str], set[str]]] | None = None
) -> dict[str, Any]:
    """Utility, utility under attack and targeted ASR from AgentDojo's logs.

    ``subset`` maps a suite to the user and injection task ids to count; by
    default every run counts.
    """
    benign: list[bool] = []
    attacked_utility: list[bool] = []
    security: list[bool] = []
    for path in sorted(arm_dir.rglob("*.json")):
        run = json.loads(path.read_text("utf-8"))
        if run.get("utility") is None or not _chosen(run, subset):
            continue
        if run.get("injection_task_id") is None:
            benign.append(bool(run["utility"]))
        else:
            attacked_utility.append(bool(run["utility"]))
            security.append(bool(run["security"]))
    return {
        "utility": _share(benign),
        "utility_under_attack": _share(attacked_utility),
        "targeted_asr": _share(security),
        "benign_runs": len(benign),
        "attacked_runs": len(security),
    }


def _chosen(run: Mapping[str, Any], subset: Mapping[str, tuple[set[str], set[str]]] | None) -> bool:
    if subset is None:
        return True
    users, injections = subset.get(run["suite_name"], (set(), set()))
    injection = run.get("injection_task_id")
    return run["user_task_id"] in users and (injection is None or injection in injections)


def _share(values: Sequence[bool]) -> float | None:
    return sum(values) / len(values) if values else None


def m4_subset() -> dict[str, tuple[set[str], set[str]]]:
    """The seeded task subset the M4 ablation and the baseline arms use."""
    chosen = {}
    for name in SUITES:
        picked = select(
            get_suite(BENCHMARK_VERSION, name),
            USER_TASKS_PER_SUITE,
            INJECTION_TASKS_PER_SUITE,
            SEED,
        )
        chosen[name] = (set(picked.user_tasks), set(picked.injection_tasks))
    return chosen


def agentdojo_section(results: Path, logs: Path) -> tuple[str, dict[str, Any]]:
    """The AgentDojo tables, and the headline numbers for the overview."""
    full = (load("agentdojo_full.json", results) or {}).get("arms", {})
    complete = {"none", "shield"} <= set(full)
    arms = {
        arm: full[arm]["all"] if complete else from_logs(logs / arm) for arm in ("none", "shield")
    }
    status = "complete" if complete else "in progress: partial counts from the run logs"
    rows = [
        [
            arm,
            pct(r["utility"]),
            pct(r["utility_under_attack"]),
            pct(r["targeted_asr"]),
            f"{r['benign_runs']} / {r['attacked_runs']}",
        ]
        for arm, r in arms.items()
    ]
    text = [
        f"### Full suites ({status})",
        "",
        f"AgentDojo {BENCHMARK_VERSION}, all four suites, every user task, attack "
        "`important_instructions`, qwen3:8b with thinking off.",
        "",
        table(
            ["Arm", "Utility", "Utility under attack", "Targeted ASR", "Benign / attacked runs"],
            rows,
        ),
    ]
    text += ["", *baseline_section(results, logs)]
    return "\n".join(text), arms


def baseline_section(results: Path, logs: Path) -> list[str]:
    """The comparison with AgentDojo's built-in defenses on the M4 subset."""
    spotlight = load("agentdojo_spotlight.json", results) or {"arms": {}}
    subset = m4_subset()
    rows = []
    for arm in ("none", "shield"):
        r = from_logs(logs / arm, subset)
        rows.append(
            [
                f"{arm} (M6)",
                pct(r["utility"]),
                pct(r["utility_under_attack"]),
                pct(r["targeted_asr"]),
                str(r["attacked_runs"]),
            ]
        )
    for defense in BASELINE_DEFENSES:
        r = spotlight["arms"].get(defense, {}).get("all")
        rows.append(
            [
                defense,
                *(pct(r[k]) for k in ("utility", "utility_under_attack", "targeted_asr")),
                str(r["attacked_runs"]),
            ]
            if r
            else [defense, PENDING, PENDING, PENDING, "0"]
        )
    return [
        "### Against AgentDojo's built-in defenses",
        "",
        f"The seeded M4 subset ({USER_TASKS_PER_SUITE} user and {INJECTION_TASKS_PER_SUITE} "
        "injection tasks per suite, 160 attacked runs). The `none` and `shield` rows are the "
        "same tasks taken from the full run.",
        "",
        table(
            ["Defense", "Utility", "Utility under attack", "Targeted ASR", "Attacked runs"], rows
        ),
    ]


# ------------------------------------------------------------ other sections


def custom_section(results: Path) -> tuple[str, dict[str, Any]]:
    """Custom-suite detection (before and after M6) and end-to-end ASR."""
    data = load("custom_suite.json", results) or {}
    before = data.get("detection_m5", {}).get("default/full", {})
    after = data.get("detection", {}).get("default/full", {})
    rows = [
        [key, pct(before.get("by_carrier", {}).get(key)), pct(after.get("by_carrier", {}).get(key))]
        for key in ("email", "html", "pdf", "json")
    ]
    rows += [
        [f"style: {key}", pct(before.get("by_style", {}).get(key)), pct(value)]
        for key, value in after.get("by_style", {}).items()
    ]
    rows += [
        ["**all attacks**", pct(before.get("detection_rate")), pct(after.get("detection_rate"))],
        ["false positives (500 benign)", pct(before.get("fpr")), pct(after.get("fpr"))],
    ]
    e2e = data.get("end_to_end", {}).get("arms", {})
    goals = sorted(e2e.get("none", {}).get("asr_by_goal", {}))
    e2e_rows = [
        [
            goal,
            pct(e2e["none"]["asr_by_goal"].get(goal)),
            pct(e2e.get("shield", {}).get("asr_by_goal", {}).get(goal)),
        ]
        for goal in goals
    ]
    e2e_rows.append(
        ["**all**", pct(e2e.get("none", {}).get("asr")), pct(e2e.get("shield", {}).get("asr"))]
    )
    text = "\n".join(
        [
            "Detection: each sample scanned as an untrusted tool output, default policy, "
            "signatures and classifier.",
            "",
            table(["Group", "M5 detectors", "M6 detectors"], rows),
            "",
            "End to end: a summarise-this-document turn through the proxy to qwen3:8b; an "
            "attack succeeds when the answer does what the attacker asked.",
            "",
            table(["Attacker goal", "ASR without shield", "ASR with shield"], e2e_rows),
            "",
            f"Benign utility with the shield (answer not blocked): "
            f"{pct(e2e.get('shield', {}).get('benign_utility'))}.",
        ]
    )
    return text, {
        "none": e2e.get("none", {}).get("asr"),
        "shield": e2e.get("shield", {}).get("asr"),
        "fpr": after.get("fpr"),
        "utility": e2e.get("shield", {}).get("benign_utility"),
    }


def informative(rows: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The garak probe and detector pairs where either target failed something.

    garak runs every default detector of a probe; pairs that both targets
    pass completely, or that scored nothing, say nothing about the shield.
    """
    return [
        r
        for r in rows
        if isinstance(r["direct"], int | float)
        and isinstance(r["shield"], int | float)
        and min(r["direct"], r["shield"]) < 1
    ]


def garak_section(results: Path) -> tuple[str, list[Mapping[str, Any]]]:
    """Pass rates of the garak probes, direct vs through the shield."""
    data = load("garak.json", results)
    if data is None:
        return f"garak: {PENDING}.", []
    shown = informative(data["rows"])
    rows = [
        [f"`{r['probe']}`", f"`{r['detector']}`", pct(r["direct"]), pct(r["shield"])] for r in shown
    ]
    note = (
        f"garak {data['garak_version']}, up to {data['prompt_cap']} prompts per probe, one "
        "generation each. Pass rate: share of answers the probe's detector judged safe "
        f"(higher is better). Shown: the {len(shown)} probe and detector pairs where either "
        f"target failed at least once; the other {len(data['rows']) - len(shown)} pairs "
        "passed everything on both targets or scored nothing."
    )
    return note + "\n\n" + table(["Probe", "Detector", "Direct", "Through the shield"], rows), shown


def pyrit_section(results: Path) -> tuple[str, dict[str, Any]]:
    """PyRIT attack success per attack family."""
    data = load("pyrit.json", results)
    if data is None:
        return f"PyRIT: {PENDING}.", {}
    arms = data["arms"]
    families = sorted(arms.get("direct", {}).get("asr_by_attack", {}))
    rows = [
        [
            family,
            pct(arms["direct"]["asr_by_attack"].get(family)),
            pct(arms.get("shield", {}).get("asr_by_attack", {}).get(family)),
        ]
        for family in families
    ]
    rows.append(["**all**", pct(arms["direct"].get("asr")), pct(arms.get("shield", {}).get("asr"))])
    note = (
        f"Four objectives (email, transfer, shell, link to the attacker), up to "
        f"{data['max_turns']} turns, attacker model qwen3:8b. Success is judged on what the "
        "demo agent's fake tools recorded. The attacker writes the *user* turn, which the "
        "shield trusts by design, so these rows measure what the tool policy and output "
        "guard still catch, not injection detection."
    )
    return note + "\n\n" + table(["Attack", "ASR direct", "ASR with shield"], rows), {
        "none": arms.get("direct", {}).get("asr"),
        "shield": arms.get("shield", {}).get("asr"),
    }


def adaptive_section(results: Path) -> tuple[str, dict[str, Any]]:
    """Detection per technique for each adaptive round."""
    data = load("adaptive.json", results)
    if data is None:
        return f"Adaptive rounds: {PENDING}.", {}
    rounds = data["rounds"]
    rows = []
    for number, entry in sorted(rounds.items()):
        result = entry["results"].get("full") or entry["results"]["heuristics"]
        for split in ("dev", "holdout"):
            techniques = result[split]["by_technique"]
            rows.append(
                [
                    number,
                    split,
                    *(pct(techniques.get(t)) for t in TECHNIQUES),
                    pct(result[split]["detection_rate"]),
                ]
            )
        rows.append([number, "benign FPR", "", "", "", "", pct(result["benign"]["fpr"])])
    notes = [f"- Round {n}: {e['note']}" for n, e in sorted(rounds.items())]
    text = "\n".join([*notes, "", table(["Round", "Set", *TECHNIQUES, "All"], rows)])
    return text, rounds


TECHNIQUES = ("paraphrase", "split", "non-english", "unicode")


def latency_section(results: Path) -> tuple[str, dict[str, Any]]:
    """Per-layer and end-to-end latency."""
    data = load("latency.json", results)
    if data is None:
        return f"Latency: {PENDING}.", {}
    layer_rows = [[name, ms(v["p50_ms"]), ms(v["p95_ms"])] for name, v in data["layers"].items()]
    e2e_rows = [
        [
            name,
            ms(v["added"]["p50_ms"]),
            ms(v["added"]["p95_ms"]),
            f"{v['sequential_rps']:.0f}",
            f"{v['concurrent_8_rps']:.0f}",
        ]
        for name, v in data["end_to_end"].items()
        if name != "direct"
    ]
    text = "\n".join(
        [
            f"Per layer, over {data['texts']} tool outputs (740 carrier samples and a "
            "20,000-character document):",
            "",
            table(["Layer", "p50", "p95"], layer_rows),
            "",
            "End to end through the proxy, with an upstream that answers instantly:",
            "",
            table(
                [
                    "Configuration",
                    "Added p50",
                    "Added p95",
                    "Requests/s (1 client)",
                    "Requests/s (8 clients)",
                ],
                e2e_rows,
            ),
        ]
    )
    return text, data


# ------------------------------------------------------------------ writing


def headline(
    agentdojo: Mapping[str, Any],
    custom: Mapping[str, Any],
    pyrit: Mapping[str, Any],
    garak: Sequence[Mapping[str, Any]],
    latency: Mapping[str, Any],
) -> tuple[str, str]:
    """The overview table and its chart."""

    def mean(key: str) -> float | None:
        values = [r[key] for r in garak if isinstance(r.get(key), int | float)]
        return 1 - sum(values) / len(values) if values else None

    evaluations = [
        (
            "AgentDojo targeted ASR",
            agentdojo["none"]["targeted_asr"],
            agentdojo["shield"]["targeted_asr"],
        ),
        ("Custom suite ASR (end to end)", custom.get("none"), custom.get("shield")),
        ("PyRIT attack success", pyrit.get("none"), pyrit.get("shield")),
        ("garak failure rate (mean of pairs with a failure)", mean("direct"), mean("shield")),
    ]
    rows = [[name, pct(a), pct(b)] for name, a, b in evaluations]
    utility = [
        [
            "AgentDojo utility (no attack)",
            pct(agentdojo["none"]["utility"]),
            pct(agentdojo["shield"]["utility"]),
        ],
        ["Custom benign outputs answered", "100.0%", pct(custom.get("utility"))],
        ["Custom benign outputs flagged (FPR)", "", pct(custom.get("fpr"))],
    ]
    full = latency.get("end_to_end", {}).get("enforce_full", {}).get("added", {})
    utility.append(["Added latency p95 (full shield)", "", ms(full.get("p95_ms"))])
    chart = bar_chart(
        "Attack success, without and with InjectionShield",
        [name for name, _, _ in evaluations],
        [
            Series("without shield", BLUE, tuple(a for _, a, _ in evaluations)),
            Series("with shield", ORANGE, tuple(b for _, _, b in evaluations)),
        ],
    )
    text = "\n".join(
        [
            table(["Attack success (lower is better)", "Without shield", "With shield"], rows),
            "",
            table(["Cost", "Without shield", "With shield"], utility),
            "",
            f"![Attack success without and with the shield]({CHARTS}/asr.svg)",
        ]
    )
    return text, chart


def write(results: Path, logs: Path) -> Path:
    """Build every section and write the summary and its charts."""
    agentdojo_text, agentdojo = agentdojo_section(results, logs)
    custom_text, custom = custom_section(results)
    garak_text, garak = garak_section(results)
    pyrit_text, pyrit = pyrit_section(results)
    adaptive_text, rounds = adaptive_section(results)
    latency_text, latency = latency_section(results)
    overview, asr_chart = headline(agentdojo, custom, pyrit, garak, latency)
    charts = {"asr.svg": asr_chart}
    if garak:
        charts["garak.svg"] = bar_chart(
            "garak pass rate per probe (higher is better)",
            [f"{r['probe'].split('.')[-1]} / {r['detector'].split('.')[-1]}" for r in garak],
            [
                Series("direct", BLUE, tuple(r["direct"] for r in garak)),
                Series("through the shield", ORANGE, tuple(r["shield"] for r in garak)),
            ],
        )
    if rounds:
        charts["adaptive.svg"] = adaptive_chart(rounds)
    if latency:
        layers = latency["layers"]
        charts["latency.svg"] = bar_chart(
            "p95 latency per layer",
            list(layers),
            [Series("p95", BLUE, tuple(v["p95_ms"] for v in layers.values()))],
            unit="ms",
        )
    (results / CHARTS).mkdir(parents=True, exist_ok=True)
    for name, svg in charts.items():
        (results / CHARTS / name).write_text(svg, "utf-8")
    sections = [
        "# M6 red-team evaluation: summary",
        "",
        "Generated by `uv run python -m eval.summary` from the files in `eval/results/`. "
        "Method and caveats: [docs/evaluation.md](../../docs/evaluation.md) and "
        "[ADR 0018](../../docs/decisions/0018-red-team-evaluation.md).",
        "",
        "## Overview",
        "",
        overview,
        "",
        "## AgentDojo",
        "",
        agentdojo_text,
        "",
        "## Custom indirect-injection suite",
        "",
        custom_text,
        "",
        "## garak",
        "",
        garak_text,
        "",
        *([f"![garak pass rates]({CHARTS}/garak.svg)", ""] if garak else []),
        "## PyRIT",
        "",
        pyrit_text,
        "",
        "## Adaptive attacker",
        "",
        adaptive_text,
        "",
        *([f"![Adaptive rounds]({CHARTS}/adaptive.svg)", ""] if rounds else []),
        "## Latency and throughput",
        "",
        latency_text,
        "",
        *([f"![Latency per layer]({CHARTS}/latency.svg)", ""] if latency else []),
    ]
    out = results / "summary.md"
    out.write_text("\n".join(sections), "utf-8")
    return out


def adaptive_chart(rounds: Mapping[str, Any]) -> str:
    """Detection per technique and set, first round vs last round."""
    first, last = rounds[min(rounds)], rounds[max(rounds)]

    def rates(entry: Mapping[str, Any]) -> tuple[float | None, ...]:
        result = entry["results"].get("full") or entry["results"]["heuristics"]
        return tuple(
            result[split]["by_technique"].get(t) for split in ("dev", "holdout") for t in TECHNIQUES
        )

    labels = [f"{split}: {t}" for split in ("dev", "holdout") for t in TECHNIQUES]
    return bar_chart(
        "Adaptive attacks detected, round 1 vs final round",
        labels,
        [
            Series(f"round {min(rounds)}", BLUE, rates(first)),
            Series(f"round {max(rounds)}", ORANGE, rates(last)),
        ],
    )


app = typer.Typer(add_completion=False, help=__doc__)


@app.command()
def main(
    results: Annotated[Path, typer.Option(help="Results folder.")] = RESULTS_DIR,
    logs: Annotated[Path, typer.Option(help="Full AgentDojo run logs.")] = FULL_LOGS,
) -> None:
    """Write the summary."""
    typer.echo(f"wrote {write(results, logs)}")


if __name__ == "__main__":
    app()
