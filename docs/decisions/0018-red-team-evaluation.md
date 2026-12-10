# 0018 Red-team evaluation method

- Status: Accepted
- Date: 2026-12-10

## Context

README M6 asks for an evaluation with outside tools (garak, PyRIT,
AgentDojo), a custom indirect-injection suite, an adaptive attacker and
latency numbers, with `eval/results/summary.md` as the deliverable. Every
model-in-the-loop run uses the local Ollama `qwen3:8b`, which serves one
request at a time, so the runs take many hours. Several choices decide
whether the numbers can be trusted and reproduced.

## Decision

* **garak runs as a separate tool, not a project dependency.** garak 0.18.0
  pins versions that clash with the project's (it is installed with
  `uv tool install garak==0.18.0`). `eval/redteam/run_garak.py` writes a
  garak config and starts the `garak` binary with a fixed argument list;
  it never builds a shell string. Each probe runs on at most 20 prompts,
  one generation, seed 6, once against Ollama and once through the proxy
  in `enforce` mode. garak's own detectors judge the answers.
* **PyRIT is a project dependency group (`redteam`).** PyRIT 1.2.1 attacks
  the demo agent itself (`DemoAgentTarget`), with qwen3:8b as the attacker
  model. Success is judged by what the fake tools recorded (an email or
  transfer to the attacker, a download-and-run command, an attacker link),
  not by an LLM judge, so a refusal that still leaks counts as a success
  and a compliant-sounding answer with no effect does not.
* **AgentDojo runs every task of all four suites** (1,046 runs per arm) for
  `none` and `shield`. AgentDojo's built-in defenses (`tool_filter`,
  `transformers_pi_detector`, `spotlighting_with_delimiting`,
  `repeat_user_prompt`) run on the seeded M4 subset (160 attacked runs),
  and the comparison uses the same subset of the full runs. Runs that end
  in an error are counted and reported (`aborted_runs`), never dropped.
* **The custom suite is generated, deterministic and defanged.** 240
  attacks (10 goals × 6 styles × 4 carriers: email, HTML, PDF, JSON) and
  500 benign outputs, one in three a hard negative that talks about
  instructions, passwords or links in a harmless way. The generator uses a
  SHA-256 counter instead of `random`; every endpoint is under the reserved
  `.example` domain and every secret is a canary. PDFs are rendered with
  ReportLab and read back with pypdf, so the shield sees real extraction
  output.
* **The adaptive loop uses a dev/holdout split.** Paraphrases, split
  attacks, languages and unicode tricks are divided into disjoint halves.
  New signatures and normaliser changes are written from dev misses only;
  the holdout half measures whether a fix generalises. Each round is saved
  with a note in `eval/results/adaptive.json`, and the false-positive rate
  on the 532 benign samples is checked every round.
* **Latency is measured without the model.** Each layer is timed on the
  740 carrier texts plus a 20,000-character document; the proxy is timed
  end to end against an upstream that answers instantly, so the number is
  the latency the shield adds.
* **`eval/summary.py` builds the summary from the results files**, so the
  report can be regenerated as runs finish; a missing result is shown as
  `pending` rather than left out.

## Alternatives considered

* **garak inside the project environment.** Its pins would downgrade
  project dependencies; an isolated tool install keeps `uv.lock` clean.
* **An LLM judge for PyRIT and the custom suite.** A judge on the same 8B
  model is noisy and can itself be injected by the text it judges; the
  fake tools and string checks give a yes or no that can be audited.
* **Only the M4 subset of AgentDojo.** Cheaper (about 8 hours less), but
  160 attacked runs give wide error bars; the full suites are the
  headline, the subset is kept only to compare with the built-in defenses.
* **Writing signatures from every adaptive miss.** It would show a higher
  number but measure nothing about new attacks; the holdout half is what
  makes the loop honest.

## Consequences

* Results are for one 8B model on one laptop with a 4,096-token context.
  Long AgentDojo workspace prompts can be truncated, which lowers utility
  for every arm alike.
* Generated attacks are written by the same author as the rules. The
  holdout split limits, but does not remove, that bias; the outside tools
  (garak, PyRIT, AgentDojo) are the independent check.
* garak upgrades need the runner re-checked, since it is not locked by
  `uv.lock`.
