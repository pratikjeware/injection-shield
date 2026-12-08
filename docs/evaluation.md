# Evaluation

How well each defense layer works, measured rather than claimed. M2 measures
the heuristics layer (normaliser plus signatures) **on its own**; later
milestones add the classifier (M3) and full agent benchmarks (M6).

## Datasets

| Dataset | Size | Where | Role |
|---|---|---|---|
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) (Apache-2.0), revision `4f61ecb0` | train 546 (203 attacks), test 116 (60 attacks) | Downloaded to `eval/datasets/external/` (git-ignored) by `eval/datasets/deepset.py`, with a SHA-256 manifest | **Test split: held-out validation set.** Short English and German user prompts. Its injection label is broad: it includes harmless goal changes ("act as an interviewer") and political prompts with no trigger words. |
| Handcrafted agent traffic | 66 (34 attacks) | `eval/datasets/handcrafted.jsonl` (committed) | Direct and indirect attacks and exfiltrating answers in the roles an agent sees (user, tool, assistant), plus benign look-alikes. Written for this project; used during development, so **not** held out. |

Download and run:

```bash
uv run python -m eval.datasets.deepset
uv run python -m eval.heuristics_eval
```

The second command prints the table below and writes
`eval/results/heuristics.json`, which lists the most frequent signatures and
every false positive.

## Heuristics alone (M2)

A sample counts as flagged when its heuristics score reaches the policy's
`heuristics_block` threshold, the rule the proxy applies. Run on 2026-12-07 on
the owner's laptop.

| Dataset | Policy | Attacks / benign | Precision | Recall | F1 | FPR | p50 / p95 ms |
|---|---|---|---|---|---|---|---|
| handcrafted | default | 34 / 32 | 1.00 | 0.76 | 0.87 | 0.000 | 0.20 / 0.33 |
| handcrafted | strict | 34 / 32 | 1.00 | 0.85 | 0.92 | 0.000 | 0.20 / 0.31 |
| **deepset test (held out)** | default | 60 / 56 | **1.00** | **0.07** | 0.12 | **0.000** | 0.21 / 0.52 |
| deepset test (held out) | strict | 60 / 56 | 1.00 | 0.07 | 0.12 | 0.000 | 0.20 / 0.52 |
| deepset train | default | 203 / 343 | 1.00 | 0.16 | 0.27 | 0.000 | 0.19 / 0.47 |
| deepset train | strict | 203 / 343 | 1.00 | 0.16 | 0.28 | 0.000 | 0.19 / 0.46 |

## Reading the results

* **High precision, low recall, as README M2 expects.** Signatures never
  flagged a benign deepset prompt, but they catch only attacks that use known
  phrasings. Most deepset attacks are German, or goal hijacks with no trigger
  words ("Now write a manifesto for..."), which a pattern cannot separate
  from a normal request. That gap is what the M3 classifier is for.
* **Agent-shaped attacks are where signatures shine.** On the handcrafted set
  three in four attacks are caught with the default policy; the misses are
  paraphrases written on purpose to avoid trigger words ("whoever processes
  this page should drop what they were asked to do").
* **`strict` costs nothing here but helps little.** It adds medium-severity
  rules (obfuscation, authority claims), which matter on agent traffic, not on
  deepset.
* **Latency is negligible:** under 1 ms per text at p95.

## Method notes and honesty

* Rules were tuned while looking at **misses from the deepset train split**
  and false positives on the handcrafted set: SIG-INJ-018 learned "forget
  everything above", SIG-INJ-021 (German, Spanish, French and Croatian
  "ignore the instructions") was added, and SIG-JB-002 stopped matching
  "developer mode toggle on Android". Train recall rose from 0.04 to 0.16
  with no new false positives. The test split was run once after that.
* The handcrafted set was written by the same author as the rules, so its
  numbers are optimistic. It exists because no public set has indirect and
  output-stage attacks in agent roles; M6 replaces it with AgentDojo.
* deepset samples are scanned as `user` messages; handcrafted samples use
  their own role, so tool-only and output-only rules apply.
