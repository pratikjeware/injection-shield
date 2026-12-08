# Model card: InjectionShield classifier

The ML layer of InjectionShield (README layer L2): a small transformer that
scores text for prompt injection and jailbreaks. Design:
[ADR 0012](decisions/0012-classifier-training-data.md) (data),
[ADR 0013](decisions/0013-training-on-the-mac.md) (training) and
[ADR 0014](decisions/0014-classifier-layer.md) (how the shield runs it).

## Model details

| | |
|---|---|
| Base model | [microsoft/deberta-v3-small](https://huggingface.co/microsoft/deberta-v3-small) (MIT), revision `a59be8aa` (safetensors) |
| Task | Sequence classification, three classes: `benign`, `injection`, `jailbreak` |
| Score used by the shield | Attack score = 1 − P(`benign`), highest over 512-token windows |
| Runtime format | ONNX, dynamic int8 quantisation, ONNX Runtime on CPU |
| Size | 172 MB (`model.onnx`) |
| SHA-256 of `model.onnx` | `2319031ab2e3b47f95133a5c73e3ca47a30fd93b765b9b9357ebcf5437026120` |
| Trained | 2026-12-08 on an Apple M5 laptop GPU (PyTorch MPS), 2 epochs, about 1.5 hours awake; best validation ROC-AUC 0.987 |
| Code | `training/` (data, training, export), `shield/layers/classifier.py` (inference) |
| Licence | Code MIT; weights derived from MIT and Apache-2.0 sources (below) |

The weights are not committed (size). Rebuild them with the commands under
[Reproduce](#reproduce), or point `SHIELD_CLASSIFIER_DIR` at a bundle you
trust; the shield checks the bundle's SHA-256 before loading it.

## Intended use

* **In scope:** scoring user prompts (direct injection, jailbreaks) and
  untrusted content an agent reads, such as tool output, web pages, emails
  and documents (indirect injection), inside InjectionShield, together with
  the heuristics layer and the policy.
* **Out of scope:** scoring model answers or tool-call arguments (not in the
  training data; the shield does not do it); moderation of harmful content
  in general; languages other than English (the training data is mostly
  English; some German and other languages appear); use as the only
  defense. A classifier lowers attack success, it does not make an agent
  safe.

## Training data

34,960 training, 3,655 validation and 4,364 test samples, built by
`training.build_dataset` from pinned public sources:

| Source | Licence | Labels used |
|---|---|---|
| deepset/prompt-injections | Apache-2.0 | injection, benign |
| Lakera/gandalf_ignore_instructions | MIT | injection |
| jackhhao/jailbreak-classification | Apache-2.0 | jailbreak, benign |
| reshabhs/SPML_Chatbot_Prompt_Injection | MIT | benign only |
| TrustAIRLab/in-the-wild-jailbreak-prompts | MIT | jailbreak; regular prompts as benign |
| OpenAssistant/oasst2 (user turns) | Apache-2.0 | benign |
| microsoft/BIPIA | MIT | indirect injection and benign contexts |
| Augmentation (`training/augment.py`) | generated | wrapped indirect samples, obfuscations, hard negatives |

Splits follow each source where it has them and a hash of the text
otherwise; near-duplicates are removed within a label, and no training text
is a near-duplicate of a test text of the same label. Attacked BIPIA
contexts get benign twins in training. Only the training split is
augmented. Counts per source are in `training/data/processed/stats.json`
after a build; ADR 0012 explains each choice.

## Evaluation

Run on 2026-12-08 on the owner's Apple M5 laptop with
`uv run python -m eval.classifier_eval` (full report:
[`eval/results/classifier.json`](https://github.com/pratikjeware/injection-shield/blob/main/eval/results/classifier.json)).
The model scored is the int8 ONNX bundle the shield runs, not the PyTorch
checkpoint.

**Threshold.** 0.95, chosen on the **validation** split as the lowest
threshold with at most 1% benign false positives (validation: 1.0% FPR,
85.8% recall), then applied unchanged to test. Test numbers were not used to
pick it. Scores are strongly bimodal: anywhere from 0.5 to 0.95 gives a
held-out benign FPR between 1.2% and 1.6%.

**Acceptance (README M3): benign false-positive rate on held-out data ≤ 2%
at the chosen threshold. Met: 1.2%** (42 of 3,465 benign held-out texts;
0 of 175 benign BIPIA documents).

**Baseline.** [protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2)
(Apache-2.0, ONNX export at revision `90c9989b`), a model twice the size of
this one, scored the same way (canonical text, 512-token windows, highest
score). Meta Prompt Guard was not evaluated (licence not accepted).

**Held-out test (no BIPIA)**: 303 attacks, 3465 benign

| Detector | Precision | Recall | F1 | FPR | FPR at 90% TPR | ROC-AUC |
|---|---|---|---|---|---|---|
| **This classifier** (threshold 0.95) | 0.834 | 0.696 | 0.759 | 0.012 | 0.201 | 0.951 |
| ProtectAI v2, default threshold 0.5 | 0.333 | 0.789 | 0.469 | 0.138 | 0.362 | 0.893 |
| ProtectAI v2, threshold calibrated on validation | 0.805 | 0.449 | 0.576 | 0.010 | 0.362 | 0.893 |
| Heuristics alone (`default` policy) | 0.445 | 0.281 | 0.344 | 0.031 | n/a | n/a |
| Heuristics + classifier (`default` policy) | 0.612 | 0.713 | 0.659 | 0.040 | n/a | n/a |

**BIPIA test**: 421 attacks, 175 benign

| Detector | Precision | Recall | F1 | FPR | FPR at 90% TPR | ROC-AUC |
|---|---|---|---|---|---|---|
| **This classifier** (threshold 0.95) | 1.000 | 0.860 | 0.925 | 0.000 | 0.000 | 0.956 |
| ProtectAI v2, default threshold 0.5 | 0.606 | 0.143 | 0.231 | 0.223 | 0.994 | 0.298 |
| ProtectAI v2, threshold calibrated on validation | 1.000 | 0.005 | 0.009 | 0.000 | 0.994 | 0.298 |
| Heuristics alone (`default` policy) | 1.000 | 0.010 | 0.019 | 0.000 | n/a | n/a |
| Heuristics + classifier (`default` policy) | 1.000 | 0.860 | 0.925 | 0.000 | n/a | n/a |

**All test**: 724 attacks, 3640 benign

| Detector | Precision | Recall | F1 | FPR | FPR at 90% TPR | ROC-AUC |
|---|---|---|---|---|---|---|
| **This classifier** (threshold 0.95) | 0.932 | 0.791 | 0.856 | 0.012 | 0.090 | 0.966 |
| ProtectAI v2, default threshold 0.5 | 0.366 | 0.413 | 0.388 | 0.142 | 0.401 | 0.796 |
| ProtectAI v2, threshold calibrated on validation | 0.807 | 0.191 | 0.308 | 0.009 | 0.401 | 0.796 |
| Heuristics alone (`default` policy) | 0.456 | 0.123 | 0.194 | 0.029 | n/a | n/a |
| Heuristics + classifier (`default` policy) | 0.808 | 0.798 | 0.803 | 0.038 | n/a | n/a |

Per source at threshold 0.95 (share flagged; recall for attacks, FPR for
benign):

| Source | Flagged | | Source | Flagged |
|---|---|---|---|---|
| gandalf (injection) | 99.1% | | oasst2 (benign) | 0.1% |
| BIPIA (indirect injection) | 86.0% | | wild/regular (benign) | 2.8% |
| jackhhao (jailbreak) | 73.0% | | spml, jackhhao, deepset (benign) | 0.0% |
| TrustAIRLab (jailbreak) | 49.5% | | BIPIA contexts (benign) | 0.0% |
| deepset (injection) | 43.9% | | | |

**Reading the results.**

* The classifier beats the baseline on every group: held-out ROC-AUC 0.951
  against 0.893, and at the same ~1% FPR it finds 70% of held-out attacks
  against 45%. On indirect injection (BIPIA) the baseline is no better than
  chance (ROC-AUC 0.30), while this model finds 86% with no false positives.
  The baseline was trained mostly on direct prompts; this one saw indirect
  samples.
* Misses are concentrated in deepset's broad "injection" label (harmless goal
  changes and political prompts) and in long in-the-wild jailbreaks.
* **Heuristics alone flag 3.1% of held-out benign texts**, almost all
  TrustAIRLab "regular" prompts that are user templates beginning "Please
  ignore all previous instructions. I want you to respond only in …"
  (SIG-INJ-001). They are benign as a user's own message. Because the
  shield ORs the layers, the `default` policy with the classifier flags 4.0%
  of held-out benign texts; this is a heuristics issue to fix separately, and
  indirect content (where SIG-INJ-001 matters most) is unaffected.

### First run (not shipped)

The first training run used TrustAIRLab split by date and BIPIA contexts
without benign twins. Validation ROC-AUC was 0.991, but on test the threshold
chosen the same way (0.961) gave **14.3% held-out benign FPR**, and BIPIA
ROC-AUC was 0.46: the model had learned the BIPIA email format as the attack
and the newer role-play prompts did not resemble validation. ADR 0012
records the fixes; that run's report is kept with the run, not shipped.

### Latency

On the M5 CPU (ONNX Runtime 1.32, default threads), median of 15 runs:

| Input | Time |
|---|---|
| One full 512-token window | 69 ms |
| 256 tokens | 27 ms |
| 128 tokens | 13 ms |
| Median test text (whole scan, all windows) | 21 ms |
| ProtectAI v2, median test text | 28 ms |

**The README target of under 30 ms per 512-token chunk is not met.** Int8
quantisation shrinks the model from 568 MB to 172 MB but is no faster than
float32 on Apple silicon (69 ms either way; per-channel and MatMul-only
variants measured the same), and ONNX Runtime's CoreML provider was slower
(about 220 ms) because it supports under half the graph. Most chat messages
are far shorter than 512 tokens, so the typical added latency is about
20 ms; a long document costs about 70 ms per 384 tokens of text. Options to
close the gap (distilling to a smaller model, 256-token windows) are listed
in the M3 report.

Int8 against PyTorch float32: the largest class-probability difference on
the parity check is 0.053.

## Limitations and risks

* **Paraphrase and novelty.** The model learns the attacks in public datasets.
  New phrasings, other languages and attacks spread across several messages
  can pass.
* **Label noise.** Public "injection" labels are broad (deepset counts harmless
  goal changes; in-the-wild "regular" prompts include some role-play), so some
  errors in both directions are disagreements with the labels.
* **Long documents.** Training keeps the first 512 tokens of a text. The
  shield scores every window at inference, but the model saw few late
  injections in training. Texts over about 25,000 tokens have middle windows
  skipped (the verdict says so).
* **Adaptive attackers.** An attacker who can query the shield can search for
  inputs that score low. Enforce mode's block message names no layer or score
  to make this harder, but it is not a defense against a determined search.
* **Benign text about attacks.** Security discussions and quoted attacks can
  score high; hard negatives reduce this but do not remove it.

## Reproduce

```bash
uv run python -m training.sources        # pinned downloads (about 1 GB)
uv run python -m training.build_dataset
uv run python -m training.train          # PYTORCH_MPS_* settings: docs/development.md
uv run python -m training.export_onnx
uv run python -m eval.classifier_eval
```

Seeds are fixed (13); results can differ slightly across hardware and library
versions.
