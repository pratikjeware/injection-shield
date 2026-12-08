# 0014 Classifier layer

- Status: Accepted
- Date: 2026-12-08

## Context

The heuristics layer has high precision and low recall on held-out data
(ADR 0010, M2 report): paraphrased attacks pass. The trained classifier
(ADR 0012, ADR 0013) must run inside the proxy on a laptop CPU, within the
latency budget, without loading anything that can execute code, and join
the policy and aggregator from M2.

## Decision

* **A bundle directory**, selected with `SHIELD_CLASSIFIER_DIR`, holds
  `model.onnx` (dynamic int8 quantisation of the fine-tuned model),
  `tokenizer.json` and `classifier.json` (labels, window size, special-token
  ids, SHA-256 of the model). `training.export_onnx` writes it. On load the
  shield checks every file is present, validates `classifier.json` strictly,
  and refuses a model whose hash does not match; start-up then fails with exit
  code 2 rather than running a half-configured shield.
* **Runtime dependencies are `onnxruntime`, `tokenizers` and `numpy`** only;
  PyTorch and Transformers stay in the training group. onnxruntime ships no
  type information, so the repository carries minimal stubs in
  `stubs/onnxruntime` for the two calls it uses.
* **Sliding windows, max score.** Text is normalised, tokenised without
  truncation, and cut into windows of 512 tokens (510 plus the two special
  tokens) every 384 tokens, the last window ending at the end of the text.
  The verdict score is the highest attack score of any window, so one
  instruction in a long document is not averaged away. At most 64 windows
  (about 25,000 tokens) are scored; longer texts keep the first and last 32
  and the verdict's reason says how many were skipped. Windows run in
  batches of 8.
* **Verdict**: layer `classifier`, score = attack score, label = the likelier
  attack class (injection or jailbreak) when the score is at least 0.5,
  otherwise `benign`. The reason gives the class, score and window.
* **Policy**: a new optional threshold `classifier_block` (0.5 to 1.0). When
  it is absent the classifier's verdicts are logged but never act, so
  existing custom policies keep their behaviour. The built-in policies set it
  from the evaluation (see the model card).
* **Aggregation is an OR of layers**: the context's action is taken when any
  non-benign verdict reaches its own layer's threshold. Every verdict is
  logged.
* **Direct and indirect content only.** The classifier was trained on prompts
  and documents, not model answers or tool-call arguments, so output is
  judged by heuristics alone until the output guard (M6).

## Alternatives considered

* **Average or vote across windows.** Dilutes a short instruction in a long
  page, which is exactly the indirect-injection case.
* **Run PyTorch in the proxy.** Several hundred MB of extra dependencies and
  slower on CPU than int8 ONNX Runtime.
* **Weighted sum of layer scores.** Needs calibration across layers that
  measure different things; the OR keeps each threshold interpretable and
  is revisited when the LLM judge arrives (M4/M5).
* **Make the classifier mandatory.** The model is not committed (size), so a
  fresh checkout must still run; heuristics-only remains the default.

## Consequences

* With a bundle configured, each scanned message costs one or more model
  windows (see the model card for latency).
* A retrained model is a new bundle with a new hash; the policy threshold
  should be re-chosen from its evaluation.
* Output scanning gains nothing from the classifier yet.
