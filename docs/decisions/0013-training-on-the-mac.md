# 0013 Training the classifier locally

- Status: Accepted
- Date: 2026-12-08

## Context

The README planned to train on a free Colab or Kaggle GPU. The project owner
chose to train on their Mac instead (Apple M5, 16 GB unified memory), which
keeps data and model on one machine and makes the run a plain script in the
repository rather than a notebook. The base model also had to load without
executing code.

## Decision

* **A script, not a notebook**: `uv run python -m training.train` fine-tunes
  on the Apple GPU (PyTorch MPS), falling back to CUDA or CPU. Dependencies
  are the `training` dependency group; CI installs CPU-only PyTorch on Linux.
* **Base model: DeBERTa-v3-small** (`microsoft/deberta-v3-small`), pinned to
  the revision that ships `model.safetensors`; the main branch only has a
  pickle checkpoint, and the threat model allows only safetensors and ONNX.
  ModernBERT was the alternative; DeBERTa-v3 is what the ProtectAI baseline
  uses, so the comparison isolates data and training rather than
  architecture, and its small variant fits the latency target.
* **Three classes** (benign, injection, jailbreak) and an *attack score* of
  one minus the benign probability, so the policy needs one threshold while
  the log still says which kind of attack it was.
* **Training**: 2 epochs, AdamW, learning rate 3e-5 with 6% warm-up and
  linear decay, weight decay 0.01, gradient clipping at 1.0, weighted
  cross-entropy with square-root inverse-frequency class weights. Batches are
  length-bucketed with at most 2,048 padded tokens, and gradient
  checkpointing is on: 512-token batches otherwise need over 6 GB of GPU
  memory and pushed the machine into swap. The model is loaded in float32
  explicitly because the checkpoint is stored in float16, which made the
  loss diverge to NaN.
* **Long texts keep their head** in training (512 tokens). At inference the
  shield scores every 512-token window (ADR 0014), so an instruction late
  in a document is still seen.
* **Same normalisation as the shield**: every text goes through
  `shield.layers.classifier.classifier_text` (the normaliser's canonical
  view) in training and at inference.
* **The best epoch by validation ROC-AUC** is saved as safetensors in
  `models/classifier/torch`, with its hyperparameters and history.
* **Typed helpers instead of untyped libraries**: MinHash and the metrics
  (ROC-AUC, thresholds at a fixed FPR or TPR) are a few dozen lines of numpy
  each in `training/`, because `datasketch` and scikit-learn ship no type
  information and the gate runs `mypy --strict`.

## Alternatives considered

* **Colab or Kaggle notebook.** Free GPUs, but a notebook is hard to test and
  review, and the data would have to be uploaded.
* **ModernBERT-base.** Longer context (8,192 tokens) but about three times the
  parameters of DeBERTa-v3-small, so slower on CPU at inference.
* **Hugging Face `Trainer`.** Less code, but pulls in `accelerate` and hides
  the batching and memory choices above.

## Consequences

* Training takes about 1.5 hours on the M5 and is reproducible from the
  pinned data and seed, but results can differ slightly across hardware.
* Anyone without an Apple GPU or CUDA can still run it on CPU, slowly.
