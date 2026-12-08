"""Training pipeline for the M3 injection classifier.

Downloads public data and models (pinned, licence-checked, git-ignored),
builds a deduplicated dataset split by source, augments it with indirect and
obfuscated samples and hard negatives, fine-tunes a small transformer, and
exports it to quantised ONNX for the shield's CPU inference. Nothing here is
imported by the ``shield`` package at runtime.
"""
