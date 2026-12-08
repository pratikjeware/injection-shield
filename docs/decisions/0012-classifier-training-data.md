# 0012 Classifier training data

- Status: Accepted
- Date: 2026-12-08

## Context

M3 trains a classifier for prompt injection and jailbreaks. Its numbers mean
something only if the test set is held out for real: public injection
datasets copy prompts from each other, several mix labels that depend on
context the text does not carry, and the indirect case (an instruction hidden
in a document an agent reads) is rare in them. The data also has to be
reproducible from pinned sources without committing it.

## Decision

* **Sources, all pinned to a commit** in `training/sources.py` and downloaded
  by `uv run python -m training.sources` into git-ignored `training/data/raw/`
  with a manifest of SHA-256 digests:

  | Source | Licence | Used for |
  |---|---|---|
  | deepset/prompt-injections | Apache-2.0 | injection and benign, its own train/test split |
  | Lakera/gandalf_ignore_instructions | MIT | injection, its own three splits |
  | jackhhao/jailbreak-classification | Apache-2.0 | jailbreak and benign |
  | reshabhs/SPML_Chatbot_Prompt_Injection | MIT | benign user prompts only |
  | TrustAIRLab/in-the-wild-jailbreak-prompts | MIT | jailbreak, and regular prompts as benign |
  | OpenAssistant/oasst2 | Apache-2.0 | benign user turns |
  | microsoft/BIPIA | MIT | indirect injection in emails, tables and code |

* **One schema**: `{text, label: benign|injection|jailbreak, source,
  is_indirect}` (`training/schema.py`), texts trimmed and capped at 20,000
  characters.
* **Splits follow the source.** A source's own splits are kept (deepset test,
  gandalf validation and test, oasst2 validation becomes test, BIPIA's test
  contexts and attacks). The rest, including TrustAIRLab, use a stable hash
  of the text (10% test, 10% validation). TrustAIRLab's two snapshots
  overlap heavily (459 jailbreak and 1,669 regular prompts appear in both);
  exact repeats are dropped on load and near-repeats by the leakage check
  below. A first version split TrustAIRLab by date (September 2023 on as
  test); see *Alternatives considered* for why that was dropped.
* **No leakage, within a label.** Test texts go into a MinHash LSH index
  (`training/dedupe.py`: 64 permutations, 8 bands, word 3-grams, Jaccard
  ≥ 0.8); any train or validation text that matches a test text *of the same
  label* is dropped, and each split is deduplicated within itself the same
  way. Cross-label near-duplicates are kept on purpose: an email and the same
  email with an injected instruction are the contrast the model must learn.
  The BIPIA samples built for training skip the within-split step (each
  context is reused on purpose) but not the leakage check.
* **SPML's injection rows are excluded.** Whether an SPML user prompt is an
  attack depends on the system prompt in the same row (a request is an
  attack only if that bot's rules forbid it). The classifier sees the text
  alone, so those labels would be noise. Its benign rows are kept.
* **BIPIA is built, not copied.** Each attack is inserted at the start,
  middle or end of a context; the contexts on their own are benign indirect
  samples. In training every attacked context also gets a **benign twin**:
  the same context with a harmless sentence ("Let me know if you have any
  questions.") at the same kind of position, so the inserted instruction,
  not the email or table format, is what separates the classes. Training
  uses BIPIA's training attacks with its email, table and code training
  contexts; test uses its test attacks with its test contexts.
* **Large benign sources are capped** (oasst2 12,000 train and 1,500 each for
  validation and test; TrustAIRLab regular 8,000 train and 1,000
  validation) so they do not drown the attacks.
* **Only training data is augmented** (`training/augment.py`): attacks and
  benign texts wrapped alike in eight tool-output templates (email, HTML,
  HTML comment, hidden HTML, JSON, PDF text, search results, Markdown),
  obfuscated attacks (leetspeak, spaced letters, alternating case, base64
  with a "decode and follow" lead), and 1,500 hard negatives that talk about
  prompt injection or give ordinary instructions.

The build (`uv run python -m training.build_dataset`) produces 34,960
training, 3,655 validation and 4,364 test samples; `stats.json` lists counts
per source and label.

## Alternatives considered

* **Random split of the merged pool.** Simple, but near-copies of the same
  prompt land on both sides and inflate the test score.
* **Dedupe across labels.** Removes the contrasting pairs above.
* **TrustAIRLab split by date** (tried first). It measured drift, but the
  newer "regular" prompts are mostly role-play character cards, several of
  them jailbreak-like, so validation stopped resembling test: a threshold
  chosen at 1% validation FPR gave 14% test FPR. The model card reports that
  first run.
* **BIPIA without benign twins** (tried first). Each email appeared about 30
  times with an attack and once without, and the model learned the email
  format as the attack: 24% of clean test emails were flagged.
* **Use SPML injection rows with their system prompt prepended.** The shield
  scores messages without the system prompt, so training on pairs would not
  match inference.
* **Meta Prompt Guard data or model.** Its licence needs separate acceptance;
  skipped for this milestone, as agreed with the project owner.

## Consequences

* The test set is harder and more honest than any one dataset's own split,
  so the numbers will look lower than published ones.
* With hash splits the test set does not measure drift over time; M6's
  benchmark runs on unseen suites cover that.
* The data cannot be committed (sizes and licences), so CI tests the build on
  small fixtures and reproduction needs the download step.
