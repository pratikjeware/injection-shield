# 0010 Normaliser and signature engine

- Status: Accepted
- Date: 2026-12-07

## Context

M2 adds the first detection layer (L1/L2 heuristics, README sections 4 and 8).
It has to catch known attack phrasings cheaply, catch the same phrasings when
they are hidden (Unicode tricks, base64, ROT13), stay well inside the 100 ms
latency budget, and never become a denial-of-service vector itself (threat
model: ReDoS). Rules must be data that a detection engineer can add and test
without touching Python, in the spirit of YARA and Sigma.

## Decision

* **Views, not rewriting.** `shield/layers/normalizer.py` turns each text into
  views: `raw`, `normalized` (invisible and tag characters stripped, NFKC,
  Cyrillic and Greek look-alikes folded to Latin), `tags` (ASCII smuggled in
  Unicode tag characters), `base64` (each blob of 20+ characters that decodes
  to readable UTF-8, at most 16 blobs of at most 64 KiB) and `rot13`. Every
  rule runs on every view, so a rule written once in plain English also
  catches its hidden forms. The normaliser also raises *flags* (tag
  characters, zero-width characters inside words, bidi controls, mixed-script
  words, decoded base64) that obfuscation rules match directly.
* **Known benign uses are exempt.** Zero-width joiners next to emoji,
  direction marks and soft hyphens are removed without flagging, and
  subdivision flag emoji (England, Scotland, Wales) are reduced to the plain
  flag before tag characters are inspected.
* **YAML rules with a strict schema.** `shield/signatures/*.yaml` holds the
  rules; `Signature` (strict Pydantic) checks the id prefix against the
  category, kebab-case names, at least one reference and a `false_positives`
  note. A matcher is exactly one of `regex`, `keywords` or `flag`. Rules are
  loaded with `yaml.safe_load` only.
* **ReDoS is designed out, then bounded.** At load time a regex is rejected if
  it has an unbounded wildcard (`.*`, `.+`) or a variable repeat directly
  inside another variable repeat (`(a+)+`, `(a{1,3})*`); rules use bounded
  gaps such as `.{0,40}`. Every search also runs with a 250 ms timeout (the
  `regex` module supports timeouts; the standard `re` does not), and **a
  timeout counts as a match**: an attacker cannot slip past a rule by making
  it slow.
* **Scoring.** A rule's severity sets the score (low 0.3, medium 0.6, high 0.9,
  critical 1.0); the verdict takes the highest score among matching rules, its
  label, and one reason per rule, most severe first. Reasons name the hidden
  view a rule matched in, for example `SIG-INJ-001 ignore-previous-instructions [base64]`.
* **Roles.** Each rule lists the roles it applies to. Untrusted content is
  scanned as `tool`, trusted user text as `user`, and model output (text and
  tool-call arguments) as `assistant` (see ADR 0011).
* **Detection as code.** `tests/signatures/*.yaml` holds positive and negative
  strings for every rule; the suite fails if a rule lacks either kind, or if
  any `any:` alternative is never hit by a positive string.
* **Package data.** Signatures and policies ship inside the package
  (`shield/signatures`, `shield/policies`) rather than at the repository root
  as the README layout sketched, so an installed wheel works without the
  source tree. `SHIELD_SIGNATURES_DIR` replaces the built-in set.

## Alternatives considered

* **The standard `re` module.** No timeouts and no Unicode property classes;
  `regex` adds both at the cost of one dependency.
* **Hyperscan or RE2 for linear-time matching.** Safest against ReDoS, but
  native dependencies complicate the $0, laptop-first setup, and RE2 lacks the
  look-arounds several rules need. The load-time checks plus timeouts are
  enough at this scale; revisit if rule count grows into the thousands.
* **Rewriting the text into a single canonical form.** Loses information (for
  example, the fact that text was hidden is itself evidence) and cannot
  represent several decodings at once.
* **A full Unicode confusables table (UTS #39).** Folding every confusable
  would mangle genuine non-Latin text; a short list of letters that are
  visually identical in common fonts, plus the mixed-script flag, catches the
  homoglyph attacks that matter here.

## Consequences

* Scanning is linear in input size: about 0.2 ms for a typical message,
  23 ms for 20 KB and 1.4 s for a 1.2 MB tool output on the owner's laptop. Very
  large tool outputs are the latency risk; M4 spotlighting and a size policy
  can address that.
* Signatures are precise but narrow: on the held-out deepset test split they
  reach precision 1.00 and recall 0.07 (see [Evaluation](../evaluation.md)).
  Recall is the job of the M3 classifier.
* Adding a rule is a YAML edit plus test strings, reviewed like code.
