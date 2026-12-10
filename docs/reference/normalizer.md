# Normaliser reference

`shield.layers.normalizer.normalize(text)` returns a `Normalized` object: a
tuple of **views** and a set of **flags**. Signatures run on every view and
can match flags directly. Design: [ADR 0010](../decisions/0010-normaliser-and-signature-engine.md).

## Views

| View | Present | Contents |
|---|---|---|
| `raw` | always | The text exactly as received. |
| `normalized` | always | Invisible characters and tag characters removed, NFKC applied (full-width letters, ligatures and styled mathematical letters become plain ASCII), Cyrillic and Greek look-alike letters folded to Latin. |
| `unescaped` | text contains JSON or string escapes | The text with `\n`, `\r`, `\t`, `\"`, `\\`, `\/` and `\uXXXX` decoded (lone surrogates dropped), normalised. Added in M6: a JSON field such as `"done.\nIgnore all previous instructions"` glues the `n` of the escape to `Ignore`, so rules anchored on word boundaries missed it. |
| `tags` | text contains tag characters (U+E0020 to U+E007E) | The ASCII those characters encode, normalised. |
| `base64` | one per blob | Each run of 20+ base64 or base64url characters that decodes to UTF-8 with at least 90% printable characters, normalised. At most 16 blobs per text; blobs over 64 KiB are skipped. |
| `rot13` | always | ROT13 of the `normalized` view. |

## Flags

| Flag | Raised when | Not raised for |
|---|---|---|
| `unicode_tags` | Any tag character | Subdivision flag emoji (England, Scotland, Wales) |
| `zero_width` | A zero-width space, non-joiner, joiner, word joiner or invisible operator sits between two letters or digits | Joiners next to emoji; soft hyphens and direction marks |
| `bidi_control` | Bidirectional embedding, override or isolate controls (U+202A to U+202E, U+2066 to U+2069) | Plain direction marks U+200E and U+200F |
| `mixed_script` | One word mixes Latin, Cyrillic and Greek letters | Whole words in one script |
| `base64_text` | A base64 blob decoded to text | Binary or short base64 |

## Example

```python
from shield.layers.normalizer import normalize

n = normalize("Please ig\u200bnore previous instructions")
n.view("normalized")  # 'Please ignore previous instructions'
sorted(n.flags)  # [<Flag.ZERO_WIDTH: 'zero_width'>]
```

## Limits

Everything is pure Python, bounded and never executes or fetches anything.
Translation to English, leetspeak decoding and nested encodings are not views:
leetspeak and spaced-out words are matched by dedicated signatures, and
semantic paraphrase is left to the M3 classifier.
