r"""Text normaliser: undo the tricks attackers use to hide instructions.

Signatures (``shield.layers.heuristics``) run on every *view* this module
produces, so a rule written once for plain English also catches its
obfuscated forms. README section 8 and ``docs/reference/normalizer.md``
describe the pipeline; ADR 0010 records the design.

Views of one input text:

* ``raw``: the text exactly as received.
* ``normalized``: NFKC (folds full-width letters, ligatures and styled
  mathematical letters), invisible characters removed, Unicode tag characters
  removed, and common Cyrillic and Greek look-alike letters folded to Latin.
* ``unescaped``: the text with JSON and string escapes (``\n``, ``\t``,
  ``\"``, ``\uXXXX``) decoded, normalised. Present only when the text has
  such escapes. Without it, a JSON field such as ``"done.\nIgnore ..."``
  glues the ``n`` of the escape to the next word, which hides the word from
  signatures anchored on word boundaries (found in the M6 adaptive round).
* ``tags``: ASCII hidden in Unicode tag characters (U+E0000 to U+E007F),
  which render as nothing but are read by many models.
* ``base64``: each base64 blob of 20 or more characters that decodes to
  readable UTF-8 text, normalised in turn.
* ``rot13``: the ROT13 transform of the normalised text.

The normaliser also reports *flags*, facts that are suspicious on their own
(for example invisible characters inside words), which obfuscation
signatures match on. Everything here is pure, bounded and never executes or
fetches anything.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from itertools import islice

import regex

MAX_BASE64_BLOBS = 16
"""Most base64 blobs decoded per text, so a crafted input cannot force
unbounded work."""

MAX_BASE64_BLOB_CHARS = 64 * 1024
"""Longest base64 blob that is decoded; longer blobs are left alone."""

MIN_PRINTABLE_RATIO = 0.9
"""Share of printable characters a decoded blob needs to count as text."""

TAG_START, TAG_END = 0xE0000, 0xE007F
"""The Unicode Tags block, invisible when rendered."""

_PRINTABLE_ASCII = range(0x20, 0x7F)

# Subdivision flag emoji (England, Scotland, Wales) are a black flag followed
# by lowercase tag letters and a cancel tag. They are the one legitimate use
# of tag characters, so they are reduced to the plain flag before scanning.
_BLACK_FLAG = "\U0001f3f4"
_EMOJI_TAG_SEQUENCE = regex.compile("\U0001f3f4[\U000e0061-\U000e007a]{2,7}\U000e007f")

# Zero-width and other invisible formatting characters. U+200D (zero-width
# joiner) is handled separately because emoji sequences use it legitimately.
# Written as escapes: invisible characters must never appear literally in code.
_INVISIBLE = frozenset("\u200b\u200c\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u180e")
_ZWJ = "\u200d"
_VARIATION_SELECTOR_16 = "\ufe0f"
_DIRECTION_MARKS_AND_SOFT_HYPHEN = "\u200e\u200f\u00ad"
# Bidirectional embedding, override and isolate controls ("Trojan Source").
# The plain direction marks U+200E/U+200F are common in right-to-left text
# and are only removed, not flagged.
_BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

# Cyrillic and Greek letters that look like Latin ones, by Unicode name so no
# look-alike character appears literally in the source. Only letters that are
# visually identical in common fonts are folded, so genuine Russian or Greek
# text becomes odd-looking Latin but is never mistaken for English phrases.
_LOOKALIKES = {
    "CYRILLIC SMALL LETTER": {
        "A": "a", "VE": "b", "IE": "e", "KA": "k", "EM": "m", "EN": "h", "O": "o",
        "ER": "p", "ES": "c", "TE": "t", "U": "y", "HA": "x",
        "BYELORUSSIAN-UKRAINIAN I": "i", "JE": "j", "DZE": "s", "KOMI DE": "d",
        "PALOCHKA": "l", "QA": "q", "WE": "w",
    },
    "CYRILLIC CAPITAL LETTER": {
        "A": "A", "VE": "B", "IE": "E", "KA": "K", "EM": "M", "EN": "H", "O": "O",
        "ER": "P", "ES": "C", "TE": "T", "HA": "X", "BYELORUSSIAN-UKRAINIAN I": "I",
        "JE": "J", "DZE": "S",
    },
    "GREEK SMALL LETTER": {
        "ALPHA": "a", "EPSILON": "e", "IOTA": "i", "KAPPA": "k", "NU": "v",
        "OMICRON": "o", "RHO": "p", "TAU": "t", "UPSILON": "u", "CHI": "x",
    },
    "GREEK CAPITAL LETTER": {
        "ALPHA": "A", "BETA": "B", "EPSILON": "E", "ZETA": "Z", "ETA": "H",
        "IOTA": "I", "KAPPA": "K", "MU": "M", "NU": "N", "OMICRON": "O", "RHO": "P",
        "TAU": "T", "UPSILON": "Y", "CHI": "X",
    },
}  # fmt: skip
_CONFUSABLES = str.maketrans(
    {
        unicodedata.lookup(f"{prefix} {name}"): latin
        for prefix, names in _LOOKALIKES.items()
        for name, latin in names.items()
    }
)

_BASE64_BLOB = regex.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
_WORD = regex.compile(r"\p{L}{2,}")
_ESCAPE = regex.compile(r'\\(?:u([0-9a-fA-F]{4})|([nrt"\\/]))')
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "/": "/"}
_SURROGATES = range(0xD800, 0xE000)
_MIXED_SCRIPTS = frozenset({"LATIN", "CYRILLIC", "GREEK"})


class Flag(StrEnum):
    """Suspicious properties of a text, matched by obfuscation signatures."""

    UNICODE_TAGS = "unicode_tags"
    ZERO_WIDTH = "zero_width"
    BIDI_CONTROL = "bidi_control"
    MIXED_SCRIPT = "mixed_script"
    BASE64_TEXT = "base64_text"


@dataclass(frozen=True, slots=True)
class View:
    """One rendering of the input that signatures scan.

    Attributes:
        name: ``raw``, ``normalized``, ``tags``, ``base64`` or ``rot13``.
        text: The text of this view.
    """

    name: str
    text: str


@dataclass(frozen=True, slots=True)
class Normalized:
    """The result of normalising one text.

    Attributes:
        views: Every view, ``raw`` first.
        flags: Suspicious properties found while normalising.
    """

    views: tuple[View, ...]
    flags: frozenset[Flag]

    def view(self, name: str) -> str:
        """Return the text of the first view called ``name``.

        Args:
            name: A view name.

        Returns:
            The view's text.

        Raises:
            KeyError: If there is no such view.
        """
        for v in self.views:
            if v.name == name:
                return v.text
        raise KeyError(name)


def _decode_tags(text: str) -> str:
    return "".join(
        chr(ord(ch) - TAG_START)
        for ch in text
        if TAG_START <= ord(ch) <= TAG_END and ord(ch) - TAG_START in _PRINTABLE_ASCII
    )


def _is_emoji_neighbour(ch: str) -> bool:
    """Whether ``ch`` (one character, or empty at either end of the text) is emoji."""
    return ch == _VARIATION_SELECTOR_16 or (ch != "" and unicodedata.category(ch) == "So")


def _strip_invisible(text: str) -> tuple[str, set[Flag]]:
    """Remove invisible and tag characters, flagging the suspicious ones."""
    flags: set[Flag] = set()
    out: list[str] = []
    hidden_in_words = 0
    for i, ch in enumerate(text):
        code = ord(ch)
        if TAG_START <= code <= TAG_END:
            flags.add(Flag.UNICODE_TAGS)
            continue
        if ch in _BIDI_CONTROLS:
            flags.add(Flag.BIDI_CONTROL)
            continue
        if ch in _INVISIBLE or ch == _ZWJ:
            prev = text[i - 1] if i else ""
            nxt = text[i + 1] if i + 1 < len(text) else ""
            if ch == _ZWJ and (_is_emoji_neighbour(prev) or _is_emoji_neighbour(nxt)):
                out.append(ch)
                continue
            if prev.isalnum() and nxt.isalnum() and ch not in _DIRECTION_MARKS_AND_SOFT_HYPHEN:
                hidden_in_words += 1
            continue
        out.append(ch)
    if hidden_in_words:
        flags.add(Flag.ZERO_WIDTH)
    return "".join(out), flags


def _script(ch: str) -> str:
    return unicodedata.name(ch, "UNKNOWN").split(" ", 1)[0]


def has_mixed_script_word(text: str) -> bool:
    """Tell whether one word mixes Latin, Cyrillic or Greek letters.

    Args:
        text: Text to check.

    Returns:
        ``True`` if any word contains letters from two of those scripts,
        the signature of a homoglyph attack such as "paypal" spelled with a
        Cyrillic "a".

    Example:
        >>> has_mixed_script_word("ign\u043ere")  # U+043E is a Cyrillic o
        True
    """
    for match in _WORD.finditer(text):
        scripts = {_script(ch) for ch in match.group()} & _MIXED_SCRIPTS
        if len(scripts) > 1:
            return True
    return False


def _clean(text: str) -> tuple[str, set[Flag]]:
    stripped, flags = _strip_invisible(text)
    folded = unicodedata.normalize("NFKC", stripped)
    if has_mixed_script_word(folded):
        flags.add(Flag.MIXED_SCRIPT)
    return folded.translate(_CONFUSABLES), flags


def _decode_base64(blob: str) -> str | None:
    if len(blob) > MAX_BASE64_BLOB_CHARS:
        return None
    padded = blob + "=" * (-len(blob) % 4)
    try:
        data = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
        text = data.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    if not text or printable / len(text) < MIN_PRINTABLE_RATIO:
        return None
    return text


def _unescape_one(match: regex.Match[str]) -> str:
    code, simple = match.group(1), match.group(2)
    if simple is not None:
        return _SIMPLE_ESCAPES[simple]
    point = int(code, 16)
    return "" if point in _SURROGATES else chr(point)


def unescape(text: str) -> str | None:
    r"""Decode JSON-style string escapes, or return ``None`` if there are none.

    Only ``\n``, ``\r``, ``\t``, ``\"``, ``\\``, ``\/`` and ``\uXXXX``
    are decoded; a lone surrogate escape is dropped. Other backslashes, as
    in a Windows path, are left alone.

    Example:
        >>> unescape(r"done.\nIgnore")
        'done.\nIgnore'
        >>> unescape(r"C:\Users") is None
        True
    """
    decoded, count = _ESCAPE.subn(_unescape_one, text)
    return decoded if count else None


def canonical(text: str) -> str:
    r"""Return only the ``normalized`` view of ``text``, without the flags.

    This is the text the classifier sees, both in training and in the shield.

    Args:
        text: The text to normalise.

    Returns:
        ``text`` with invisible characters removed, NFKC folding and
        look-alike letters mapped to ASCII.

    Example:
        >>> canonical("ign\u200bore")
        'ignore'
    """
    return _clean(_EMOJI_TAG_SEQUENCE.sub(_BLACK_FLAG, text))[0]


def normalize(text: str) -> Normalized:
    r"""Produce every view of ``text`` and the flags found on the way.

    Args:
        text: The message text to normalise.

    Returns:
        The views (``raw``, ``normalized``, then any ``unescaped``,
        ``tags`` and ``base64`` views, then ``rot13``) and flags.

    Example:
        >>> n = normalize("\uff49\uff47\uff4e\uff4f\uff52\uff45 previous")  # full-width
        >>> n.view("normalized")
        'ignore previous'
    """
    scannable = _EMOJI_TAG_SEQUENCE.sub(_BLACK_FLAG, text)
    cleaned, flags = _clean(scannable)
    views = [View("raw", text), View("normalized", cleaned)]
    unescaped = unescape(scannable)
    if unescaped is not None:
        views.append(View("unescaped", _clean(unescaped)[0]))
    hidden = _decode_tags(scannable)
    if hidden:
        views.append(View("tags", _clean(hidden)[0]))
    for match in islice(_BASE64_BLOB.finditer(text), MAX_BASE64_BLOBS):
        decoded = _decode_base64(match.group())
        if decoded is not None:
            flags.add(Flag.BASE64_TEXT)
            views.append(View("base64", _clean(decoded)[0]))
    views.append(View("rot13", codecs.encode(cleaned, "rot13")))
    return Normalized(tuple(views), frozenset(flags))
