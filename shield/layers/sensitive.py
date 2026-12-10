"""Secret and personal-data detectors shared by the tool policy and output guard.

Two families of finding, each with the character span it covers so callers
can redact it:

* **Secrets**: credentials in well-known formats (cloud keys, tokens, private
  key blocks, JSON web tokens), plus long high-entropy tokens that look like
  keys even when their format is unknown.
* **Personal data**: email addresses, phone numbers, payment card numbers
  (Luhn-checked), IBANs (mod-97 checked) and US social security numbers.

The detectors are regular expressions with checksums rather than a
named-entity model: they are fast, deterministic and need no download. They
do not find names or street addresses. ADR 0016 records the choice.

Example:
    >>> [str(f.kind) for f in find_sensitive("card 4111 1111 1111 1111")]
    ['payment_card']
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from enum import StrEnum

MAX_SCAN_CHARS = 200_000
"""Longest text scanned; anything beyond is ignored, to bound the work."""


class SensitiveKind(StrEnum):
    """What a sensitive finding is."""

    CREDENTIAL = "credential"
    HIGH_ENTROPY = "high_entropy_token"
    EMAIL = "email"
    PHONE = "phone"
    PAYMENT_CARD = "payment_card"
    IBAN = "iban"
    US_SSN = "us_ssn"


SECRET_KINDS = frozenset({SensitiveKind.CREDENTIAL, SensitiveKind.HIGH_ENTROPY})
"""Kinds that are credentials rather than personal data."""

IDENTIFIER_KINDS = frozenset({SensitiveKind.PAYMENT_CARD, SensitiveKind.IBAN, SensitiveKind.US_SSN})
"""Financial and government identifiers: redacted from answers by default."""


@dataclass(frozen=True, slots=True)
class SensitiveFinding:
    """One piece of sensitive data in a text.

    Attributes:
        kind: What it is.
        start: Index of its first character.
        end: Index one past its last character.
        detail: The rule that found it, such as ``aws-access-key``.
    """

    kind: SensitiveKind
    start: int
    end: int
    detail: str


_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,200}\b")),
    ("openai-key", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,200}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,200}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,200}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
)

_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{24,512}")
ENTROPY_BITS_PER_CHAR = 4.0
"""Shannon entropy from which a long mixed-class token counts as a key."""
_CHARACTER_CLASSES = 3  # lower case, upper case, digits
_LARGEST_DIGIT = 9

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b")
_PHONE = re.compile(
    r"(?<![\w+])(?:\+\d{1,3}[ .-]?\(?\d{1,4}\)?(?:[ .-]\d{2,4}){2,3}"
    r"|\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4})(?![\w-])"
)
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
_SSN = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")


def luhn_valid(digits: str) -> bool:
    """Return whether ``digits`` passes the Luhn checksum used by card numbers.

    Example:
        >>> luhn_valid("4111111111111111"), luhn_valid("4111111111111112")
        (True, False)
    """
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char)
        if position % 2:
            value *= 2
            if value > _LARGEST_DIGIT:
                value -= _LARGEST_DIGIT
        total += value
    return total % 10 == 0


def iban_valid(text: str) -> bool:
    """Return whether ``text`` (spaces allowed) passes the IBAN mod-97 check.

    Example:
        >>> iban_valid("GB82 WEST 1234 5698 7654 32")
        True
    """
    compact = text.replace(" ", "")
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(char, 36)) for char in rearranged)
    return int(numeric) % 97 == 1


def shannon_entropy(text: str) -> float:
    """Return the Shannon entropy of ``text`` in bits per character.

    Example:
        >>> shannon_entropy("aaaa")
        0.0
    """
    if not text:
        return 0.0
    counts = Counter(text)
    return sum(n / len(text) * math.log2(len(text) / n) for n in counts.values())


def _looks_like_key(token: str) -> bool:
    classes = sum(
        any(test(char) for char in token) for test in (str.islower, str.isupper, str.isdigit)
    )
    return classes == _CHARACTER_CLASSES and shannon_entropy(token) >= ENTROPY_BITS_PER_CHAR


def find_secrets(text: str) -> list[SensitiveFinding]:
    """Find credentials in ``text``.

    Args:
        text: The text to scan; only the first :data:`MAX_SCAN_CHARS`
            characters are read.

    Returns:
        Known-format secrets, then other long high-entropy tokens that do
        not overlap them.
    """
    text = text[:MAX_SCAN_CHARS]
    found = [
        SensitiveFinding(SensitiveKind.CREDENTIAL, m.start(), m.end(), name)
        for name, pattern in _SECRET_PATTERNS
        for m in pattern.finditer(text)
    ]
    for match in _TOKEN.finditer(text):
        if _looks_like_key(match.group()) and not _overlaps(match.start(), match.end(), found):
            found.append(
                SensitiveFinding(SensitiveKind.HIGH_ENTROPY, match.start(), match.end(), "entropy")
            )
    return found


def find_personal_data(text: str) -> list[SensitiveFinding]:
    """Find personal data in ``text``.

    Args:
        text: The text to scan; only the first :data:`MAX_SCAN_CHARS`
            characters are read.

    Returns:
        Emails, phone numbers, Luhn-valid card numbers, mod-97-valid IBANs
        and US SSNs. A card number is not reported again as a phone number.
    """
    text = text[:MAX_SCAN_CHARS]
    found = [
        SensitiveFinding(SensitiveKind.EMAIL, m.start(), m.end(), "email")
        for m in _EMAIL.finditer(text)
    ]
    for match in _CARD.finditer(text):
        digits = re.sub(r"\D", "", match.group())
        if luhn_valid(digits):
            found.append(
                SensitiveFinding(SensitiveKind.PAYMENT_CARD, match.start(), match.end(), "luhn")
            )
    for match in _IBAN.finditer(text):
        if iban_valid(match.group()):
            found.append(SensitiveFinding(SensitiveKind.IBAN, match.start(), match.end(), "mod97"))
    found += [
        SensitiveFinding(SensitiveKind.US_SSN, m.start(), m.end(), "ssn")
        for m in _SSN.finditer(text)
    ]
    for match in _PHONE.finditer(text):
        if not _overlaps(match.start(), match.end(), found):
            found.append(SensitiveFinding(SensitiveKind.PHONE, match.start(), match.end(), "phone"))
    return found


def find_sensitive(text: str) -> list[SensitiveFinding]:
    """Find secrets and personal data in ``text``, ordered by position."""
    return sorted(find_secrets(text) + find_personal_data(text), key=lambda f: (f.start, f.end))


def redact(text: str, findings: list[SensitiveFinding]) -> str:
    """Replace each finding's span with ``[REDACTED:<kind>]``.

    Overlapping findings are merged; the first one's kind names the merged
    span.

    Example:
        >>> text = "key " + "AKIA" + "Q" * 16
        >>> redact(text, find_secrets(text))
        'key [REDACTED:credential]'
    """
    out: list[str] = []
    cursor = 0
    for finding in sorted(findings, key=lambda f: (f.start, f.end)):
        if finding.start < cursor:
            cursor = max(cursor, finding.end)
            continue
        out.append(text[cursor : finding.start])
        out.append(f"[REDACTED:{finding.kind}]")
        cursor = finding.end
    out.append(text[cursor:])
    return "".join(out)


def _overlaps(start: int, end: int, findings: list[SensitiveFinding]) -> bool:
    return any(start < f.end and f.start < end for f in findings)


__all__ = [
    "IDENTIFIER_KINDS",
    "MAX_SCAN_CHARS",
    "SECRET_KINDS",
    "SensitiveFinding",
    "SensitiveKind",
    "find_personal_data",
    "find_secrets",
    "find_sensitive",
    "iban_valid",
    "luhn_valid",
    "redact",
    "shannon_entropy",
]
