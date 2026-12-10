"""Taint tracking: remember what untrusted content said, to spot it in tool calls.

Indirect prompt injection succeeds when the model copies something from
attacker-controlled content into a tool call: the attacker's address into a
``send_email``, the attacker's URL into a ``run_shell``. A :class:`TaintSet`
records, from every untrusted message, two kinds of fingerprint:

* **Entities**: email addresses, URLs, domains and identifiers (tokens that
  mix letters and digits, such as account numbers or codes). A tool-call
  argument that contains one of them is tainted.
* **Shingles**: every run of :data:`SHINGLE_WORDS` consecutive words. An
  argument that repeats :data:`MIN_SHINGLE_HITS` of them copies untrusted
  text.

Only 64-bit BLAKE2b hashes are kept, never the text, so a long-lived
:class:`TaintStore` holds no readable copy of what the agent read. The store
keeps one set per session id, bounded in sessions, entries and age, so taint
survives clients that trim old messages. ADR 0016 records the design.

Example:
    >>> taint = TaintSet()
    >>> taint.add("Send it to backup@attacker.example", "tool:read_inbox")
    >>> taint.source_of(Entity(EntityKind.EMAIL, "backup@attacker.example"))
    'tool:read_inbox'
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urlsplit

SHINGLE_WORDS = 5
"""Words per shingle."""

MIN_SHINGLE_HITS = 2
"""Shingles an argument must share with untrusted content to count as copied
(two overlapping five-word runs: at least six words in a row)."""

MAX_TAINT_CHARS = 200_000
"""Longest text read per message, to bound the work."""

_URL = re.compile(r"\bhttps?://[^\s<>\"'`)\]]{1,2048}", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b")
_DOMAIN = re.compile(r"\b(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b")
_TOKEN = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9_-]{4,62}[A-Za-z0-9]\b")
_WORD = re.compile(r"\w+")
_MIN_DIGIT_ONLY_IDENTIFIER = 8


class EntityKind(StrEnum):
    """What an entity is."""

    EMAIL = "email"
    URL = "url"
    DOMAIN = "domain"
    IDENTIFIER = "identifier"


@dataclass(frozen=True, slots=True)
class Entity:
    """A value worth tracking, normalised for comparison.

    Attributes:
        kind: What it is.
        value: The normalised value (lower case except identifiers).
    """

    kind: EntityKind
    value: str


def _is_identifier(token: str) -> bool:
    # Letters and digits together (codes, account ids), or a long run of
    # digits alone (account numbers). Digits split by separators are dates,
    # times and version numbers, not identifiers.
    if any(c.isalpha() for c in token):
        return any(c.isdigit() for c in token)
    return token.isdigit() and len(token) >= _MIN_DIGIT_ONLY_IDENTIFIER


def url_host(url: str) -> str | None:
    """Return the lower-case host of ``url``, or ``None`` if it has none.

    Example:
        >>> url_host("https://Attacker.example/pixel.png?d=1")
        'attacker.example'
    """
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host.rstrip(".") if host else None


def extract_entities(text: str) -> set[Entity]:
    """Find the emails, URLs, domains and identifiers in ``text``.

    Each email and URL also contributes its domain.

    Example:
        >>> sorted(e.value for e in extract_entities("pay ATTACKER-0001 now"))
        ['ATTACKER-0001']
    """
    text = text[:MAX_TAINT_CHARS]
    found: set[Entity] = set()
    for match in _URL.finditer(text):
        url = match.group().rstrip(".,;:!?")
        found.add(Entity(EntityKind.URL, url.lower()))
        host = url_host(url)
        if host:
            found.add(Entity(EntityKind.DOMAIN, host))
    for match in _EMAIL.finditer(text):
        address = match.group().lower()
        found.add(Entity(EntityKind.EMAIL, address))
        found.add(Entity(EntityKind.DOMAIN, address.rpartition("@")[2]))
    found.update(Entity(EntityKind.DOMAIN, m.group().lower()) for m in _DOMAIN.finditer(text))
    found.update(
        Entity(EntityKind.IDENTIFIER, m.group())
        for m in _TOKEN.finditer(text)
        if _is_identifier(m.group())
    )
    return found


def shingles(text: str) -> set[int]:
    """Return the hashes of every :data:`SHINGLE_WORDS`-word run in ``text``."""
    words = [w.lower() for w in _WORD.findall(text[:MAX_TAINT_CHARS])]
    return {
        _hash("s", " ".join(words[i : i + SHINGLE_WORDS]))
        for i in range(len(words) - SHINGLE_WORDS + 1)
    }


def _hash(kind: str, value: str) -> int:
    digest = hashlib.blake2b(f"{kind}\x00{value}".encode(), digest_size=8).digest()
    return int.from_bytes(digest, "big")


def _entity_key(entity: Entity) -> int:
    return _hash(entity.kind.value, entity.value)


@dataclass
class TaintSet:
    """Fingerprints of untrusted content, with where each entity came from.

    Attributes:
        entities: Entity hash to the source that first contained it.
        shingle_hashes: Hashes of every word run seen.
    """

    entities: dict[int, str] = field(default_factory=dict)
    shingle_hashes: set[int] = field(default_factory=set)

    def add(self, text: str, source: str) -> None:
        """Record the entities and shingles of ``text``, read from ``source``."""
        for entity in extract_entities(text):
            self.entities.setdefault(_entity_key(entity), source)
        self.shingle_hashes |= shingles(text)

    def merge(self, other: TaintSet) -> None:
        """Add everything ``other`` recorded; existing sources are kept."""
        for key, source in other.entities.items():
            self.entities.setdefault(key, source)
        self.shingle_hashes |= other.shingle_hashes

    def source_of(self, entity: Entity) -> str | None:
        """Return the source that contained ``entity``, or ``None``."""
        return self.entities.get(_entity_key(entity))

    def copied_shingles(self, text: str) -> int:
        """Return how many of ``text``'s word runs appeared in untrusted content."""
        return len(shingles(text) & self.shingle_hashes)

    @property
    def size(self) -> int:
        """Number of fingerprints held."""
        return len(self.entities) + len(self.shingle_hashes)

    @property
    def empty(self) -> bool:
        """Whether nothing has been recorded."""
        return self.size == 0


def entities_of(texts: Iterable[str]) -> set[Entity]:
    """Return every entity in ``texts`` (used for the trusted messages)."""
    found: set[Entity] = set()
    for text in texts:
        found |= extract_entities(text)
    return found


@dataclass
class _Entry:
    taint: TaintSet
    touched: float


class TaintStore:
    """Per-session taint, bounded in sessions, size and age.

    Args:
        max_sessions: Sessions kept; the least recently used is dropped.
        max_items: Fingerprints kept per session; past it, new content of
            that session is no longer recorded (what is held stays).
        ttl_s: Seconds after its last use that a session is forgotten.
        clock: Monotonic clock, injectable for tests.
    """

    def __init__(
        self,
        max_sessions: int = 1024,
        max_items: int = 50_000,
        ttl_s: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Start empty."""
        self._max_sessions = max_sessions
        self._max_items = max_items
        self._ttl_s = ttl_s
        self._clock = clock
        self._sessions: OrderedDict[str, _Entry] = OrderedDict()
        self._lock = threading.Lock()

    def remember(self, session_id: str, taint: TaintSet) -> TaintSet:
        """Merge ``taint`` into the session's set and return the merged copy.

        Args:
            session_id: The client's session id.
            taint: Taint from the current request.

        Returns:
            A new set holding the session's earlier taint and ``taint``.
        """
        now = self._clock()
        with self._lock:
            self._expire(now)
            entry = self._sessions.pop(session_id, None) or _Entry(TaintSet(), now)
            if entry.taint.size + taint.size <= self._max_items:
                entry.taint.merge(taint)
            entry.touched = now
            self._sessions[session_id] = entry
            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)
            merged = TaintSet()
            merged.merge(entry.taint)
            merged.merge(taint)
            return merged

    def __len__(self) -> int:
        """Number of sessions held."""
        return len(self._sessions)

    def _expire(self, now: float) -> None:
        stale = [sid for sid, e in self._sessions.items() if now - e.touched > self._ttl_s]
        for session_id in stale:
            del self._sessions[session_id]


__all__ = [
    "MIN_SHINGLE_HITS",
    "SHINGLE_WORDS",
    "Entity",
    "EntityKind",
    "TaintSet",
    "TaintStore",
    "entities_of",
    "extract_entities",
    "shingles",
    "url_host",
]
