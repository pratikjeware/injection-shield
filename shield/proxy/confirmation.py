"""Paused tool calls waiting for the user's confirmation.

When the tool-call policy says ``require_confirmation`` (in ``enforce``
mode), the proxy withholds the tool calls, stores the completion it would
have returned, and answers with a confirmation request that carries a
token. The client shows the user what the agent wants to do and why. If
the user agrees, the client sends the same chat request again with the
header ``x-shield-confirm: <token>``; the proxy then returns the stored
completion, tool calls included, without asking the model again. Replaying
the stored answer, rather than the model's next answer, guarantees that the
user approves exactly the call that runs.

Tokens are random (``secrets.token_urlsafe``), single use, expire after
``SHIELD_CONFIRMATION_TTL_S`` seconds, and are bound to the session id the
request carried, if any. The store is in memory and bounded; a restart
forgets every pending confirmation. ADR 0016 records the design.

Example:
    >>> store = ConfirmationStore(ttl_s=60)
    >>> token = store.create({"choices": []}, (), session_id="s1")
    >>> store.take(token, "s2") is None, store.take(token, "s1") is not None
    (True, True)
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from shield.core import Verdict

TOKEN_BYTES = 18
"""Random bytes per token (24 URL-safe characters)."""

MAX_TOKEN_LENGTH = 64
"""Longest ``x-shield-confirm`` value accepted."""


@dataclass(frozen=True, slots=True)
class PendingConfirmation:
    """A completion held back until the user confirms its tool calls.

    Attributes:
        body: The completion to return once confirmed.
        verdicts: The findings that paused it, logged again on release.
        session_id: The session the request belonged to, if any.
        expires_at: Monotonic time after which the token is void.
    """

    body: Mapping[str, Any]
    verdicts: tuple[Verdict, ...]
    session_id: str | None
    expires_at: float


class ConfirmationStore:
    """Hold pending confirmations in memory.

    Args:
        ttl_s: Seconds a token stays valid.
        max_pending: Most pending confirmations kept; the oldest is dropped.
        clock: Monotonic clock, injectable for tests.
    """

    def __init__(
        self, ttl_s: float, max_pending: int = 1024, clock: Callable[[], float] = time.monotonic
    ) -> None:
        """Start empty."""
        self._ttl_s = ttl_s
        self._max_pending = max_pending
        self._clock = clock
        self._pending: OrderedDict[str, PendingConfirmation] = OrderedDict()
        self._lock = threading.Lock()

    @property
    def ttl_s(self) -> float:
        """Seconds a token stays valid."""
        return self._ttl_s

    def create(
        self, body: Mapping[str, Any], verdicts: tuple[Verdict, ...], session_id: str | None
    ) -> str:
        """Store ``body`` and return the token that releases it.

        Args:
            body: The completion to release on confirmation.
            verdicts: The findings that paused it.
            session_id: The request's session id, if any.

        Returns:
            A new random token.
        """
        token = secrets.token_urlsafe(TOKEN_BYTES)
        now = self._clock()
        with self._lock:
            self._expire(now)
            self._pending[token] = PendingConfirmation(
                body, verdicts, session_id, now + self._ttl_s
            )
            while len(self._pending) > self._max_pending:
                self._pending.popitem(last=False)
        return token

    def take(self, token: str, session_id: str | None) -> PendingConfirmation | None:
        """Remove and return the confirmation for ``token``.

        Args:
            token: The value of ``x-shield-confirm``.
            session_id: The session id of the confirming request.

        Returns:
            The pending confirmation, or ``None`` if the token is unknown,
            expired, already used, or belongs to another session. A token
            presented from the wrong session stays valid for its own.
        """
        now = self._clock()
        with self._lock:
            self._expire(now)
            pending = self._pending.get(token)
            if pending is None or pending.session_id != session_id:
                return None
            del self._pending[token]
            return pending

    def __len__(self) -> int:
        """Number of pending confirmations."""
        return len(self._pending)

    def _expire(self, now: float) -> None:
        stale = [t for t, p in self._pending.items() if p.expires_at <= now]
        for token in stale:
            del self._pending[token]


__all__ = ["MAX_TOKEN_LENGTH", "TOKEN_BYTES", "ConfirmationStore", "PendingConfirmation"]
