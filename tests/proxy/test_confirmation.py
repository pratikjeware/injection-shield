"""Tests for the confirmation store."""

from __future__ import annotations

from shield.proxy.confirmation import ConfirmationStore


class Clock:
    def __init__(self) -> None:
        """Start at time zero."""
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_tokens_are_single_use_and_random() -> None:
    store = ConfirmationStore(ttl_s=60)
    first = store.create({"a": 1}, (), None)
    second = store.create({"a": 2}, (), None)
    assert first != second
    pending = store.take(first, None)
    assert pending is not None
    assert pending.body == {"a": 1}
    assert store.take(first, None) is None
    assert len(store) == 1


def test_tokens_expire() -> None:
    clock = Clock()
    store = ConfirmationStore(ttl_s=10, clock=clock)
    token = store.create({}, (), None)
    clock.now = 10
    assert store.take(token, None) is None
    assert len(store) == 0


def test_wrong_session_does_not_consume_the_token() -> None:
    store = ConfirmationStore(ttl_s=60)
    token = store.create({}, (), "alice")
    assert store.take(token, "mallory") is None
    assert store.take(token, None) is None
    assert store.take(token, "alice") is not None


def test_store_is_bounded() -> None:
    store = ConfirmationStore(ttl_s=60, max_pending=2)
    oldest = store.create({}, (), None)
    store.create({}, (), None)
    store.create({}, (), None)
    assert len(store) == 2
    assert store.take(oldest, None) is None


def test_unknown_token() -> None:
    assert ConfirmationStore(ttl_s=1).take("nope", None) is None
