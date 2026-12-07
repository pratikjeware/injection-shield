"""Fixtures for proxy tests: an app wired to a fake upstream and memory sink."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from shield.config import ShieldSettings
from shield.proxy import create_app
from tests.support import FakeUpstream, MemorySink


@pytest.fixture
def settings(tmp_path: Path) -> ShieldSettings:
    return ShieldSettings(_env_file=None, event_log_path=tmp_path / "events.ndjson")


@pytest.fixture
def upstream() -> FakeUpstream:
    return FakeUpstream()


@pytest.fixture
def sink() -> MemorySink:
    return MemorySink()


@pytest.fixture
def client(
    settings: ShieldSettings, upstream: FakeUpstream, sink: MemorySink
) -> Iterator[TestClient]:
    app = create_app(settings, transport=upstream.transport, sink=sink)
    with TestClient(app) as test_client:
        yield test_client
