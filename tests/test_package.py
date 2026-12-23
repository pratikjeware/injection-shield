"""Tests for package-level metadata."""

from importlib.metadata import version

import shield


def test_version_matches_installed_distribution() -> None:
    assert shield.__version__ == version("injection-shield-proxy")
    assert shield.__version__.count(".") == 2
