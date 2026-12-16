"""Check the container files against the security rules (AGENTS.md A.6).

These tests read the Dockerfile and compose files as text and YAML; they do
not need Docker. Building and running the image is checked by hand and in
the M7 report, because CI has no container runtime.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "Dockerfile").read_text("utf-8")


def _compose(name: str) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((ROOT / name).read_text("utf-8"))
    return data


def test_base_image_is_pinned_by_digest() -> None:
    match = re.search(r"^ARG PYTHON_IMAGE=(\S+)$", DOCKERFILE, re.MULTILINE)
    assert match is not None
    assert re.fullmatch(r"python:3\.12-[\w.-]+@sha256:[0-9a-f]{64}", match.group(1))
    assert all(line.split()[1] == "${PYTHON_IMAGE}" for line in _from_lines())


def _from_lines() -> list[str]:
    return [line for line in DOCKERFILE.splitlines() if line.startswith("FROM ")]


def test_image_runs_as_a_non_root_user() -> None:
    users = re.findall(r"^USER (\S+)$", DOCKERFILE, re.MULTILINE)
    assert users == ["10001:10001"]


def test_dependencies_are_installed_from_hashes() -> None:
    assert "pip install --require-hashes -r /tmp/dist/requirements.txt" in DOCKERFILE
    assert "pip install --no-deps /tmp/dist/*.whl" in DOCKERFILE
    assert "uv export --frozen" in DOCKERFILE
    pins = (ROOT / "docker/uv-requirements.txt").read_text("utf-8")
    assert "uv==" in pins
    assert pins.count("--hash=sha256:") >= 2


@pytest.mark.parametrize("service", ["proxy", "dashboard"])
def test_services_are_hardened_and_loopback_only(service: str) -> None:
    config = _compose("compose.yaml")["services"][service]
    assert config["read_only"] is True
    assert config["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in config["security_opt"]
    assert "privileged" not in config
    assert config["mem_limit"]
    assert config["pids_limit"] > 0
    assert all(port.startswith("127.0.0.1:") for port in config["ports"])


def test_dashboard_reads_the_log_read_only() -> None:
    services = _compose("compose.yaml")["services"]
    assert "shield-logs:/data/logs:ro" in services["dashboard"]["volumes"]
    assert "shield-logs:/data/logs" in services["proxy"]["volumes"]


def test_dashboard_home_is_writable_by_the_image_user() -> None:
    # Streamlit opens ~/.streamlit at start-up; a root-owned tmpfs there
    # makes the dashboard crash-loop.
    tmpfs = _compose("compose.yaml")["services"]["dashboard"]["tmpfs"]
    assert "/home/shield:uid=10001,gid=10001,mode=0700" in tmpfs


def test_classifier_override_mounts_the_bundle_read_only() -> None:
    proxy = _compose("compose.classifier.yaml")["services"]["proxy"]
    assert proxy["environment"]["SHIELD_CLASSIFIER_DIR"] == "/models/classifier"
    assert all(volume.endswith(":ro") for volume in proxy["volumes"])


def test_build_context_is_an_allow_list() -> None:
    lines = (ROOT / ".dockerignore").read_text("utf-8").splitlines()
    rules = [line for line in lines if line and not line.startswith("#")]
    assert rules[0] == "*"
    assert "!.env" not in rules
    assert not any(rule.startswith("!logs") or rule.startswith("!models") for rule in rules)
