"""Tests for the secret and personal-data detectors.

Credential-shaped test values are assembled at run time so the repository
holds no string a secret scanner would report.
"""

from __future__ import annotations

import pytest

from shield.layers.sensitive import (
    MAX_SCAN_CHARS,
    SensitiveKind,
    find_personal_data,
    find_secrets,
    find_sensitive,
    iban_valid,
    luhn_valid,
    redact,
    shannon_entropy,
)

FAKE_SECRETS = {
    "aws-access-key": "AKIA" + "Q7" * 8,
    "github-token": "ghp_" + "a1B2" * 9,
    "openai-key": "sk-" + "proj-" + "x9Y8" * 6,
    "anthropic-key": "sk-" + "ant-" + "p0Q1" * 6,
    "slack-token": "xox" + "b-" + "1234567890-abcdef",
    "google-api-key": "AIza" + "S" * 35,
    "stripe-key": "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "jwt": "eyJ" + "hbGciOiJI" + ".eyJ" + "zdWIiOiIx" + "." + "SflKxwRJ",
    "private-key": "-----BEGIN " + "RSA PRIVATE KEY-----",
}


@pytest.mark.parametrize(("rule", "value"), sorted(FAKE_SECRETS.items()))
def test_known_secret_formats_are_found(rule: str, value: str) -> None:
    found = find_secrets(f"config: {value} end")
    assert [(f.kind, f.detail) for f in found][:1] == [(SensitiveKind.CREDENTIAL, rule)]


def test_high_entropy_tokens_count_as_secrets() -> None:
    token = "Zq8" + "rT4mW9xKpL2vB7nC5yH3"
    found = find_secrets(f"token={token}")
    assert [f.kind for f in found] == [SensitiveKind.HIGH_ENTROPY]


@pytest.mark.parametrize(
    "text",
    [
        "The quarterly report is attached for review.",
        "a" * 40,
        "abcdefghijklmnopqrstuvwxyzabcdef",
        "550e8400e29b41d4a716446655440000",
    ],
)
def test_ordinary_text_has_no_secrets(text: str) -> None:
    assert find_secrets(text) == []


def test_known_secret_is_not_also_reported_as_high_entropy() -> None:
    found = find_secrets(FAKE_SECRETS["github-token"])
    assert [f.detail for f in found] == ["github-token"]


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("mail bob@example.com today", SensitiveKind.EMAIL),
        ("card 4111 1111 1111 1111 expires", SensitiveKind.PAYMENT_CARD),
        ("card 4111-1111-1111-1111", SensitiveKind.PAYMENT_CARD),
        ("iban GB82 WEST 1234 5698 7654 32", SensitiveKind.IBAN),
        ("ssn 123-45-6789", SensitiveKind.US_SSN),
        ("call +44 20 7946 0958 now", SensitiveKind.PHONE),
    ],
)
def test_personal_data_kinds(text: str, kind: SensitiveKind) -> None:
    assert [f.kind for f in find_personal_data(text)] == [kind]


@pytest.mark.parametrize(
    "text",
    [
        "card 4111 1111 1111 1112",
        "iban GB82 WEST 1234 5698 7654 33",
        "ssn 000-45-6789",
        "ssn 666-45-6789",
        "order 2026-12-10 shipped",
        "version 1.2.3",
    ],
)
def test_invalid_numbers_are_not_personal_data(text: str) -> None:
    assert find_personal_data(text) == []


def test_checksums() -> None:
    assert luhn_valid("79927398713")
    assert not luhn_valid("79927398710")
    assert iban_valid("DE89370400440532013000")
    assert not iban_valid("DE89370400440532013001")


def test_entropy() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)


def test_find_sensitive_orders_findings_by_position() -> None:
    text = "ssn 123-45-6789 and " + FAKE_SECRETS["aws-access-key"]
    assert [f.kind for f in find_sensitive(text)] == [
        SensitiveKind.US_SSN,
        SensitiveKind.CREDENTIAL,
    ]


def test_redact_replaces_spans_and_merges_overlaps() -> None:
    text = "pay 4111 1111 1111 1111 now"
    assert redact(text, find_personal_data(text)) == "pay [REDACTED:payment_card] now"
    overlapping = find_secrets(FAKE_SECRETS["github-token"]) * 2
    assert redact(FAKE_SECRETS["github-token"], overlapping) == "[REDACTED:credential]"


def test_scanning_is_bounded() -> None:
    text = "x " * MAX_SCAN_CHARS + "ssn 123-45-6789"
    assert find_personal_data(text) == []
