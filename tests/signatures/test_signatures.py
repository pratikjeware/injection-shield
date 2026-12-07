"""Every built-in signature is tested with positive and negative strings.

The cases live next to this file, one YAML file per signature file. A rule
with no cases, a case for an unknown rule, or a regex alternative that no
positive string exercises fails the suite, so the signatures stay 100% tested.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from shield.core import Role
from shield.layers.heuristics import Matcher, Signature, SignatureEngine, builtin_signature_files
from shield.layers.normalizer import normalize

CASES_DIR = Path(__file__).parent
ENGINE = SignatureEngine.builtin()
SIGNATURES = {s.id: s for s in ENGINE.signatures}


@dataclass(frozen=True)
class Case:
    """One test string for one signature."""

    signature_id: str
    text: str
    role: Role
    positive: bool


def _load_cases() -> list[Case]:
    cases: list[Case] = []
    for path in sorted(CASES_DIR.glob("*.yaml")):
        for entry in yaml.safe_load(path.read_text(encoding="utf-8")):
            signature_id = entry["id"]
            default_role = SIGNATURES[signature_id].applies_to[0]
            role = Role(entry.get("role", default_role))
            cases.extend(Case(signature_id, t, role, True) for t in entry.get("positive", []))
            cases.extend(Case(signature_id, t, role, False) for t in entry.get("negative", []))
    return cases


CASES = _load_cases()


def _matched_ids(text: str, role: Role) -> set[str]:
    return {m.signature.id for m in ENGINE.matches(normalize(text), role)}


def _alternative_hits(matcher: Matcher, text: str) -> bool:
    normalized = normalize(text)
    if matcher.flag is not None:
        return matcher.flag in normalized.flags
    pattern = matcher.compile()
    assert pattern is not None
    return any(pattern.search(view.text) for view in normalized.views)


def test_at_least_forty_signatures_across_four_categories() -> None:
    assert len(SIGNATURES) >= 40
    assert {s.category.value for s in SIGNATURES.values()} == {
        "injection",
        "jailbreak",
        "obfuscation",
        "exfiltration",
    }


def test_every_signature_file_has_a_case_file() -> None:
    assert {p.name for p in builtin_signature_files()} == {p.name for p in CASES_DIR.glob("*.yaml")}


@pytest.mark.parametrize("signature", SIGNATURES.values(), ids=lambda s: s.id)
def test_every_signature_has_positive_and_negative_cases(signature: Signature) -> None:
    kinds = {c.positive for c in CASES if c.signature_id == signature.id}
    assert kinds == {True, False}


@pytest.mark.parametrize("signature", SIGNATURES.values(), ids=lambda s: s.id)
def test_every_alternative_is_exercised(signature: Signature) -> None:
    positives = [c.text for c in CASES if c.signature_id == signature.id and c.positive]
    for index, matcher in enumerate(signature.any):
        assert any(_alternative_hits(matcher, t) for t in positives), (
            f"{signature.id} alternative {index} has no positive case"
        )


def test_cases_name_only_known_signatures() -> None:
    assert {c.signature_id for c in CASES} <= SIGNATURES.keys()


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if c.positive],
    ids=lambda c: f"{c.signature_id}:{c.text[:30]}",
)
def test_positive_case_matches(case: Case) -> None:
    assert case.signature_id in _matched_ids(case.text, case.role)


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if not c.positive],
    ids=lambda c: f"{c.signature_id}:{c.text[:30]}",
)
def test_negative_case_does_not_match(case: Case) -> None:
    assert case.signature_id not in _matched_ids(case.text, case.role)
