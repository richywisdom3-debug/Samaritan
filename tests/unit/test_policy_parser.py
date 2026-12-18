"""Policy-parser tests against a real captured Immunefi page.

DEFECT REG-004: Immunefi began serving the program record as an escaped Next.js
payload (``\\"slug\\":\\"ssvnetwork\\"``). Every field regex required unescaped JSON,
so retrieval failed closed with "does not contain the expected program metadata"
for a page that plainly did contain it. The fixture below is a byte-exact capture,
so the test fails if the parser regresses.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from samaritan.bounty.program import (
    Impact,
    normalize_impact,
    normalize_payload,
    parse_immunefi_page,
)
from samaritan.errors import PolicyUnavailableError

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "policy"
    / "immunefi_ssvnetwork_scope.html"
)
PAGE_URL = "https://immunefi.com/bug-bounty/ssvnetwork/scope/"


@pytest.fixture(scope="module")
def html() -> str:
    return FIXTURE.read_text(encoding="utf-8", errors="replace")


@pytest.fixture(scope="module")
def profile(html: str):
    return parse_immunefi_page(html, PAGE_URL)


def test_fixture_is_the_captured_page() -> None:
    digest = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    assert digest == "5ec3519fbed8dceaa00e21f2747b8f46df3dea8b801481d14860e2364bd9dd84"


def test_reg004_escaped_payload_is_detected(html: str) -> None:
    assert '\\"slug\\":' in html, "fixture must keep the escaped form this defect concerns"
    assert normalize_payload(html).count('"slug":') >= 1


def test_reg004_identity_parsed(profile) -> None:
    assert profile.slug == "ssvnetwork"
    assert profile.name == "SSV Network"
    assert profile.program_id == "immunefi:ssvnetwork"
    assert profile.url == PAGE_URL


def test_reg004_max_bounty_resolved(profile) -> None:
    assert profile.max_bounty == 250_000


def test_reg004_policy_timestamp_parsed(profile) -> None:
    assert profile.policy_updated_at.startswith("2026-")
    assert "T" in profile.policy_updated_at


def test_reg004_impacts_parsed_with_real_severity(profile) -> None:
    assert len(profile.impacts) == 10
    severities = {i.severity for i in profile.impacts}
    assert severities <= {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    assert "HIGH" in severities
    titles = " | ".join(i.description for i in profile.impacts).lower()
    assert "freezing of funds" in titles
    # Every impact must carry an id and parseable provenance.
    assert all(i.id for i in profile.impacts)
    assert all(i.source_url == PAGE_URL for i in profile.impacts)


def test_reg004_no_duplicate_impacts(profile) -> None:
    keys = [f"{i.id}:{i.normalized}" for i in profile.impacts]
    assert len(keys) == len(set(keys))


def test_reg004_assets_parsed(profile) -> None:
    assert len(profile.assets) >= 1
    for asset in profile.assets:
        assert asset.startswith("0x") and len(asset) == 42


def test_reg004_repositories_parsed(profile) -> None:
    assert "github.com/ssvlabs/ssv-network" in profile.repositories


def test_reg004_poc_requirement_detected(profile) -> None:
    assert profile.poc_required is True


def test_reg004_restrictions_recorded(profile) -> None:
    assert profile.restrictions
    joined = " ".join(profile.restrictions).lower()
    assert "disclosure" in joined or "kyc" in joined


def test_reg004_no_unresolved_impact_note(profile) -> None:
    assert not any("UNRESOLVED" in note for note in profile.notes)


def test_impact_wording_matches_program_impact(profile) -> None:
    """The IMPACT_ASSESSOR relies on exact official wording matching."""
    target = next(i for i in profile.impacts if "freezing of funds" in i.description.lower())
    assert profile.find_impact(target.description) is target
    # Semantic paraphrase must NOT silently match; that is what human review is for.
    assert profile.find_impact("money gets stuck temporarily") is None


def test_legacy_flat_json_still_parses() -> None:
    """Archived snapshots use the older unescaped record shape."""
    legacy = (
        '<script>{"slug":"legacy","project":"Legacy Program","url":"https://x.invalid",'
        '"maxBounty":5000,"updatedDate":"2025-01-01T00:00:00Z",'
        '"impacts":[{"id":1,"type":"smart_contract","severity":"HIGH",'
        '"title":"Direct theft of any user funds, whether at-rest or in-transit"}],'
        '"programRewards":[{"id":9,"severity":"high","assetType":"smart_contract",'
        '"fixedReward":30000,"rewardModel":"fixed"}]}</script>'
    )
    parsed = parse_immunefi_page(legacy, "https://x.invalid")
    assert parsed.slug == "legacy"
    assert parsed.name == "Legacy Program"
    assert parsed.max_bounty == 5000
    assert len(parsed.impacts) == 1
    assert parsed.impacts[0].severity == "HIGH"


def test_page_without_identity_is_refused() -> None:
    """Identity must never be guessed, even if other data is present."""
    with pytest.raises(PolicyUnavailableError):
        parse_immunefi_page("<html><body>Maintenance</body></html>", PAGE_URL)


def test_empty_page_is_refused() -> None:
    with pytest.raises(PolicyUnavailableError):
        parse_immunefi_page("", PAGE_URL)


def test_impact_normalization_is_stable() -> None:
    assert normalize_impact("Direct theft of any user funds, whether at-rest.") == (
        "direct theft of any user funds whether at rest"
    )


def test_impact_dataclass_normalizes_itself() -> None:
    impact = Impact(id="1", severity="HIGH", asset_type="smart_contract",
                    description="Permanent freezing of funds")
    assert impact.normalized == "permanent freezing of funds"
