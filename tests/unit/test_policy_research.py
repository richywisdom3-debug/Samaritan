"""Tests for enriched policy evidence and the program research completion gate."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from samaritan.bounty.program import ProgramStore, parse_immunefi_page
from samaritan.bounty.research import (
    GATE_ITEM_KEYS,
    RESEARCH_STATUSES,
    ProgramResearchStore,
)
from samaritan.database import open_database
from samaritan.errors import ValidationError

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


def test_structured_terms_are_parsed(profile) -> None:
    assert profile.kyc_required is True
    assert "kyc" in profile.kyc_evidence.lower()
    assert profile.responsible_publication_category == "category_3"
    assert profile.program_overview
    assert profile.rewards_body
    assert len(profile.reward_tiers) == 4
    critical = next(t for t in profile.reward_tiers if t.severity == "CRITICAL")
    assert critical.max_reward == 250_000
    assert critical.min_reward == 50_000
    assert critical.reward_model == "range"
    assert critical.calculation_percentage == 10
    fixed = {t.severity: t.fixed_reward for t in profile.reward_tiers}
    assert fixed == {"CRITICAL": None, "HIGH": 30_000, "MEDIUM": 10_000, "LOW": 1_500}


def test_known_issues_are_resolved_not_dollar_refs(profile) -> None:
    assert len(profile.known_issues) == 7
    assert all(not issue.description.startswith("$") for issue in profile.known_issues)
    assert any("Liquidations between root commitments" in i.description
               for i in profile.known_issues)
    assert any("Operator fee increase limit rounds up" in i.description
               for i in profile.known_issues)
    assert not any("unresolved references" in note for note in profile.notes)
    # Every known issue keeps a source link for traceability.
    assert all(i.link.startswith("https://") for i in profile.known_issues)


def test_audits_restrictions_and_out_of_scope_parsed(profile) -> None:
    assert len(profile.audits) == 2
    assert all(a.auditor == "Quantstamp" for a in profile.audits)
    joined = " ".join(profile.prohibited_activities).lower()
    assert "mainnet" in joined and "local-forks" in joined
    assert "high-traffic" not in joined  # exact captured wording uses "significant amounts of traffic"
    assert "significant amounts of traffic" in joined
    assert any("oracle" in rule.lower() for rule in profile.out_of_scope_rules)


def test_snapshot_roundtrip_and_raw_source_preserved(tmp_path: Path, html: str, profile) -> None:
    db = open_database(tmp_path / "test.db")
    db.migrate()
    assert db.schema_version() >= 10
    store = ProgramStore(db)
    snapshot = store.save_snapshot(profile, html, "COMPLETE")
    loaded = store.get_snapshot(snapshot.id)
    assert loaded is not None
    assert loaded.profile.kyc_required is True
    assert len(loaded.profile.known_issues) == 7
    assert len(loaded.profile.reward_tiers) == 4
    assert loaded.profile.audits[0].auditor == "Quantstamp"
    assert loaded.profile.prohibited_activities == profile.prohibited_activities
    source = store.get_source(snapshot.id)
    assert source is not None
    assert source["raw_content"] == html
    assert source["content_hash"] == snapshot.content_hash


def test_same_raw_content_with_enriched_payload_creates_new_version(
    tmp_path: Path, html: str, profile
) -> None:
    db = open_database(tmp_path / "test.db")
    store = ProgramStore(db)
    # Simulate the historical v1 payload that lacked the enriched fields.
    old_payload = {
        "program_id": profile.program_id,
        "platform": profile.platform,
        "slug": profile.slug,
        "name": profile.name,
        "url": profile.url,
        "impacts": [],
        "assets": profile.assets,
        "repositories": profile.repositories,
        "restrictions": profile.restrictions,
        "poc_required": True,
        "max_bounty": 250_000,
        "policy_updated_at": profile.policy_updated_at,
        "notes": [],
    }
    db.insert(
        "policy_snapshots",
        {
            "id": "pol_old",
            "program_id": store.upsert_program(profile),
            "version": 1,
            "retrieved_at": "2026-12-18T13:13:32+00:00",
            "source_url": profile.url,
            "status": "COMPLETE",
            "content_hash": hashlib.sha256(html.encode()).hexdigest(),
            "payload": json.dumps(old_payload, sort_keys=True),
            "note": "",
        },
    )
    upgraded = store.save_snapshot(profile, html, "COMPLETE")
    assert upgraded.id != "pol_old"
    assert upgraded.version == 2
    row = db.query_one("SELECT note FROM policy_snapshots WHERE id = ?", (upgraded.id,))
    assert row and "parser/schema upgrade" in row["note"]
    loaded = store.get_snapshot(upgraded.id)
    assert loaded is not None and len(loaded.profile.known_issues) == 7
    assert store.get_source("pol_old") is None
    assert store.get_source(upgraded.id) is not None


def test_gate_starts_incomplete_and_requires_all_evidence(
    tmp_path: Path, html: str, profile
) -> None:
    db = open_database(tmp_path / "test.db")
    store = ProgramStore(db)
    snapshot = store.save_snapshot(profile, html, "COMPLETE")
    research = ProgramResearchStore(db)

    gate = research.gate(snapshot)
    assert gate["complete"] is False
    assert gate["claim"] == "PROGRAM_RESEARCH_INCOMPLETE"
    assert gate["verified_items"] == 0
    assert gate["required_items"] == len(GATE_ITEM_KEYS)
    assert set(gate["blocking"]) >= set(GATE_ITEM_KEYS)
    assert gate["policy_evidence"]["known_issues"] == 7
    assert gate["policy_evidence"]["raw_source_stored"] is True
    assert gate["policy_evidence"]["kyc_required"] is True

    with pytest.raises(ValidationError):
        research.record_item(
            snapshot, "manual_code_review", "TECHNICALLY_VERIFIED", "   "
        )
    with pytest.raises(ValidationError):
        research.record_item(snapshot, "not_a_real_item", "RESEARCHED_WITH_SOURCES", "x")
    with pytest.raises(ValidationError):
        research.record_item(snapshot, "manual_code_review", "BOGUS_STATUS", "x")

    research.record_item(
        snapshot,
        "manual_code_review",
        "UNDER_INVESTIGATION",
        "Reviewing SSVClusters.sol and SSVNetwork.sol; no conclusion yet.",
    )
    assert research.gate(snapshot)["verified_items"] == 0

    for item in GATE_ITEM_KEYS:
        research.record_item(
            snapshot,
            item,
            "RESEARCHED_WITH_SOURCES",
            f"Evidence recorded for {item}",
            source_urls=[PAGE_URL],
        )
    complete = research.gate(snapshot)
    assert complete["complete"] is True
    assert complete["claim"] == "PROGRAM_RESEARCH_VERIFIED"
    assert complete["blocking"] == []
    assert complete["verified_items"] == len(GATE_ITEM_KEYS)


def test_gate_fails_when_policy_evidence_is_missing(tmp_path: Path, html: str, profile) -> None:
    db = open_database(tmp_path / "test.db")
    store = ProgramStore(db)
    # Simulate an old/partial snapshot whose raw source was never stored and whose
    # parser found no impacts.
    partial = parse_immunefi_page(html, PAGE_URL)
    partial.impacts = []
    partial.repositories = []
    snapshot = store.save_snapshot(partial, "", "PARTIAL")
    research = ProgramResearchStore(db)
    for item in GATE_ITEM_KEYS:
        research.record_item(
            snapshot, item, "RESEARCHED_WITH_SOURCES", f"claimed evidence for {item}"
        )
    gate = research.gate(snapshot)
    assert gate["complete"] is False
    assert "raw_policy_source_not_stored" in gate["blocking"]
    assert "impacts_not_parsed" in gate["blocking"]
    assert "repositories_not_parsed" in gate["blocking"]


def test_source_register_upserts_and_validates(tmp_path: Path, html: str, profile) -> None:
    db = open_database(tmp_path / "test.db")
    snapshot = ProgramStore(db).save_snapshot(profile, html, "COMPLETE")
    research = ProgramResearchStore(db)
    first = research.add_source(
        snapshot,
        "SSV Network Bug Bounty Scope",
        PAGE_URL,
        source_type="program_page",
        status="CAPTURED",
        excerpt="KYC required; PoC required",
    )
    updated = research.add_source(
        snapshot,
        "SSV Network Bug Bounty Scope",
        PAGE_URL,
        source_type="program_page",
        status="PARSED",
    )
    assert first["id"] == updated["id"]
    assert updated["status"] == "PARSED"
    assert len(research.list_sources(snapshot.program_id)) == 1
    with pytest.raises(ValidationError):
        research.add_source(snapshot, "Bad status", "https://example.invalid", status="NOPE")
    with pytest.raises(ValidationError):
        research.add_source(snapshot, "", PAGE_URL)
    assert set(RESEARCH_STATUSES) >= {"RESEARCHED_WITH_SOURCES", "TECHNICALLY_VERIFIED"}
