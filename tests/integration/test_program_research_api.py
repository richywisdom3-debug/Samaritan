"""API integration tests for the program research gate and source register."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from samaritan.api.app import create_app
from samaritan.bounty.program import parse_immunefi_page
from samaritan.bounty.research import GATE_ITEM_KEYS
from samaritan.config import load_settings
from samaritan.database import open_database

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "policy" / "immunefi_ssvnetwork_scope.html"
PAGE_URL = "https://immunefi.com/bug-bounty/ssvnetwork/scope/"


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    app = create_app(settings, db)
    test_client = TestClient(app, raise_server_exceptions=False)
    html = FIXTURE.read_text(encoding="utf-8", errors="replace")
    profile = parse_immunefi_page(html, PAGE_URL)
    snapshot = app.state.engine.programs.save_snapshot(profile, html, "COMPLETE")
    test_client.snapshot_id = snapshot.id  # type: ignore[attr-defined]
    return test_client


def test_gate_endpoint_reports_parsed_evidence_and_blocks_completion(
    client: TestClient,
) -> None:
    snapshot_id = client.snapshot_id  # type: ignore[attr-defined]
    response = client.get(f"/api/programs/{snapshot_id}/research-gate")
    assert response.status_code == 200, response.text
    gate = response.json()
    assert gate["complete"] is False
    assert gate["policy_evidence"]["known_issues"] == 7
    assert gate["policy_evidence"]["raw_source_stored"] is True
    assert len(gate["items"]) == len(GATE_ITEM_KEYS)


def test_source_and_item_recording_via_api_completes_gate(client: TestClient) -> None:
    snapshot_id = client.snapshot_id  # type: ignore[attr-defined]
    source = client.post(
        f"/api/programs/{snapshot_id}/research/source",
        json={
            "title": "SSV scope capture",
            "url": PAGE_URL,
            "source_type": "program_page",
            "status": "PARSED",
            "excerpt": "KYC required; PoC required",
        },
    )
    assert source.status_code == 200, source.text
    sources = client.get(f"/api/programs/{snapshot_id}/research-sources").json()["sources"]
    assert len(sources) == 1

    bad = client.post(
        f"/api/programs/{snapshot_id}/research/record",
        json={
            "item": "manual_code_review",
            "status": "TECHNICALLY_VERIFIED",
            "evidence": "   ",
        },
    )
    assert bad.status_code == 400, bad.text

    for item in GATE_ITEM_KEYS:
        recorded = client.post(
            f"/api/programs/{snapshot_id}/research/record",
            json={
                "item": item,
                "status": "RESEARCHED_WITH_SOURCES",
                "evidence": f"API test evidence for {item}",
                "source_urls": [PAGE_URL],
            },
        )
        assert recorded.status_code == 200, recorded.text
    gate = client.get(f"/api/programs/{snapshot_id}/research-gate").json()
    assert gate["complete"] is True
    assert gate["claim"] == "PROGRAM_RESEARCH_VERIFIED"


def test_unknown_snapshot_is_404(client: TestClient) -> None:
    assert client.get("/api/programs/pol_missing/research-gate").status_code == 404
    assert client.get("/api/programs/pol_missing/research-sources").status_code == 404
    assert client.post(
        "/api/programs/pol_missing/research/record",
        json={"item": "manual_code_review", "status": "UNDER_INVESTIGATION", "evidence": "x"},
    ).status_code == 404
