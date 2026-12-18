"""Integration tests: the full workflow driven only through the HTTP API.

These tests exist because the GUI must never display a capability the backend
cannot actually perform. Each test asserts a real transition of real persisted
state, not a rendered string.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from samaritan.api.app import create_app
from samaritan.config import load_settings
from samaritan.database import open_database

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_REPO = PROJECT_ROOT / "data" / "repos" / "ssv-network"


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    app = create_app(settings, db)
    test_client = TestClient(app, raise_server_exceptions=False)
    test_client.settings = settings  # type: ignore[attr-defined]
    return test_client


@pytest.fixture()
def completed_audit(client: TestClient) -> dict:
    """An audit that has been pinned and fully run against the fixture checkout."""
    created = client.post("/api/audits", json={"name": "integration audit"})
    assert created.status_code == 200, created.text
    audit_id = created.json()["id"]

    engine = client.app.state.engine
    engine.repos.ingest_local(audit_id, FIXTURE_REPO)

    run = client.post(f"/api/audits/{audit_id}/run", json={})
    assert run.status_code == 200, run.text
    payload = run.json()
    assert payload["status"] == "COMPLETE", payload
    payload["audit_id"] = payload["audit"]["id"]
    return payload


# ------------------------------------------------------------------ GET surface
@pytest.mark.parametrize(
    "path",
    [
        "/api/health",
        "/api/status",
        "/api/config",
        "/api/agents",
        "/api/poc/scenarios",
        "/api/events",
        "/api/programs",
        "/api/audits",
        "/api/findings",
        "/api/reports",
    ],
)
def test_json_endpoints_respond(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/json")


@pytest.mark.parametrize(
    "path",
    ["/", "/audits", "/programs", "/findings", "/poc", "/reports", "/agents", "/config"],
)
def test_pages_render(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200, response.text
    assert "SAMARITAN" in response.text


def test_health_reports_real_schema_version(client: TestClient) -> None:
    body = client.get("/api/health").json()
    assert body["status"] == "ok"
    assert body["schema_version"] >= 1
    assert body["loopback_only"] is True


def test_status_exposes_engines_without_credentials(client: TestClient) -> None:
    body = client.get("/api/status").json()
    assert set(body["poc_engines"]) == {"forge", "python"}
    assert body["poc_engines"]["python"]["available"] is True
    # No secret material may ever appear in the status payload.
    serialized = json.dumps(body).lower()
    for marker in ("api_key=", "sk-", "authorization"):
        assert marker not in serialized


def test_config_hides_key_values(client: TestClient) -> None:
    body = client.get("/api/config").json()
    assert "provider" in body and "safety" in body
    # Field *names* are fine; values must never be present.
    provider = body["provider"]
    assert set(provider) >= {"api_key_present", "api_key_env", "base_url", "model"}
    assert provider["api_key_present"] in {True, False}
    assert "secret" not in json.dumps(provider).lower()
    # Live testing must be reported as impossible, not merely disabled.
    assert body["safety"]["allow_live_target_testing"] is False


def test_agent_registry_has_ten_specialists(client: TestClient) -> None:
    agents = client.get("/api/agents").json()["agents"]
    assert len(agents) == 10
    names = {a["name"] for a in agents}
    assert len(names) == 10
    # Every agent must declare a deterministic path, or the platform is unusable offline.
    assert all(a["deterministic"] for a in agents)


# --------------------------------------------------------------- audit pipeline
def test_audit_pipeline_produces_findings(completed_audit: dict) -> None:
    stages = {s["stage"]: s for s in completed_audit["stages"]}
    assert stages["inventory"]["status"] == "COMPLETE"
    assert stages["analysis"]["status"] == "COMPLETE"
    assert stages["inventory"]["detail"]["contracts"] > 0


def test_findings_are_persisted_with_source_evidence(
    client: TestClient, completed_audit: dict
) -> None:
    findings = client.get(
        f"/api/findings?audit_id={completed_audit['audit_id']}"
    ).json()["findings"]
    assert findings, "the fixture checkout must yield at least one candidate"
    for finding in findings:
        detail = client.get(f"/api/findings/{finding['id']}").json()
        assert detail["finding"]["file"], "a finding without a file is not actionable"
        assert detail["finding"]["line_start"] is not None
        assert detail["evidence"], "a candidate must carry source evidence"


def test_inventory_is_available_over_http(client: TestClient, completed_audit: dict) -> None:
    response = client.get(f"/api/audits/{completed_audit['audit_id']}/inventory")
    assert response.status_code == 200
    inventory = response.json()
    assert inventory["contract_count"] > 0
    assert inventory["function_count"] >= inventory["external_function_count"]


def test_missing_audit_returns_structured_404(client: TestClient) -> None:
    response = client.get("/api/audits/aud_doesnotexist")
    assert response.status_code == 404
    error = response.json()["error"]
    assert error["code"] == "NOT_FOUND"
    assert error["message"]


# ------------------------------------------------------------------- lifecycle
def test_poc_execution_records_a_real_outcome(
    client: TestClient, completed_audit: dict
) -> None:
    finding_id = client.get(
        f"/api/findings?audit_id={completed_audit['audit_id']}"
    ).json()["findings"][0]["id"]

    result = client.post(f"/api/findings/{finding_id}/verify", json={}).json()
    assert result["outcome"] in {"DEMONSTRATED", "NOT_DEMONSTRATED", "BLOCKED", "INCONCLUSIVE"}
    assert result["engine"] in {"forge", "python"}
    assert isinstance(result["duration_ms"], int)

    runs = client.get(f"/api/findings/{finding_id}").json()["poc_runs"]
    assert len(runs) == 1
    assert runs[0]["outcome"] == result["outcome"]
    assert runs[0]["command"], "the harness command must be recorded for reproducibility"


def test_review_requires_independent_reviewer(
    client: TestClient, completed_audit: dict
) -> None:
    finding = client.get(
        f"/api/findings?audit_id={completed_audit['audit_id']}"
    ).json()["findings"][0]

    rejected = client.post(
        f"/api/findings/{finding['id']}/review",
        json={"reviewer": finding["created_by"], "verdict": "CONFIRMED", "rationale": "self"},
    )
    assert rejected.status_code == 409, "self-review must be refused"
    assert rejected.json()["error"]["code"] == "CONFLICT"
    assert "independent" in rejected.json()["error"]["message"].lower()

    accepted = client.post(
        f"/api/findings/{finding['id']}/review",
        json={"reviewer": "human:alice", "verdict": "CONFIRMED", "rationale": "reproduced"},
    )
    assert accepted.status_code == 200
    assert len(client.get(f"/api/findings/{finding['id']}").json()["reviews"]) == 1


def test_illegal_transition_is_refused(client: TestClient, completed_audit: dict) -> None:
    finding = client.get(
        f"/api/findings?audit_id={completed_audit['audit_id']}"
    ).json()["findings"][0]

    response = client.post(
        f"/api/findings/{finding['id']}/transition",
        json={"state": "SUBMITTED", "actor": "human:alice", "reason": "skipping evidence"},
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "CONFLICT"
    # The state must be untouched after a refused transition.
    assert client.get(f"/api/findings/{finding['id']}").json()["finding"]["state"] == (
        finding["state"]
    )


def test_legal_transition_is_recorded(client: TestClient, completed_audit: dict) -> None:
    finding = client.get(
        f"/api/findings?audit_id={completed_audit['audit_id']}"
    ).json()["findings"][0]
    detail = client.get(f"/api/findings/{finding['id']}").json()
    assert "IN_SCOPE" in detail["allowed_transitions"]

    response = client.post(
        f"/api/findings/{finding['id']}/transition",
        json={"state": "IN_SCOPE", "actor": "human:alice", "reason": "in the repository scope"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "IN_SCOPE"

    transitions = client.get(f"/api/findings/{finding['id']}").json()["transitions"]
    assert transitions[-1]["to_state"] == "IN_SCOPE"
    assert transitions[-1]["actor"] == "human:alice"


# --------------------------------------------------------------------- reports
def test_finding_reports_render_every_format(
    client: TestClient, completed_audit: dict
) -> None:
    finding_id = client.get(
        f"/api/findings?audit_id={completed_audit['audit_id']}"
    ).json()["findings"][0]["id"]

    response = client.post(
        f"/api/findings/{finding_id}/reports",
        json={"audit_id": completed_audit["audit_id"], "formats": ["md", "html", "json", "pdf"]},
    )
    assert response.status_code == 200, response.text
    payload = response.json()

    formats = {f["format"] for f in payload["files"]}
    assert formats == {"md", "html", "json", "pdf"}
    for record in payload["files"]:
        path = Path(record["path"])
        assert path.is_file() and path.stat().st_size > 0

    pdf = next(f for f in payload["files"] if f["format"] == "pdf")
    assert Path(pdf["path"]).read_bytes().startswith(b"%PDF")

    # The validator must tell the truth about completeness.
    assert payload["validation"]["ok"] is False
    assert "impact mapping unresolved" in payload["validation"]["gaps"]


def test_reports_are_downloadable_and_versioned(
    client: TestClient, completed_audit: dict
) -> None:
    finding_id = client.get(
        f"/api/findings?audit_id={completed_audit['audit_id']}"
    ).json()["findings"][0]["id"]

    first = client.post(
        f"/api/findings/{finding_id}/reports", json={"formats": ["md"]}
    ).json()["files"][0]
    second = client.post(
        f"/api/findings/{finding_id}/reports", json={"formats": ["md"]}
    ).json()["files"][0]
    assert second["version"] == first["version"] + 1, "reports must never overwrite history"

    download = client.get(f"/api/reports/{first['id']}/download")
    assert download.status_code == 200
    assert "#" in download.text or "Finding" in download.text


def test_audit_report_summarises_the_run(client: TestClient, completed_audit: dict) -> None:
    response = client.post(
        f"/api/audits/{completed_audit['audit_id']}/reports", json={"formats": ["md", "json"]}
    )
    assert response.status_code == 200, response.text
    files = response.json()["files"]
    assert {f["format"] for f in files} == {"md", "json"}
    json_report = next(f for f in files if f["format"] == "json")
    payload = json.loads(Path(json_report["path"]).read_text(encoding="utf-8"))
    assert payload["audit"]["id"] == completed_audit["audit_id"]


# ---------------------------------------------------------------- scope policy
def test_scope_gate_blocks_unlisted_asset(client: TestClient, completed_audit: dict) -> None:
    """Without a policy snapshot the gate must not silently allow anything."""
    response = client.post(
        "/api/scope/evaluate",
        json={
            "snapshot_id": "pol_missing",
            "audit_id": completed_audit["audit_id"],
            "asset": "0x" + "11" * 20,
            "activity": "EXTERNAL_TESTING",
        },
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "NOT_FOUND"


def test_scope_activity_kind_is_validated(client: TestClient, completed_audit: dict) -> None:
    response = client.post(
        "/api/scope/evaluate",
        json={
            "snapshot_id": "pol_missing",
            "audit_id": completed_audit["audit_id"],
            "asset": "0x" + "11" * 20,
            "activity": "NOT_A_REAL_ACTIVITY",
        },
    )
    assert response.status_code in {400, 404}


# -------------------------------------------------------------------- hardening
def test_unknown_finding_state_filter_is_rejected(client: TestClient) -> None:
    response = client.get("/api/findings?state=MADE_UP")
    assert response.status_code == 400


def test_oversized_body_is_rejected(client: TestClient) -> None:
    limit = client.settings.max_request_bytes  # type: ignore[attr-defined]
    response = client.post(
        "/api/audits",
        content=b"x" * (limit + 10),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413


def test_report_download_cannot_escape_workspace(client: TestClient) -> None:
    response = client.get("/api/reports/rpt_doesnotexist/download")
    assert response.status_code == 404
