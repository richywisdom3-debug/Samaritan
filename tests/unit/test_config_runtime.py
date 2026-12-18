"""Runtime config switches: analysis toggles are writable, safety gates are not."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from samaritan.api.app import create_app
from samaritan.config import load_settings
from samaritan.database import open_database


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    yield TestClient(create_app(settings, db))
    db.close()


def test_external_analyzers_is_writable(client: TestClient) -> None:
    assert client.get("/api/config").json()["safety"]["allow_external_analyzers"] is False
    res = client.post("/api/config", json={"allow_external_analyzers": True})
    assert res.status_code == 200
    assert res.json()["updated"] == {"allow_external_analyzers": True}
    assert client.get("/api/config").json()["safety"]["allow_external_analyzers"] is True


def test_external_effects_cannot_be_enabled_over_http(client: TestClient) -> None:
    for gate in ("allow_report_submission", "allow_live_target_testing",
                 "allow_desktop_control"):
        res = client.post("/api/config", json={gate: True})
        assert res.status_code == 400, gate
        assert client.get("/api/config").json()["safety"][gate] is False


def test_timeout_is_clamped(client: TestClient) -> None:
    res = client.post("/api/config", json={"analyzer_timeout_s": 99999})
    assert res.status_code == 200
    assert res.json()["updated"]["analyzer_timeout_s"] == 7200
    res = client.post("/api/config", json={"analyzer_timeout_s": 1})
    assert res.json()["updated"]["analyzer_timeout_s"] == 5


def test_config_page_exposes_the_analyzer_toggle(client: TestClient) -> None:
    page = client.get("/config")
    assert page.status_code == 200
    assert "toggle-analyzers" in page.text
    assert "allow_external_analyzers" in page.text
