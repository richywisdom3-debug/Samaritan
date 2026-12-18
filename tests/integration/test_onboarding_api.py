"""Integration tests for first-launch onboarding in the real FastAPI app."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from samaritan.api.app import create_app
from samaritan.config import load_settings
from samaritan.database import open_database
from samaritan.onboarding import ONBOARDING_STEPS


def _client(tmp_path: Path) -> TestClient:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    app = create_app(settings, db)
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    return _client(tmp_path)


def test_first_launch_state_and_demo_metadata(client: TestClient) -> None:
    state = client.get("/api/onboarding").json()
    assert state["needs_onboarding"] is True
    assert state["completed"] is False
    assert state["skipped"] is False
    assert state["mode"] == "beginner"
    assert state["current_step"] == 0
    assert state["step_count"] == len(ONBOARDING_STEPS)

    meta = client.get("/api/onboarding/meta").json()
    assert meta["modes"] == ["beginner", "advanced"]
    assert len(meta["steps"]) == len(ONBOARDING_STEPS)
    assert all(step["targets"] for step in meta["steps"])


def test_first_launch_renders_tutorial_in_real_page(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    html = response.text
    assert 'id="onboarding-overlay"' in html
    assert 'role="dialog"' in html
    assert 'aria-modal="true"' in html
    assert 'aria-labelledby="onboarding-title"' in html
    assert 'role="progressbar"' in html
    assert "Skip tutorial" in html
    assert "Pause &amp; close" in html
    assert "Previous" in html
    assert "Finish tutorial" in html or "Next" in html
    assert "Beginner" in html and "Advanced" in html
    assert "Run simulated demonstration" in html
    assert 'data-onboarding-mode="beginner"' in html
    assert 'data-onboarding-mode="advanced"' in html
    # Every guided step and its real target selector is present.
    for index, step in enumerate(ONBOARDING_STEPS):
        assert f'data-onboarding-step="{index}"' in html
        assert step["title"] in html
        for target in step["targets"]:
            assert target in html
    # Guided targets resolve to elements that actually exist in the real pages.
    assert 'id="dashboard-cards"' in html
    assert 'id="capability-status"' in html
    for nav_id in (
        "nav-dashboard",
        "nav-audits",
        "nav-programs",
        "nav-findings",
        "nav-reports",
        "nav-poc",
        "nav-agents",
        "nav-config",
    ):
        assert f'id="{nav_id}"' in html
    # Safe demo markup is labelled clearly and has an output region.
    assert "SAFE DEMONSTRATION" not in html  # label comes from the API response
    assert 'data-onboarding-demo' in html
    assert 'data-onboarding-demo-output' in html


def test_tutorial_progress_mode_and_resume_persist_across_restart(tmp_path: Path) -> None:
    first = _client(tmp_path)
    mode = first.post("/api/onboarding", json={"action": "set_mode", "mode": "advanced"})
    assert mode.status_code == 200
    assert mode.json()["mode"] == "advanced"
    moved = first.post("/api/onboarding", json={"action": "go", "step": 4})
    assert moved.status_code == 200
    assert moved.json()["current_step"] == 4

    # New app/database connection on the same workspace reopens at the same step.
    second = _client(tmp_path)
    state = second.get("/api/onboarding").json()
    assert state["mode"] == "advanced"
    assert state["current_step"] == 4
    assert state["needs_onboarding"] is True
    page = second.get("/audits").text
    assert 'id="onboarding-overlay"' in page
    assert 'data-step="4"' in page
    assert 'data-mode="advanced"' in page
    assert "Resuming step 5" in page
    assert 'aria-pressed="true"' in page


def test_pause_skip_complete_and_restart_end_to_end(tmp_path: Path) -> None:
    client = _client(tmp_path)
    paused = client.post("/api/onboarding", json={"action": "pause", "step": 2})
    assert paused.status_code == 200
    assert paused.json()["needs_onboarding"] is True

    skipped = client.post("/api/onboarding", json={"action": "skip"})
    assert skipped.json()["skipped"] is True
    assert skipped.json()["needs_onboarding"] is False
    assert 'id="onboarding-overlay"' not in client.get("/").text

    restarted = client.post("/api/onboarding", json={"action": "restart"})
    assert restarted.json()["needs_onboarding"] is True
    assert restarted.json()["current_step"] == 0
    assert 'id="onboarding-overlay"' in client.get("/").text

    completed = client.post("/api/onboarding", json={"action": "complete"})
    assert completed.json()["completed"] is True
    assert completed.json()["needs_onboarding"] is False
    page = client.get("/").text
    assert 'id="onboarding-overlay"' not in page
    config = client.get("/config").text
    assert "Onboarding" in config
    assert "Restart Tutorial" in config
    assert "completed" in config

    # Restart endpoint used by the Config button re-enables first-launch display.
    again = client.post("/api/onboarding/restart")
    assert again.status_code == 200
    assert again.json()["needs_onboarding"] is True
    assert 'id="onboarding-overlay"' in client.get("/").text


def test_onboarding_api_validation_errors(client: TestClient) -> None:
    assert client.post("/api/onboarding", json={}).status_code == 400
    assert client.post(
        "/api/onboarding", json={"action": "set_mode", "mode": "expert"}
    ).status_code == 400
    assert client.post(
        "/api/onboarding", json={"action": "go", "step": 999}
    ).status_code == 400
    assert client.post(
        "/api/onboarding", json={"action": "go", "step": True}
    ).status_code == 400
    assert client.post(
        "/api/onboarding", json={"action": "bogus"}
    ).status_code == 400


def test_safe_demo_endpoint_is_simulated_and_creates_no_records(client: TestClient) -> None:
    response = client.get("/api/onboarding/demo")
    assert response.status_code == 200
    demo = response.json()
    assert demo["simulated"] is True
    assert "NOT A REAL VULNERABILITY" in demo["label"]
    assert "does not scan" in demo["notice"].lower()
    assert len(demo["steps"]) == 5
    assert demo["sample_finding"]["report_validation"]["ok"] is False
    assert client.get("/api/findings").json()["findings"] == []
    assert client.get("/api/audits").json()["audits"] == []


def test_config_page_exposes_restart_control_even_while_first_launch_active(
    client: TestClient,
) -> None:
    config = client.get("/config").text
    assert 'id="restart-tutorial"' in config
    assert "Restart Tutorial" in config
    assert "active / not completed" in config


def test_noscript_fallback_and_focus_containment_markup(client: TestClient) -> None:
    html = client.get("/").text
    assert "<noscript>" in html
    assert "needs JavaScript" in html
    assert 'aria-modal="true"' in html
    assert 'tabindex="-1"' in html


def test_every_guided_step_target_exists_on_its_page(client: TestClient) -> None:
    for step in ONBOARDING_STEPS:
        html = client.get(step["page"]).text
        for target in step["targets"]:
            if target.startswith("#"):
                assert f'id="{target[1:]}"' in html, (
                    f"step {step['id']} target {target} missing on {step['page']}"
                )
            elif target.startswith("."):
                name = target[1:]
                assert (
                    f'class="{name}"' in html
                    or f'class="{name} ' in html
                    or f' {name}"' in html
                ), f"step {step['id']} target {target} missing on {step['page']}"
            else:
                assert f"<{target}" in html, (
                    f"step {step['id']} element target {target} missing on {step['page']}"
                )


def test_onboarding_js_and_css_are_served_with_required_behaviour(client: TestClient) -> None:
    js = client.get("/static/app.js").text
    for marker in (
        "/api/onboarding",
        'action: "go"',
        'action: "skip"',
        'action: "complete"',
        'action: "pause"',
        'action: "set_mode"',
        'action: "restart"',
        "/api/onboarding/demo",
        "onboarding-highlight",
        "ArrowRight",
        "ArrowLeft",
        "Escape",
        "aria-pressed",
        "onboarding-completion",
        "setBackgroundInert",
        'setAttribute("inert", "")',
        "focusable",
        "props.pending",
    ):
        assert marker in js, f"missing onboarding behaviour marker: {marker}"
    css = client.get("/static/app.css").text
    for marker in (
        ".onboarding-overlay",
        ".onboarding-card",
        ".onboarding-highlight",
        ":focus-visible",
        "@media (max-width: 640px)",
    ):
        assert marker in css, f"missing onboarding style marker: {marker}"
