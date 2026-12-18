"""Unit tests for the onboarding tutorial state machine and safe demo."""

from __future__ import annotations

from pathlib import Path

import pytest

from samaritan.database import open_database
from samaritan.errors import ValidationError
from samaritan.onboarding import (
    ONBOARDING_MODES,
    ONBOARDING_STEPS,
    OnboardingStore,
    safe_demo_payload,
)


@pytest.fixture()
def store(tmp_path: Path) -> OnboardingStore:
    db = open_database(tmp_path / "test.db")
    assert db.schema_version() >= 11
    return OnboardingStore(db)


def test_initial_state_is_first_launch(store: OnboardingStore) -> None:
    state = store.state()
    assert state["completed"] is False
    assert state["skipped"] is False
    assert state["mode"] == "beginner"
    assert state["current_step"] == 0
    assert state["step_count"] == len(ONBOARDING_STEPS)
    assert state["needs_onboarding"] is True
    assert state["updated_at"]


def test_step_content_is_real_and_mode_specific() -> None:
    ids = [step["id"] for step in ONBOARDING_STEPS]
    assert len(ids) == len(set(ids))
    assert len(ONBOARDING_STEPS) >= 9
    for step in ONBOARDING_STEPS:
        assert step["title"]
        assert step["beginner"]
        assert step["advanced"]
        assert step["beginner"] != step["advanced"]
        assert step["targets"], "every step must point at a real UI target selector"
        assert step["page"].startswith("/")
    assert any(step["demo"] for step in ONBOARDING_STEPS)
    assert {"beginner", "advanced"} == set(ONBOARDING_MODES)


def test_navigation_mode_and_persistence(store: OnboardingStore) -> None:
    updated = store.update({"action": "set_mode", "mode": "advanced"})
    assert updated["mode"] == "advanced"
    assert updated["needs_onboarding"] is True

    moved = store.update({"action": "go", "step": 4})
    assert moved["current_step"] == 4
    assert moved["needs_onboarding"] is True

    # Same database, new store instance: progress survives a restart.
    restarted = OnboardingStore(store.db)
    resumed = restarted.state()
    assert resumed["mode"] == "advanced"
    assert resumed["current_step"] == 4
    assert resumed["needs_onboarding"] is True

    assert restarted.update({"action": "next"})["current_step"] == 5
    assert restarted.update({"action": "previous"})["current_step"] == 4
    assert restarted.update({"action": "previous"})["current_step"] == 3
    paused = restarted.update({"action": "pause", "step": 2})
    assert paused["current_step"] == 2
    assert paused["needs_onboarding"] is True


def test_step_bounds_and_validation(store: OnboardingStore) -> None:
    last = len(ONBOARDING_STEPS) - 1
    assert store.update({"action": "go", "step": last})["current_step"] == last
    assert store.update({"action": "next"})["current_step"] == last
    assert store.update({"action": "previous"})["current_step"] == last - 1
    assert store.update({"action": "go", "step": 0})["current_step"] == 0
    assert store.update({"action": "previous"})["current_step"] == 0
    with pytest.raises(ValidationError):
        store.update({"action": "go", "step": -1})
    with pytest.raises(ValidationError):
        store.update({"action": "go", "step": last + 1})
    with pytest.raises(ValidationError):
        store.update({"action": "go", "step": True})
    with pytest.raises(ValidationError):
        store.update({"action": "set_mode", "mode": "expert"})
    with pytest.raises(ValidationError):
        store.update({"action": "unknown"})
    with pytest.raises(ValidationError):
        store.update({})


def test_skip_complete_and_restart(store: OnboardingStore) -> None:
    skipped = store.update({"action": "skip"})
    assert skipped["skipped"] is True
    assert skipped["completed"] is False
    assert skipped["needs_onboarding"] is False

    restarted = store.update({"action": "restart"})
    assert restarted["needs_onboarding"] is True
    assert restarted["current_step"] == 0
    assert restarted["completed"] is False
    assert restarted["skipped"] is False

    completed = store.update({"action": "complete"})
    assert completed["completed"] is True
    assert completed["skipped"] is False
    assert completed["current_step"] == len(ONBOARDING_STEPS) - 1
    assert completed["needs_onboarding"] is False

    again = store.update({"action": "restart"})
    assert again["completed"] is False
    assert again["skipped"] is False
    assert again["needs_onboarding"] is True
    assert again["current_step"] == 0


def test_safe_demo_is_clearly_simulated_and_writes_nothing(store: OnboardingStore) -> None:
    before = store.db.query("SELECT COUNT(*) AS c FROM events")[0]["c"]
    demo = safe_demo_payload()
    after = store.db.query("SELECT COUNT(*) AS c FROM events")[0]["c"]
    assert before == after
    assert demo["simulated"] is True
    assert "SIMULATED" in demo["label"]
    assert "NOT A REAL VULNERABILITY" in demo["label"]
    assert "does not scan" in demo["notice"].lower()
    assert len(demo["steps"]) >= 4
    assert demo["sample_finding"]["state"] == "TRIAGED"
    assert demo["sample_finding"]["report_validation"]["ok"] is False
    assert demo["sample_finding"]["report_validation"]["gaps"] == ["impact mapping unresolved"]
    assert store.db.query("SELECT COUNT(*) AS c FROM findings")[0]["c"] == 0


def test_concurrent_state_reads_on_fresh_database(tmp_path: Path) -> None:
    import threading

    db = open_database(tmp_path / "fresh.db")
    store = OnboardingStore(db)
    results: list[dict] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            results.append(store.state())
        except BaseException as exc:  # noqa: BLE001 - collected for assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert len(results) == 8
    assert all(result["needs_onboarding"] is True for result in results)
    rows = db.query("SELECT COUNT(*) AS c FROM onboarding_state")
    assert rows[0]["c"] == 1


def test_concurrent_update_does_not_lose_mode_or_step(tmp_path: Path) -> None:
    import threading

    db = open_database(tmp_path / "concurrent.db")
    store = OnboardingStore(db)
    store.state()

    def set_mode() -> None:
        OnboardingStore(db).update({"action": "set_mode", "mode": "advanced"})

    def go_step() -> None:
        OnboardingStore(db).update({"action": "go", "step": 7})

    threads = [threading.Thread(target=set_mode), threading.Thread(target=go_step)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    final = store.state()
    assert final["mode"] == "advanced"
    assert final["current_step"] == 7

    # Two concurrent `next` actions must each advance once, not collapse.
    double = [
        threading.Thread(target=lambda: OnboardingStore(db).update({"action": "next"})),
        threading.Thread(target=lambda: OnboardingStore(db).update({"action": "next"})),
    ]
    for thread in double:
        thread.start()
    for thread in double:
        thread.join()
    assert store.state()["current_step"] == 9
