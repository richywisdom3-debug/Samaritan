"""Triage ordering: a hunter sees the highest-value findings first."""

from __future__ import annotations

from pathlib import Path

import pytest

from samaritan.bounty.findings import FindingStore
from samaritan.config import load_settings
from samaritan.core.engine import AuditEngine
from samaritan.database import open_database


@pytest.fixture()
def store(tmp_path: Path) -> FindingStore:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    engine = AuditEngine(settings, db)
    audit = engine.create_audit("triage")
    yield FindingStore(db, settings.paths.artifacts), audit["id"]
    db.close()


def test_findings_are_ordered_by_severity_then_confidence(store) -> None:
    findings, audit_id = store
    findings.create(audit_id, "low thing", severity="LOW", confidence="MEDIUM")
    findings.create(audit_id, "high thing", severity="HIGH", confidence="LOW")
    findings.create(audit_id, "unrated thing")
    findings.create(audit_id, "medium thing", severity="MEDIUM", confidence="HIGH")

    titles = [f.title for f in findings.list(audit_id)]
    assert titles == ["high thing", "medium thing", "low thing", "unrated thing"]


def test_analyzer_severity_hint_reaches_the_store(tmp_path: Path) -> None:
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    engine = AuditEngine(settings, db)
    audit = engine.create_audit("sev")
    finding = engine.findings.create(
        audit["id"], "t", severity="HIGH", confidence="HIGH"
    )
    assert engine.findings.get(finding.id).severity == "HIGH"
    db.close()
