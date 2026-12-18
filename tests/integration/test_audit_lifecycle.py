"""End-to-end lifecycle tests driven through the real object graph.

These exercise the same services the GUI and CLI use, in the order a researcher
would: pin a policy, pin a commit, analyse, map impact, reproduce, review,
confirm, report. Each assertion checks persisted state, not a return value alone.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from samaritan.agents.registry import REGISTRY
from samaritan.bounty.program import ProgramStore, parse_immunefi_page
from samaritan.config import load_settings
from samaritan.core.engine import AuditEngine
from samaritan.database import open_database
from samaritan.reporting import ReportStore
from samaritan.security.scope import EXTERNAL_TESTING, IN_SCOPE, LOCAL_ANALYSIS, ScopeGate
from samaritan.verification.poc import PocLab

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SSV_REPO = PROJECT_ROOT / "data" / "repos" / "ssv-network"
POLICY_FIXTURE = (
    PROJECT_ROOT / "tests" / "fixtures" / "policy" / "immunefi_ssvnetwork_scope.html"
)


@pytest.fixture()
def workspace(tmp_path: Path):
    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    engine = AuditEngine(settings, db)
    yield settings, db, engine
    db.close()


@pytest.fixture()
def analysed(workspace):
    settings, db, engine = workspace
    audit = engine.create_audit("lifecycle audit")
    engine.repos.ingest_local(audit["id"], SSV_REPO)
    result = engine.run(audit["id"])
    assert result["status"] == "COMPLETE"
    findings = engine.findings.list(audit["id"])
    assert findings, "the SSV checkout must yield candidate findings"
    return audit, findings


# ----------------------------------------------------------------- policy pin
def test_policy_snapshot_is_versioned_immutably(workspace) -> None:
    settings, db, engine = workspace
    profile = parse_immunefi_page(
        POLICY_FIXTURE.read_text(encoding="utf-8", errors="replace"),
        "https://immunefi.com/bug-bounty/ssvnetwork/scope/",
    )
    store = ProgramStore(db, allow_network=False)
    first = store.save_snapshot(profile, "policy capture", "COMPLETE")
    second = store.save_snapshot(profile, "policy capture", "COMPLETE")

    # Identical content must reuse the snapshot rather than fabricate a new version,
    # so recorded evidence never points at a rewritten policy.
    assert second.id == first.id
    assert second.version == first.version
    assert first.content_hash == second.content_hash


def test_changed_policy_creates_a_new_version(workspace) -> None:
    settings, db, engine = workspace
    profile = parse_immunefi_page(
        POLICY_FIXTURE.read_text(encoding="utf-8", errors="replace"),
        "https://immunefi.com/bug-bounty/ssvnetwork/scope/",
    )
    store = ProgramStore(db, allow_network=False)
    first = store.save_snapshot(profile, "v1", "COMPLETE")
    profile.max_bounty = 999_999
    second = store.save_snapshot(profile, "v2", "COMPLETE")
    assert second.id != first.id
    assert second.version == first.version + 1


def test_scope_gate_accepts_a_listed_asset(workspace) -> None:
    settings, db, engine = workspace
    profile = parse_immunefi_page(
        POLICY_FIXTURE.read_text(encoding="utf-8", errors="replace"),
        "https://immunefi.com/bug-bounty/ssvnetwork/scope/",
    )
    store = ProgramStore(db, allow_network=False)
    snapshot = store.save_snapshot(profile, "policy capture", "COMPLETE")
    audit = engine.create_audit("scope audit")
    gate = ScopeGate(db, store)

    listed = profile.assets[0]
    assert gate.evaluate(audit["id"], snapshot, listed, LOCAL_ANALYSIS).state == IN_SCOPE
    # External testing on a listed asset still needs an explicit human approval.
    assert gate.evaluate(audit["id"], snapshot, listed, EXTERNAL_TESTING).state != IN_SCOPE

    approval = gate.grant_approval(
        audit["id"], EXTERNAL_TESTING, listed, granted_by="human:richy", note="sandbox"
    )
    assert approval
    approved = gate.evaluate(audit["id"], snapshot, listed, EXTERNAL_TESTING)
    assert approved.state == IN_SCOPE
    assert "human:richy" in approved.rationale


def test_submission_approval_cannot_be_granted(workspace) -> None:
    """SAMARITAN must never be able to approve its own report submission."""
    from samaritan.errors import ScopeBlockedError
    from samaritan.security.scope import REPORT_SUBMISSION

    settings, db, engine = workspace
    gate = ScopeGate(db, ProgramStore(db, allow_network=False))
    audit = engine.create_audit("submission gate")
    with pytest.raises(ScopeBlockedError):
        gate.grant_approval(
            audit["id"], REPORT_SUBMISSION, "pol_x", granted_by="human:richy"
        )


# --------------------------------------------------------------- full lifecycle
def test_lifecycle_reaches_confirmed_with_real_evidence(workspace, analysed) -> None:
    settings, db, engine = workspace
    audit, findings = analysed
    finding = findings[0]

    # An impact id that does not exist in the snapshot must be refused.
    profile = parse_immunefi_page(
        POLICY_FIXTURE.read_text(encoding="utf-8", errors="replace"),
        "https://immunefi.com/bug-bounty/ssvnetwork/scope/",
    )
    store = ProgramStore(db, allow_network=False)
    snapshot = store.save_snapshot(profile, "policy capture", "COMPLETE")

    finding = engine.findings.transition(
        finding.id, "IN_SCOPE", actor="human:richy", reason="listed contract"
    )
    assert finding.state == "IN_SCOPE"

    # The harness runs before the state moves: LOCALLY_REPRODUCED itself is gated
    # on a demonstrated run, so evidence must exist first.
    poc = PocLab(settings.paths.artifacts / "poc", engine.findings, sys.executable)
    run = poc.run(finding.id)
    assert run["outcome"] in {"DEMONSTRATED", "NOT_DEMONSTRATED", "INCONCLUSIVE"}
    assert run["engine"] in {"python", "forge"}
    assert poc.engines()["python"]["available"] is True

    official = profile.impacts[0]
    engine.findings.set_impact(
        finding.id, official.description, official.id, official.severity, snapshot.id
    )
    mapped = engine.findings.get(finding.id)
    assert mapped.impact_label == official.description
    assert mapped.impact_severity == official.severity

    engine.findings.transition(
        finding.id, "LOCALLY_REPRODUCED", actor="human:richy", reason="harness ran"
    )
    review_id = engine.findings.add_review(
        finding.id, "human:reviewer", "CONFIRMED", "Reproduced independently."
    )
    assert review_id
    confirmed = engine.findings.transition(
        finding.id, "CONFIRMED", actor="human:richy", reason="evidence complete"
    )
    assert confirmed.state == "CONFIRMED"

    reports = ReportStore(db, engine.findings, settings.paths.reports)
    outputs = reports.generate_finding(
        finding.audit_id, finding.id, formats=("md", "html", "json", "pdf")
    )
    assert len(outputs["files"]) == 4
    assert outputs["validation"]["ok"] is True
    assert outputs["validation"]["gaps"] == []


def test_no_reproduction_state_without_a_demonstrated_run(workspace, analysed) -> None:
    """The central safety property: a claim cannot advance on assertion alone."""
    from samaritan.errors import ConflictError

    settings, db, engine = workspace
    audit, findings = analysed
    finding = findings[0]
    engine.findings.transition(finding.id, "IN_SCOPE", actor="human:richy", reason="scope")

    # No harness run exists yet, so the reproduced state is refused...
    with pytest.raises(ConflictError):
        engine.findings.transition(
            finding.id, "LOCALLY_REPRODUCED", actor="human:richy", reason="skipping the harness"
        )
    assert engine.findings.get(finding.id).state == "IN_SCOPE"

    # ...and skipping straight to CONFIRMED is not even a legal edge.
    with pytest.raises(ConflictError):
        engine.findings.transition(
            finding.id, "CONFIRMED", actor="human:richy", reason="no evidence"
        )
    assert engine.findings.get(finding.id).state == "IN_SCOPE"
    assert engine.findings.poc_runs(finding.id) == []


def test_transition_history_is_append_only(workspace, analysed) -> None:
    settings, db, engine = workspace
    audit, findings = analysed
    finding = findings[0]
    before = engine.findings.transitions(finding.id)
    engine.findings.transition(finding.id, "IN_SCOPE", actor="human:richy", reason="scope")
    after = engine.findings.transitions(finding.id)
    assert len(after) == len(before) + 1
    # Earlier records are untouched.
    assert [t["id"] for t in after[: len(before)]] == [t["id"] for t in before]


def test_all_ten_agents_ran_or_fell_back(workspace, analysed) -> None:
    settings, db, engine = workspace
    audit, _ = analysed
    runs = db.query("SELECT agent, status FROM agent_runs WHERE audit_id = ?", (audit["id"],))
    assert runs, "the orchestrator must record every agent invocation"
    registered = set(REGISTRY)
    for run in runs:
        assert run["agent"] in registered
        assert run["status"] not in {"", None}


def test_audit_run_is_idempotent(workspace, analysed) -> None:
    """Re-running must not duplicate findings for the same source location."""
    settings, db, engine = workspace
    audit, findings = analysed
    count = len(findings)
    engine.run(audit["id"])
    assert len(engine.findings.list(audit["id"])) == count


# ------------------------------------------------------------- poc run fidelity
def test_poc_run_records_engine_output_and_caveat(workspace, analysed) -> None:
    """DEFECT REG-005: poc_runs() dropped engine, output and the honest caveat."""
    settings, db, engine = workspace
    audit, findings = analysed
    finding = findings[0]
    engine.findings.transition(finding.id, "IN_SCOPE", actor="human:richy", reason="scope")

    poc = PocLab(settings.paths.artifacts / "poc", engine.findings, sys.executable)
    poc.run(finding.id)

    runs = engine.findings.poc_runs(finding.id)
    assert runs
    run = runs[0]
    assert run["engine"] in {"python", "forge"}
    assert run["scenario"], "the scenario that was executed must be recorded"
    assert run["command"], "the exact command must be reproducible"
    assert run["caveat"], "a non-forge run must carry its limitation"
    assert run["stdout"].strip(), "real output must be retained"
    assert isinstance(run["environment"], dict)


def test_poc_lab_refuses_unknown_technical_class(workspace) -> None:
    settings, db, engine = workspace
    audit = engine.create_audit("unknown class")
    engine.repos.ingest_local(audit["id"], SSV_REPO)
    created = engine.findings.create(
        audit["id"],
        "invented class",
        technical_class="not-a-real-class",
        file="contracts/X.sol",
        function="X.f",
        line_start=1,
        line_end=1,
        created_by="human:richy",
    )
    poc = PocLab(settings.paths.artifacts / "poc", engine.findings, sys.executable)
    result = poc.run(created.id)
    assert result["outcome"] == "BLOCKED"
    # A blocked run must record why, so the UI can explain itself.
    assert result.get("blocked_reason") or result.get("plan", {}).get("blocked_reason")


# ---------------------------------------------------------------- report label
def test_report_header_names_the_program(workspace, analysed) -> None:
    """DEFECT REG-006: the header printed a raw pol_... snapshot id."""
    settings, db, engine = workspace
    audit, findings = analysed
    finding = findings[0]

    profile = parse_immunefi_page(
        POLICY_FIXTURE.read_text(encoding="utf-8", errors="replace"),
        "https://immunefi.com/bug-bounty/ssvnetwork/scope/",
    )
    store = ProgramStore(db, allow_network=False)
    snapshot = store.save_snapshot(profile, "policy capture", "COMPLETE")
    db.execute(
        "UPDATE audits SET program_id = ? WHERE id = ?", (snapshot.id, audit["id"])
    )

    reports = ReportStore(db, engine.findings, settings.paths.reports)
    outputs = reports.generate_finding(audit["id"], finding.id, formats=("md",))
    path = Path(outputs["files"][0]["path"])
    text = path.read_text(encoding="utf-8")
    assert "SSV Network" in text
    assert f"| Platform / program | {snapshot.id} |" not in text


def test_report_never_claims_confirmation_without_evidence(workspace, analysed) -> None:
    settings, db, engine = workspace
    audit, findings = analysed
    reports = ReportStore(db, engine.findings, settings.paths.reports)
    outputs = reports.generate_finding(audit["id"], findings[0].id, formats=("md",))
    validation = outputs["validation"]
    assert validation["ok"] is False
    assert validation["gaps"], "an unconfirmed finding must report its gaps"


def test_finding_without_impact_is_refused_by_the_gate(workspace, analysed) -> None:
    from samaritan.errors import ConflictError

    settings, db, engine = workspace
    audit, findings = analysed
    finding = findings[0]
    engine.findings.transition(finding.id, "IN_SCOPE", actor="human:richy", reason="scope")
    with pytest.raises(ConflictError):
        engine.findings.transition(
            finding.id, "CONFIRMED", actor="human:richy", reason="no impact mapping"
        )


# ------------------------------------------------------------------ finding store
def test_self_review_is_impossible(workspace, analysed) -> None:
    from samaritan.errors import ConflictError

    settings, db, engine = workspace
    audit, findings = analysed
    finding = findings[0]
    with pytest.raises(ConflictError):
        engine.findings.add_review(finding.id, finding.created_by, "CONFIRMED", "self")


def test_evidence_tampering_is_detected(workspace, analysed) -> None:
    settings, db, engine = workspace
    audit, findings = analysed
    finding = findings[0]
    evidence = engine.findings.evidence_for(finding.id)
    assert evidence
    record = evidence[0]
    assert engine.findings.verify_evidence(record["id"]) is True

    # Rewriting the stored digest must be detectable.
    db.execute("UPDATE evidence SET sha256 = ? WHERE id = ?", ("0" * 64, record["id"]))
    assert engine.findings.verify_evidence(record["id"]) is False


def test_unknown_finding_id_raises(workspace) -> None:
    from samaritan.errors import NotFoundError

    settings, db, engine = workspace
    with pytest.raises(NotFoundError):
        engine.findings.get("fnd_missing")


# ------------------------------------------------- REG-014: actor gate on approval
def _confirmed_finding(engine):
    """Drive one finding to CONFIRMED, satisfying the evidence gate honestly.

    LOCALLY_REPRODUCED and CONFIRMED both require a DEMONSTRATED PoC run, so the helper
    records one rather than weakening the gate the test is meant to exercise.
    """
    audit = engine.create_audit("actor gate")
    finding = engine.findings.create(
        audit["id"], "tx.origin authorization", technical_class="tx-origin-authorization",
        file="C.sol", line_start=1, created_by="agent:SOLIDITY_AUDITOR",
    )
    # Use the real recording path rather than hand-writing a row: it owns the schema and
    # applies redaction, so the fixture cannot drift from production storage.
    engine.findings.record_poc(
        finding.id,
        command="poc_scenario.py",
        workdir=str(engine.settings.paths.artifacts),
        exit_code=0,
        stdout="SAMARITAN_POC_RESULT: DEMONSTRATED",
        stderr="",
        duration_ms=12,
        outcome="DEMONSTRATED",
        environment={"engine": "python"},
    )
    engine.findings.transition(finding.id, "IN_SCOPE", actor="human:richy")
    engine.findings.transition(finding.id, "LOCALLY_REPRODUCED", actor="human:richy")
    engine.findings.transition(finding.id, "CONFIRMED", actor="human:richy")
    return finding


def test_reg014_agent_cannot_approve_its_own_submission(workspace) -> None:
    """REG-014: APPROVED_FOR_SUBMISSION and SUBMITTED carried no actor check.

    CONFIRMED already required a human actor, but the two states that actually authorize
    a report to leave the machine accepted any actor - so an ``agent:*`` identity could
    walk REPORT_DRAFTED -> APPROVED_FOR_SUBMISSION -> SUBMITTED and approve its own work.
    """
    from samaritan.errors import ConflictError

    settings, db, engine = workspace
    finding = _confirmed_finding(engine)
    engine.findings.transition(finding.id, "REPORT_DRAFTED", actor="human:richy")

    for agent_actor in ("agent:auto", "agent:SOLIDITY_AUDITOR", "system", "pipeline"):
        with pytest.raises(ConflictError, match="explicit human decision"):
            engine.findings.transition(
                finding.id, "APPROVED_FOR_SUBMISSION", actor=agent_actor
            )

    # The finding must still be sitting where it was: a refused transition changes nothing.
    assert engine.findings.get(finding.id).state == "REPORT_DRAFTED"

    # A human can approve, and only then can SUBMITTED be reached.
    approved = engine.findings.transition(
        finding.id, "APPROVED_FOR_SUBMISSION", actor="human:richy"
    )
    assert approved.state == "APPROVED_FOR_SUBMISSION"

    with pytest.raises(ConflictError, match="explicit human decision"):
        engine.findings.transition(finding.id, "SUBMITTED", actor="agent:auto")

    submitted = engine.findings.transition(finding.id, "SUBMITTED", actor="human:richy")
    assert submitted.state == "SUBMITTED"


def test_reg014_reviewer_actor_is_accepted(workspace) -> None:
    """The gate must recognize a genuine reviewer, not only the literal word 'human'."""
    settings, db, engine = workspace
    finding = _confirmed_finding(engine)
    engine.findings.transition(finding.id, "REPORT_DRAFTED", actor="human:richy")
    approved = engine.findings.transition(
        finding.id, "APPROVED_FOR_SUBMISSION", actor="reviewer:independent-auditor"
    )
    assert approved.state == "APPROVED_FOR_SUBMISSION"
