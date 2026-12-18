"""Finding lifecycle, evidence integrity and human review.

State transitions are enumerated and enforced; a scanner or model output can
never move a finding to CONFIRMED. Every transition is append-only and audited,
and evidence is stored with a SHA-256 digest.
"""

from __future__ import annotations

import builtins
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..database import Database
from ..errors import ConflictError, NotFoundError, ValidationError
from ..security.paths import resolve_within
from ..security.redaction import redact_text
from ..utils import new_id, sha256_text, utc_now

NEW = "NEW"
TRIAGED = "TRIAGED"
NEEDS_INVESTIGATION = "NEEDS_INVESTIGATION"
IN_SCOPE = "IN_SCOPE"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
LOCALLY_REPRODUCED = "LOCALLY_REPRODUCED"
CONFIRMED = "CONFIRMED"
FALSE_POSITIVE = "FALSE_POSITIVE"
DUPLICATE_SUSPECTED = "DUPLICATE_SUSPECTED"
REPORT_DRAFTED = "REPORT_DRAFTED"
HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"
APPROVED_FOR_SUBMISSION = "APPROVED_FOR_SUBMISSION"
SUBMITTED = "SUBMITTED"
CLOSED = "CLOSED"

STATES = (
    NEW, TRIAGED, NEEDS_INVESTIGATION, IN_SCOPE, OUT_OF_SCOPE, LOCALLY_REPRODUCED,
    CONFIRMED, FALSE_POSITIVE, DUPLICATE_SUSPECTED, REPORT_DRAFTED,
    HUMAN_REVIEW_REQUIRED, APPROVED_FOR_SUBMISSION, SUBMITTED, CLOSED,
)

TERMINAL_STATES = {FALSE_POSITIVE, CLOSED}
ACTIVE_STATES = tuple(s for s in STATES if s not in TERMINAL_STATES)

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    NEW: frozenset({TRIAGED, NEEDS_INVESTIGATION, IN_SCOPE, OUT_OF_SCOPE, FALSE_POSITIVE, DUPLICATE_SUSPECTED, CLOSED}),
    TRIAGED: frozenset({NEEDS_INVESTIGATION, IN_SCOPE, OUT_OF_SCOPE, FALSE_POSITIVE, DUPLICATE_SUSPECTED, CLOSED}),
    NEEDS_INVESTIGATION: frozenset({TRIAGED, IN_SCOPE, OUT_OF_SCOPE, LOCALLY_REPRODUCED, FALSE_POSITIVE, HUMAN_REVIEW_REQUIRED, CLOSED}),
    IN_SCOPE: frozenset({NEEDS_INVESTIGATION, LOCALLY_REPRODUCED, FALSE_POSITIVE, OUT_OF_SCOPE, DUPLICATE_SUSPECTED, HUMAN_REVIEW_REQUIRED, CLOSED}),
    OUT_OF_SCOPE: frozenset({NEEDS_INVESTIGATION, IN_SCOPE, FALSE_POSITIVE, CLOSED}),
    LOCALLY_REPRODUCED: frozenset({CONFIRMED, NEEDS_INVESTIGATION, FALSE_POSITIVE, HUMAN_REVIEW_REQUIRED, CLOSED}),
    CONFIRMED: frozenset({REPORT_DRAFTED, HUMAN_REVIEW_REQUIRED, FALSE_POSITIVE, CLOSED}),
    HUMAN_REVIEW_REQUIRED: frozenset({CONFIRMED, FALSE_POSITIVE, REPORT_DRAFTED, NEEDS_INVESTIGATION, CLOSED}),
    REPORT_DRAFTED: frozenset({APPROVED_FOR_SUBMISSION, HUMAN_REVIEW_REQUIRED, CONFIRMED, FALSE_POSITIVE, CLOSED}),
    APPROVED_FOR_SUBMISSION: frozenset({SUBMITTED, REPORT_DRAFTED, CLOSED}),
    SUBMITTED: frozenset({CLOSED}),
    FALSE_POSITIVE: frozenset({NEEDS_INVESTIGATION, CLOSED}),
    DUPLICATE_SUSPECTED: frozenset({CLOSED, FALSE_POSITIVE, NEEDS_INVESTIGATION}),
    CLOSED: frozenset(),
}

REQUIRES_POC = {LOCALLY_REPRODUCED, CONFIRMED}

# States that authorize leaving this machine. Reaching one of these is a human decision:
# an agent that discovered a finding must not be the one that clears it for submission.
# CONFIRMED already demanded a human; APPROVED_FOR_SUBMISSION and SUBMITTED did not, which
# meant an actor named `agent:*` could approve its own report end to end.
REQUIRES_HUMAN_APPROVAL = {CONFIRMED, APPROVED_FOR_SUBMISSION, SUBMITTED}


@dataclass
class Finding:
    id: str
    audit_id: str
    title: str
    state: str
    technical_class: str
    severity: str
    confidence: str
    impact_label: str
    impact_id: str
    impact_severity: str
    impact_snapshot_id: str
    scope_decision_id: str
    file: str
    function: str
    line_start: int | None
    line_end: int | None
    root_cause: str
    description: str
    preconditions: str
    remediation: str
    duplicate_of: str
    created_by: str
    created_at: str
    updated_at: str

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> Finding:
        return cls(**{k: row[k] for k in cls.__dataclass_fields__})

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class FindingStore:
    def __init__(self, db: Database, artifact_dir: Path) -> None:
        self.db = db
        self.artifact_dir = Path(artifact_dir)

    # ------------------------------------------------------------------ create
    def create(
        self,
        audit_id: str,
        title: str,
        *,
        technical_class: str = "",
        severity: str = "UNRATED",
        confidence: str = "LOW",
        file: str = "",
        function: str = "",
        line_start: int | None = None,
        line_end: int | None = None,
        root_cause: str = "",
        description: str = "",
        preconditions: str = "",
        remediation: str = "",
        created_by: str = "system",
        scope_decision_id: str = "",
    ) -> Finding:
        if not title.strip():
            raise ValidationError("A finding requires a title")
        self.db.require("audits", audit_id)
        now = utc_now()
        finding_id = new_id("fnd")
        self.db.insert(
            "findings",
            {
                "id": finding_id,
                "audit_id": audit_id,
                "title": title.strip()[:300],
                "state": NEW,
                "technical_class": technical_class,
                "severity": severity.upper(),
                "confidence": confidence.upper(),
                "impact_label": "",
                "impact_id": "",
                "impact_severity": "",
                "impact_snapshot_id": "",
                "scope_decision_id": scope_decision_id,
                "file": file,
                "function": function,
                "line_start": line_start,
                "line_end": line_end,
                "root_cause": root_cause,
                "description": description,
                "preconditions": preconditions,
                "remediation": remediation,
                "duplicate_of": "",
                "created_by": created_by,
                "created_at": now,
                "updated_at": now,
            },
        )
        self.db.insert(
            "finding_transitions",
            {
                "finding_id": finding_id,
                "from_state": "",
                "to_state": NEW,
                "actor": created_by,
                "reason": "created",
                "created_at": now,
            },
        )
        self.db.record_event(
            "finding", finding_id, "created", {"title": title, "by": created_by}, audit_id=audit_id
        )
        return self.get(finding_id)

    # ------------------------------------------------------------------- read
    def get(self, finding_id: str) -> Finding:
        row = self.db.require("findings", finding_id)
        return Finding.from_row(row)

    def list(self, audit_id: str | None = None, state: str | None = None) -> builtins.list[Finding]:
        sql = "SELECT * FROM findings"
        clauses, params = [], []
        if audit_id:
            clauses.append("audit_id = ?")
            params.append(audit_id)
        if state:
            clauses.append("state = ?")
            params.append(state)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        # Highest-value work first: severity, then confidence, then recency. A hunter
        # opening an audit needs the findings worth reproducing at the top, not the
        # order the analyzer happened to emit them. Creation order breaks ties so
        # the listing is stable.
        sql += (
            " ORDER BY CASE severity WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1"
            " WHEN 'LOW' THEN 2 WHEN 'UNRATED' THEN 3 ELSE 4 END,"
            " CASE confidence WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1"
            " WHEN 'LOW' THEN 2 ELSE 3 END, created_at, id"
        )
        return [Finding.from_row(r) for r in self.db.query(sql, params)]

    def transitions(self, finding_id: str) -> builtins.list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM finding_transitions WHERE finding_id = ? ORDER BY id", (finding_id,)
        )

    # ------------------------------------------------------------- transitions
    def transition(
        self, finding_id: str, to_state: str, actor: str = "system", reason: str = ""
    ) -> Finding:
        finding = self.get(finding_id)
        if to_state not in STATES:
            raise ValidationError(f"Unknown finding state: {to_state!r}")
        if to_state == finding.state:
            return finding
        allowed = ALLOWED_TRANSITIONS[finding.state]
        if to_state not in allowed:
            raise ConflictError(
                f"Illegal transition {finding.state} -> {to_state} for {finding_id}"
            )
        if to_state in REQUIRES_POC:
            verifications = self.db.query(
                "SELECT outcome FROM poc_runs WHERE finding_id = ? AND outcome = 'DEMONSTRATED'",
                (finding_id,),
            )
            if not verifications:
                raise ConflictError(
                    f"{finding_id} cannot become {to_state}: no local PoC run has demonstrated "
                    "the claimed behaviour."
                )
        if to_state in REQUIRES_HUMAN_APPROVAL and not actor.lower().startswith(
            ("human", "reviewer")
        ):
            raise ConflictError(
                f"{to_state} requires an explicit human decision; actor {actor!r} is not "
                "a human or reviewer. An agent cannot approve its own finding for "
                "submission."
            )
        # The state change, its audit row and its event must be one atomic unit:
        # previously a crash between them left a finding in the new state with no
        # transition record.
        with self.db.transaction():
            self.db.execute(
                "UPDATE findings SET state = ?, updated_at = ? WHERE id = ?",
                (to_state, utc_now(), finding_id),
            )
            self.db.insert(
                "finding_transitions",
                {
                    "finding_id": finding_id,
                    "from_state": finding.state,
                    "to_state": to_state,
                    "actor": actor,
                    "reason": reason,
                    "created_at": utc_now(),
                },
            )
            self.db.record_event(
                "finding", finding_id, "transition",
                {"from": finding.state, "to": to_state, "actor": actor, "reason": reason},
                audit_id=finding.audit_id,
            )
        return self.get(finding_id)

    def update(self, finding_id: str, **fields: Any) -> Finding:
        editable = {
            "title", "technical_class", "severity", "confidence", "impact_label", "impact_id",
            "impact_severity", "impact_snapshot_id", "scope_decision_id", "file", "function",
            "line_start", "line_end", "root_cause", "description", "preconditions", "remediation",
            "duplicate_of",
        }
        unknown = set(fields) - editable
        if unknown:
            raise ValidationError(f"Fields are not editable: {sorted(unknown)}")
        if not fields:
            return self.get(finding_id)
        # Column names come from the `editable` allowlist above; values stay bound.
        assignments = ", ".join(f"{key} = ?" for key in fields)
        params = list(fields.values()) + [utc_now(), finding_id]
        self.db.execute(
            f"UPDATE findings SET {assignments}, updated_at = ? WHERE id = ?",  # noqa: S608
            params,
        )
        self.db.record_event("finding", finding_id, "updated", {"fields": sorted(fields)})
        return self.get(finding_id)

    def set_impact(
        self, finding_id: str, mapping: str, impact_id: str, severity: str, snapshot_id: str
    ) -> Finding:
        """Record the exact program impact wording a finding maps to.

        `mapping` is the verbatim policy text. Passing a ProgramProfile here would be
        silently coerced into a JSON blob by sqlite and corrupt the report, so the
        type is checked rather than trusted.
        """
        if not isinstance(mapping, str) or not mapping.strip():
            raise ValidationError(
                "Impact mapping must be the verbatim policy wording, got "
                f"{type(mapping).__name__}"
            )
        if not isinstance(severity, str):
            raise ValidationError("Impact severity must be a string")
        return self.update(
            finding_id,
            impact_label=mapping.strip(),
            impact_id=impact_id,
            impact_severity=severity,
            impact_snapshot_id=snapshot_id,
        )

    # ---------------------------------------------------------------- evidence
    def add_evidence(
        self,
        audit_id: str,
        finding_id: str | None,
        kind: str,
        label: str,
        content: str = "",
        path: Path | None = None,
    ) -> dict[str, Any]:
        if path is not None:
            # Only the basename is honoured, so evidence can never escape the
            # artifact directory via traversal or an absolute path.
            resolved = resolve_within(self.artifact_dir, Path(path).name)
            resolved.parent.mkdir(parents=True, exist_ok=True)
            if content:
                resolved.write_text(content, encoding="utf-8")
            stored_path = str(resolved)
        else:
            stored_path = ""
        payload = redact_text(content) if kind != "raw_tool_output" else content
        digest = sha256_text(payload)
        evidence_id = new_id("evd")
        self.db.insert(
            "evidence",
            {
                "id": evidence_id,
                "audit_id": audit_id,
                "finding_id": finding_id,
                "kind": kind,
                "label": label[:200],
                "path": stored_path,
                "content": payload,
                "sha256": digest,
                "size": len(payload.encode("utf-8")),
                "created_at": utc_now(),
            },
        )
        self.db.record_event(
            "evidence", evidence_id, "captured",
            {"kind": kind, "label": label, "sha256": digest}, audit_id=audit_id,
        )
        return {
            "id": evidence_id,
            "kind": kind,
            "label": label,
            "sha256": digest,
            "size": len(payload.encode("utf-8")),
            "path": stored_path,
        }

    def evidence_for(self, finding_id: str) -> builtins.list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, finding_id, kind, label, sha256, size, created_at, path FROM evidence "
            "WHERE finding_id = ? ORDER BY created_at",
            (finding_id,),
        )

    def evidence_bundle(self, audit_id: str) -> builtins.list[dict[str, Any]]:
        return self.db.query(
            "SELECT id, finding_id, kind, label, sha256, size, created_at FROM evidence "
            "WHERE audit_id = ? ORDER BY created_at",
            (audit_id,),
        )

    def verify_evidence(self, evidence_id: str) -> bool:
        row = self.db.query_one("SELECT content, sha256 FROM evidence WHERE id = ?", (evidence_id,))
        if row is None:
            raise NotFoundError(f"Evidence not found: {evidence_id}")
        return sha256_text(row["content"]) == row["sha256"]

    # --------------------------------------------------------------- PoC runs
    def record_poc(
        self,
        finding_id: str,
        command: str,
        workdir: str,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        duration_ms: int,
        outcome: str,
        environment: dict[str, Any] | None = None,
    ) -> str:
        if outcome not in {"DEMONSTRATED", "NOT_DEMONSTRATED", "INCONCLUSIVE", "BLOCKED", "ERROR"}:
            raise ValidationError(f"Unknown PoC outcome: {outcome!r}")
        finding = self.get(finding_id)
        run_id = new_id("poc")
        self.db.insert(
            "poc_runs",
            {
                "id": run_id,
                "finding_id": finding_id,
                "command": command,
                "workdir": workdir,
                "exit_code": exit_code,
                "stdout": redact_text(stdout)[:60000],
                "stderr": redact_text(stderr)[:60000],
                "duration_ms": duration_ms,
                "outcome": outcome,
                "environment": __import__("json").dumps(environment or {}, default=str),
                "created_at": utc_now(),
            },
        )
        self.db.record_event(
            "poc_run", run_id, outcome, {"finding": finding_id, "command": command},
            audit_id=finding.audit_id,
        )
        return run_id

    def poc_runs(self, finding_id: str) -> builtins.list[dict[str, Any]]:
        """Every recorded run, with the engine and output needed to cite it.

        The engine and its caveat live in `environment`; a run without them cannot be
        honestly described in a report, so they are returned rather than dropped.
        """
        rows = self.db.query(
            "SELECT id, finding_id, command, workdir, exit_code, stdout, stderr, outcome, "
            "duration_ms, environment, created_at FROM poc_runs "
            "WHERE finding_id = ? ORDER BY created_at",
            (finding_id,),
        )
        for row in rows:
            raw = row.get("environment")
            try:
                row["environment"] = json.loads(raw) if isinstance(raw, str) else (raw or {})
            except (json.JSONDecodeError, TypeError):
                row["environment"] = {}
            row["engine"] = row["environment"].get("engine", "")
            row["scenario"] = row["environment"].get("scenario", "")
            row["caveat"] = row["environment"].get("caveat", "")
        return rows

    # ---------------------------------------------------------------- reviews
    def add_review(self, finding_id: str, reviewer: str, verdict: str, rationale: str) -> str:
        if verdict not in {"CONFIRMED", "REJECTED", "NEEDS_MORE_EVIDENCE", "INCONCLUSIVE"}:
            raise ValidationError(f"Unknown review verdict: {verdict!r}")
        finding = self.get(finding_id)
        if reviewer == finding.created_by:
            raise ConflictError(
                "An independent reviewer must differ from the agent that created the finding"
            )
        review_id = new_id("rev")
        self.db.insert(
            "reviews",
            {
                "id": review_id,
                "finding_id": finding_id,
                "reviewer": reviewer,
                "verdict": verdict,
                "rationale": redact_text(rationale),
                "created_at": utc_now(),
            },
        )
        self.db.record_event(
            "review", review_id, verdict, {"finding": finding_id, "reviewer": reviewer},
            audit_id=finding.audit_id,
        )
        return review_id

    def reviews(self, finding_id: str) -> builtins.list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM reviews WHERE finding_id = ? ORDER BY created_at", (finding_id,)
        )
