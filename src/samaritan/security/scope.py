"""The central scope and authorization gate.

Every external-testing action must pass through :class:`ScopeGate`. The default
outcome for anything ambiguous, silent, stale or contradictory is BLOCKED.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..bounty.program import ProgramStore, SnapshotView, snapshot_age_days
from ..database import Database
from ..errors import ScopeBlockedError, ValidationError
from ..utils import new_id, utc_now

IN_SCOPE = "IN_SCOPE"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
UNCLEAR = "UNCLEAR_REQUIRES_HUMAN_REVIEW"

LOCAL_ANALYSIS = "LOCAL_SOURCE_ANALYSIS"
EXTERNAL_TESTING = "EXTERNAL_TESTING"

# Subject sentinel used when the thing under analysis is the pinned source tree
# itself rather than one named on-chain asset. Scope of a named asset is a
# different question and must not be waved through by the same branch.
SOURCE_SUBJECT = "local-source"
POLICY_RETRIEVAL = "POLICY_RETRIEVAL"
SOURCE_RETRIEVAL = "SOURCE_RETRIEVAL"
REPORT_SUBMISSION = "REPORT_SUBMISSION"

MAX_SNAPSHOT_AGE_DAYS = 30.0

ACTIVITY_KINDS = (LOCAL_ANALYSIS, EXTERNAL_TESTING, POLICY_RETRIEVAL, SOURCE_RETRIEVAL, REPORT_SUBMISSION)


@dataclass
class ScopeDecision:
    id: str
    state: str
    asset: str
    activity: str
    rationale: str
    policy_excerpt: str
    source_url: str
    snapshot_id: str
    reviewer: str

    @property
    def allowed(self) -> bool:
        return self.state == IN_SCOPE

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class ScopeGate:
    def __init__(self, db: Database, programs: ProgramStore) -> None:
        self.db = db
        self.programs = programs

    def _record(
        self,
        audit_id: str,
        snapshot: SnapshotView,
        asset: str,
        activity: str,
        state: str,
        rationale: str,
        policy_excerpt: str = "",
        reviewer: str = "system",
    ) -> ScopeDecision:
        decision = ScopeDecision(
            id=new_id("scp"),
            state=state,
            asset=asset,
            activity=activity,
            rationale=rationale,
            policy_excerpt=policy_excerpt,
            source_url=snapshot.source_url,
            snapshot_id=snapshot.id,
            reviewer=reviewer,
        )
        self.db.insert(
            "scope_decisions",
            {
                "id": decision.id,
                "audit_id": audit_id,
                "policy_snapshot_id": snapshot.id,
                "asset": asset,
                "activity": activity,
                "state": state,
                "rationale": rationale,
                "policy_excerpt": policy_excerpt,
                "source_url": snapshot.source_url,
                "reviewer": reviewer,
                "created_at": utc_now(),
            },
        )
        self.db.record_event(
            "scope_decision", decision.id, "evaluated",
            {"asset": asset, "activity": activity, "state": state}, audit_id=audit_id,
        )
        return decision

    def evaluate(
        self,
        audit_id: str,
        snapshot: SnapshotView | None,
        asset: str,
        activity: str,
        reviewer: str = "system",
    ) -> ScopeDecision:
        if activity not in ACTIVITY_KINDS:
            raise ValidationError(f"Unknown activity kind: {activity!r}")
        if snapshot is None:
            raise ValidationError("A policy snapshot is required before evaluating scope")

        excerpt = self._policy_excerpt(snapshot, asset)
        if snapshot.status == "UNAVAILABLE":
            return self._record(
                audit_id, snapshot, asset, activity, OUT_OF_SCOPE,
                "The program policy snapshot is UNAVAILABLE; the gate defaults to blocked.",
                excerpt, reviewer,
            )
        if snapshot.status == "PARTIAL" and activity != LOCAL_ANALYSIS:
            return self._record(
                audit_id, snapshot, asset, activity, UNCLEAR,
                "The program policy snapshot is PARTIAL, so scope for this activity cannot be "
                "established from recorded evidence.",
                excerpt, reviewer,
            )
        age = snapshot_age_days(snapshot)
        if age > MAX_SNAPSHOT_AGE_DAYS and activity != LOCAL_ANALYSIS:
            return self._record(
                audit_id, snapshot, asset, activity, UNCLEAR,
                f"The policy snapshot is {age:.1f} days old (limit "
                f"{MAX_SNAPSHOT_AGE_DAYS:.0f}); refresh it before relying on it.",
                excerpt, reviewer,
            )

        # Local analysis never requires live authorization, but it still must be
        # analysis of the program: a named asset the policy does not list is held
        # for a human rather than reported as in scope.
        if activity == LOCAL_ANALYSIS:
            if asset.lower() == SOURCE_SUBJECT:
                return self._record(
                    audit_id, snapshot, asset, activity, IN_SCOPE,
                    "Local analysis of the pinned, lawfully obtained source tree. No "
                    "external interaction is performed; the program asset list is not "
                    "consulted because no named asset is touched.",
                    "Local analysis covers the pinned source tree only.", reviewer,
                )
            listed = [a for a in snapshot.profile.assets if a.lower() == asset.lower()]
            if listed:
                return self._record(
                    audit_id, snapshot, asset, activity, IN_SCOPE,
                    "The asset is listed in scope and local analysis performs no external "
                    "interaction.",
                    excerpt, reviewer,
                )
            if not snapshot.profile.assets:
                return self._record(
                    audit_id, snapshot, asset, activity, UNCLEAR,
                    "The snapshot contains no machine-readable asset list, so it cannot be "
                    "shown that this asset belongs to the program.",
                    excerpt, reviewer,
                )
            return self._record(
                audit_id, snapshot, asset, activity, UNCLEAR,
                "The asset is not listed in the recorded program scope. Local analysis is "
                "held for human review rather than treated as authorized.",
                excerpt, reviewer,
            )
        if activity in {POLICY_RETRIEVAL, SOURCE_RETRIEVAL}:
            return self._record(
                audit_id, snapshot, asset, activity, IN_SCOPE,
                f"{activity} of public material only; no project data is transmitted.",
                excerpt, reviewer,
            )
        if activity == REPORT_SUBMISSION:
            return self._record(
                audit_id, snapshot, asset, activity, UNCLEAR,
                "SAMARITAN never submits reports. Submission is performed manually by the "
                "researcher after review.",
                excerpt, reviewer,
            )

        # External testing: must be an explicitly listed in-scope asset.
        matched = [a for a in snapshot.profile.assets if a.lower() == asset.lower()]
        repo_match = [
            r for r in snapshot.profile.repositories if asset.lower() in r.lower()
        ]
        if not matched and not repo_match:
            return self._record(
                audit_id, snapshot, asset, activity, OUT_OF_SCOPE,
                "The asset is not listed in the recorded program scope, so external testing "
                "is blocked by default.",
                excerpt, reviewer,
            )
        approval = self.db.query_one(
            "SELECT id, granted_by FROM approvals WHERE audit_id = ? AND action = ? AND subject = ?",
            (audit_id, EXTERNAL_TESTING, asset),
        )
        if approval is None:
            return self._record(
                audit_id, snapshot, asset, activity, UNCLEAR,
                "The asset is in scope, but no human approval for external testing is recorded.",
                excerpt, reviewer,
            )
        return self._record(
            audit_id, snapshot, asset, activity, IN_SCOPE,
            f"The asset is listed in scope and external testing was approved by "
            f"{approval['granted_by']}.",
            excerpt, reviewer,
        )

    @staticmethod
    def _policy_excerpt(snapshot: SnapshotView, asset: str) -> str:
        profile = snapshot.profile
        needle = asset.lower()
        if any(a.lower() == needle for a in profile.assets):
            return f"Asset {asset} is listed among the program's in-scope assets."
        if asset.lower() == SOURCE_SUBJECT:
            return "The subject is the pinned source tree, which is not an on-chain asset."
        if not profile.assets:
            return "The snapshot contains no machine-readable asset list."
        return f"Asset {asset} does not appear in the recorded in-scope asset list."

    def require(
        self,
        audit_id: str,
        snapshot: SnapshotView | None,
        asset: str,
        activity: str,
        reviewer: str = "system",
    ) -> ScopeDecision:
        decision = self.evaluate(audit_id, snapshot, asset, activity, reviewer)
        if not decision.allowed:
            raise ScopeBlockedError(
                f"{activity} on {asset} is blocked: {decision.state}",
                decision_id=decision.id,
                rationale=decision.rationale,
            )
        return decision

    def grant_approval(
        self, audit_id: str, action: str, subject: str, granted_by: str, note: str = ""
    ) -> str:
        if action == REPORT_SUBMISSION:
            raise ScopeBlockedError("SAMARITAN does not accept submission approvals")
        if action not in ACTIVITY_KINDS:
            raise ValidationError(f"Unknown activity kind for approval: {action!r}")
        if not subject.strip():
            raise ValidationError("An approval must name the asset or subject it covers")
        # An approval is a human decision. Previously any non-empty string (including
        # "agent:SOLIDITY_AUDITOR") was accepted, so an agent could approve external
        # testing for itself.
        if not granted_by.strip().lower().startswith(("human", "reviewer")):
            raise ValidationError(
                "An approval must record the human who granted it (actor must be a "
                "human:* or reviewer:* identity)"
            )
        self.db.require("audits", audit_id)
        approval_id = new_id("apr")
        self.db.insert(
            "approvals",
            {
                "id": approval_id,
                "audit_id": audit_id,
                "action": action,
                "subject": subject,
                "granted_by": granted_by,
                "note": note,
                "created_at": utc_now(),
            },
        )
        self.db.record_event(
            "approval", approval_id, "granted",
            {"action": action, "subject": subject, "by": granted_by}, audit_id=audit_id,
        )
        return approval_id

    def decisions_for(self, audit_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM scope_decisions WHERE audit_id = ? ORDER BY created_at", (audit_id,)
        )
