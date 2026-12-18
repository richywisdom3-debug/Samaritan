"""Program research register and completion gate.

The gate implements the mandatory per-program research checklist: complete terms
and scope, impacts/exclusions/known issues, testing restrictions, repository and
targets, substantive manual review, documented unresolved areas, and validated
findings with exact impact mapping. It never infers a completed gate from a
scraped page alone: manual review items must be recorded with evidence.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ..database import Database
from ..errors import ValidationError
from ..utils import new_id, utc_now

RESEARCH_STATUSES = (
    "NOT_RESEARCHED",
    "READ_NOT_UNDERSTOOD",
    "UNDER_INVESTIGATION",
    "RESEARCHED_WITH_SOURCES",
    "TECHNICALLY_VERIFIED",
    "IMPLEMENTED_AND_TESTED",
)

VERIFIED_STATUSES = frozenset(
    {"RESEARCHED_WITH_SOURCES", "TECHNICALLY_VERIFIED", "IMPLEMENTED_AND_TESTED"}
)

SOURCE_STATUSES = ("CAPTURED", "PARSED", "PARTIAL", "ACCESS_BLOCKED", "MANUAL_REVIEWED")

SOURCE_TYPES = (
    "program_page",
    "platform_rule",
    "severity_reference",
    "audit_report",
    "documentation",
    "repository",
    "bug_fix_review",
    "other",
)

GATE_ITEMS: tuple[tuple[str, str, str], ...] = (
    (
        "program_terms_and_scope",
        "Complete program terms and scope read",
        "Reward terms, scope assets/repositories, PoC rules, KYC and disclosure rules are read in full.",
    ),
    (
        "impacts_exclusions_known_issues",
        "Impacts, exclusions and known issues recorded",
        "All in-scope impacts, out-of-scope rules, prior-audit exclusions and known issues are captured.",
    ),
    (
        "testing_restrictions",
        "Testing restrictions recorded",
        "Prohibited activities and allowed local-fork testing boundaries are documented.",
    ),
    (
        "repository_and_targets",
        "Repository and target identified",
        "The audited repository, commit/version and in-scope on-chain targets are pinned.",
    ),
    (
        "manual_code_review",
        "Substantive manual review documented",
        "Specific contracts, invariants, trust boundaries and reviewed code paths are recorded.",
    ),
    (
        "unresolved_areas",
        "Unresolved areas documented",
        "What remains unreviewed, unknown or requires protocol/team clarification is recorded.",
    ),
    (
        "validated_findings_and_impact_mapping",
        "Validated findings and exact impact mapping",
        "At least one finding is validated with a reproducible PoC and mapped to exact program wording, or a no-finding result is documented with evidence.",
    ),
)

GATE_ITEM_KEYS = tuple(item[0] for item in GATE_ITEMS)


@dataclass(frozen=True)
class GateItem:
    item: str
    label: str
    description: str
    status: str
    evidence: str
    source_urls: list[str]
    updated_at: str
    verified: bool
    auto_checks: dict[str, bool]

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class ProgramResearchStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ------------------------------------------------------------- sources
    def add_source(
        self,
        snapshot: Any,
        title: str,
        url: str,
        *,
        source_type: str = "program_page",
        status: str = "CAPTURED",
        excerpt: str = "",
        local_path: str = "",
        accessed_at: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        title = (title or "").strip()
        url = (url or "").strip()
        if not title:
            raise ValidationError("A research source requires a title")
        if not url:
            raise ValidationError("A research source requires a URL")
        if status not in SOURCE_STATUSES:
            raise ValidationError(f"Unknown source status: {status!r}")
        if source_type not in SOURCE_TYPES:
            raise ValidationError(f"Unknown source type: {source_type!r}")
        program_id = snapshot.program_id
        existing = self.db.query_one(
            "SELECT id FROM research_sources WHERE program_id = ? AND url = ?",
            (program_id, url),
        )
        values = {
            "program_id": program_id,
            "snapshot_id": snapshot.id,
            "title": title[:500],
            "url": url[:2000],
            "source_type": source_type,
            "status": status,
            "accessed_at": accessed_at or utc_now(),
            "content_sha256": "",
            "excerpt": excerpt[:8000],
            "local_path": local_path[:1000],
            "notes": notes[:4000],
        }
        if existing:
            source_id = existing["id"]
            assignments = ", ".join(f"{key} = ?" for key in values)
            with self.db.transaction():
                self.db.conn.execute(
                    f"UPDATE research_sources SET {assignments} WHERE id = ?",  # noqa: S608
                    (*values.values(), source_id),
                )
        else:
            source_id = new_id("src")
            self.db.insert("research_sources", {"id": source_id, **values})
        self.db.record_event(
            "research_source", source_id, "recorded",
            {"program_id": program_id, "url": url, "status": status},
        )
        return self.db.require("research_sources", source_id)

    def list_sources(self, program_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM research_sources WHERE program_id = ? ORDER BY accessed_at, id",
            (program_id,),
        )

    # ------------------------------------------------------------- records
    def record_item(
        self,
        snapshot: Any,
        item: str,
        status: str,
        evidence: str,
        *,
        source_urls: list[str] | None = None,
        actor: str = "human:operator",
    ) -> dict[str, Any]:
        if item not in GATE_ITEM_KEYS:
            raise ValidationError(
                f"Unknown gate item {item!r}; expected one of {', '.join(GATE_ITEM_KEYS)}"
            )
        if status not in RESEARCH_STATUSES:
            raise ValidationError(
                f"Unknown research status {status!r}; expected one of "
                f"{', '.join(RESEARCH_STATUSES)}"
            )
        evidence = (evidence or "").strip()
        if status in VERIFIED_STATUSES and not evidence:
            raise ValidationError(
                "A verified research status requires recorded evidence text"
            )
        urls = [str(u).strip() for u in (source_urls or []) if str(u).strip()]
        program_id = snapshot.program_id
        existing = self.db.query_one(
            "SELECT id FROM program_research WHERE program_id = ? AND item = ?",
            (program_id, item),
        )
        now = utc_now()
        values = {
            "program_id": program_id,
            "snapshot_id": snapshot.id,
            "item": item,
            "status": status,
            "evidence": evidence[:12000],
            "source_urls": json.dumps(urls),
            "actor": actor[:120],
            "updated_at": now,
        }
        if existing:
            record_id = existing["id"]
            assignments = ", ".join(f"{key} = ?" for key in values)
            with self.db.transaction():
                self.db.conn.execute(
                    f"UPDATE program_research SET {assignments} WHERE id = ?",  # noqa: S608
                    (*values.values(), record_id),
                )
        else:
            record_id = new_id("rsc")
            self.db.insert("program_research", {"id": record_id, **values})
        self.db.record_event(
            "program_research", record_id, "recorded",
            {"program_id": program_id, "item": item, "status": status},
        )
        return self.db.require("program_research", record_id)

    def gate(self, snapshot: Any) -> dict[str, Any]:
        program_id = snapshot.program_id
        stored = {
            row["item"]: row
            for row in self.db.query(
                "SELECT * FROM program_research WHERE program_id = ?", (program_id,)
            )
        }
        source = self.db.query_one(
            "SELECT snapshot_id, source_url, content_hash FROM policy_sources WHERE snapshot_id = ?",
            (snapshot.id,),
        )
        auto = self._auto_checks(snapshot, source)
        items: list[GateItem] = []
        for key, label, description in GATE_ITEMS:
            row = stored.get(key)
            status = row["status"] if row else "NOT_RESEARCHED"
            urls = json.loads(row["source_urls"]) if row and row.get("source_urls") else []
            item_auto = self._item_auto_checks(key, snapshot, source, auto)
            items.append(
                GateItem(
                    item=key,
                    label=label,
                    description=description,
                    status=status,
                    evidence=row["evidence"] if row else "",
                    source_urls=urls,
                    updated_at=row["updated_at"] if row else "",
                    verified=status in VERIFIED_STATUSES and bool(row and row.get("evidence")),
                    auto_checks=item_auto,
                )
            )

        blocking: list[str] = [i.item for i in items if not i.verified]
        policy_gaps: list[str] = []
        if source is None:
            policy_gaps.append("raw_policy_source_not_stored")
        if not snapshot.profile.impacts:
            policy_gaps.append("impacts_not_parsed")
        if not snapshot.profile.assets:
            policy_gaps.append("assets_not_parsed")
        if not snapshot.profile.repositories:
            policy_gaps.append("repositories_not_parsed")
        if not snapshot.profile.reward_tiers:
            policy_gaps.append("reward_tiers_not_parsed")
        if not snapshot.profile.poc_required:
            policy_gaps.append("poc_requirement_not_detected")
        blocking.extend(policy_gaps)

        complete = not blocking and snapshot.status in {"COMPLETE", "PARTIAL"}
        return {
            "program_id": program_id,
            "snapshot_id": snapshot.id,
            "snapshot_status": snapshot.status,
            "snapshot_retrieved_at": snapshot.retrieved_at,
            "policy_evidence": {
                "impacts": len(snapshot.profile.impacts),
                "assets": len(snapshot.profile.assets),
                "repositories": len(snapshot.profile.repositories),
                "reward_tiers": len(snapshot.profile.reward_tiers),
                "known_issues": len(snapshot.profile.known_issues),
                "audits": len(snapshot.profile.audits),
                "prohibited_activities": len(snapshot.profile.prohibited_activities),
                "out_of_scope_rules": len(snapshot.profile.out_of_scope_rules),
                "kyc_required": snapshot.profile.kyc_required,
                "poc_required": snapshot.profile.poc_required,
                "responsible_publication_category": snapshot.profile.responsible_publication_category,
                "severity_system": snapshot.profile.severity_system or "not_stated_on_page",
                "raw_source_stored": source is not None,
            },
            "auto_checks": auto,
            "items": [i.to_dict() for i in items],
            "verified_items": sum(1 for i in items if i.verified),
            "required_items": len(items),
            "policy_gaps": policy_gaps,
            "blocking": blocking,
            "complete": complete,
            "claim": (
                "PROGRAM_RESEARCH_VERIFIED"
                if complete
                else "PROGRAM_RESEARCH_INCOMPLETE"
            ),
            "note": (
                "All mandatory program research gate items are recorded with evidence."
                if complete
                else "Do not present this program as fully researched or audit-complete. "
                "Resolve every blocking item and policy gap first."
            ),
        }

    @staticmethod
    def _auto_checks(snapshot: Any, source: dict[str, Any] | None) -> dict[str, bool]:
        profile = snapshot.profile
        return {
            "impacts_parsed": bool(profile.impacts),
            "assets_parsed": bool(profile.assets),
            "repositories_parsed": bool(profile.repositories),
            "reward_tiers_parsed": bool(profile.reward_tiers),
            "known_issues_parsed": bool(profile.known_issues),
            "audits_listed": bool(profile.audits),
            "kyc_requirement_recorded": bool(profile.kyc_required),
            "poc_requirement_parsed": bool(profile.poc_required),
            "prohibited_activities_parsed": bool(profile.prohibited_activities),
            "raw_policy_source_stored": source is not None,
        }

    @staticmethod
    def _item_auto_checks(
        key: str,
        snapshot: Any,
        source: dict[str, Any] | None,
        auto: dict[str, bool],
    ) -> dict[str, bool]:
        if key == "program_terms_and_scope":
            return {
                "raw_policy_source_stored": auto["raw_policy_source_stored"],
                "assets_parsed": auto["assets_parsed"],
                "repositories_parsed": auto["repositories_parsed"],
                "reward_tiers_parsed": auto["reward_tiers_parsed"],
            }
        if key == "impacts_exclusions_known_issues":
            return {
                "impacts_parsed": auto["impacts_parsed"],
                "known_issues_parsed": auto["known_issues_parsed"],
                "audits_listed": auto["audits_listed"],
                "out_of_scope_rules_parsed": bool(snapshot.profile.out_of_scope_rules),
            }
        if key == "testing_restrictions":
            return {"prohibited_activities_parsed": auto["prohibited_activities_parsed"]}
        if key == "repository_and_targets":
            return {
                "repositories_parsed": auto["repositories_parsed"],
                "assets_parsed": auto["assets_parsed"],
            }
        return {}

    def records(self, program_id: str) -> list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM program_research WHERE program_id = ? ORDER BY item",
            (program_id,),
        )
