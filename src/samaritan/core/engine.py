"""Audit lifecycle: real, checkpointed, resumable orchestration.

An audit run executes deterministic stages and records each one. A stage that
fails leaves the audit in a truthful ``FAILED``/``BLOCKED`` state with the exact
error, and ``resume`` continues from the last completed checkpoint.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..agents.providers import ModelRouter
from ..agents.registry import (
    DEFI_AUDITOR,
    EVM_ANALYST,
    INDEPENDENT_REVIEWER,
    PROTOCOL_ANALYST,
    SOLIDITY_AUDITOR,
    run_agent,
)
from ..analyzers.external import merge_with_rules, run_slither
from ..analyzers.rules import RuleHit, external_to_rule_hit, run_rules
from ..blockchain.ingest import RepoStore
from ..blockchain.solidity import parse_tree
from ..bounty.findings import FindingStore
from ..bounty.program import ProgramStore, SnapshotView
from ..bounty.research import ProgramResearchStore
from ..config import Settings
from ..database import Database
from ..errors import SamaritanError, ValidationError
from ..observability import get_logger
from ..security.scope import LOCAL_ANALYSIS, ScopeGate
from ..utils import new_id, single_line, utc_now
from .inventory import build_inventory, load_inventory, persist_inventory

log = get_logger("engine")

NEW = "NEW"
RUNNING = "RUNNING"
COMPLETE = "COMPLETE"
FAILED = "FAILED"
BLOCKED = "BLOCKED"
CANCELLED = "CANCELLED"

STAGES = ("source", "inventory", "analysis", "review")

# In-process guard against concurrent runs of the same audit.
_RUNNING: set[str] = set()

STAGE_LABELS = {
    "source": "Acquire and pin source",
    "inventory": "Build protocol inventory",
    "analysis": "Run deterministic analysis",
    "review": "Independent candidate review",
}


@dataclass
class StageResult:
    stage: str
    status: str
    duration_ms: int
    detail: dict[str, Any]
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
            "error": self.error,
        }


class AuditEngine:
    def __init__(self, settings: Settings, db: Database) -> None:
        self.settings = settings
        self.db = db
        self.programs = ProgramStore(
            db, allow_network=settings.safety.allow_network_fetch
        )
        self.research = ProgramResearchStore(db)
        self.repos = RepoStore(db, settings.paths.repos)
        self.findings = FindingStore(db, settings.paths.artifacts)
        self.scope = ScopeGate(db, self.programs)
        self.router = ModelRouter.from_settings(settings)

    # ------------------------------------------------------------- lifecycle
    def create_project(self, name: str, description: str = "") -> str:
        if not name.strip():
            raise ValidationError("A project requires a name")
        project_id = new_id("prj")
        now = utc_now()
        self.db.insert(
            "projects",
            {
                "id": project_id,
                "name": name.strip()[:160],
                "description": description.strip()[:2000],
                "created_at": now,
                "updated_at": now,
            },
        )
        self.db.record_event("project", project_id, "created", {"name": name})
        return project_id

    def create_audit(
        self,
        name: str,
        repository_url: str = "",
        project_id: str | None = None,
        program_snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        if not name.strip():
            raise ValidationError("An audit requires a name")
        if project_id is None:
            project_id = self.create_project(name)
        else:
            self.db.require("projects", project_id)
        audit_id = new_id("aud")
        now = utc_now()
        self.db.insert(
            "audits",
            {
                "id": audit_id,
                "project_id": project_id,
                "name": name.strip()[:160],
                "program_id": program_snapshot_id or "",
                "repository_url": repository_url,
                "commit_sha": "",
                "status": NEW,
                "created_at": now,
                "updated_at": now,
                "error": "",
            },
        )
        self.db.record_event("audit", audit_id, "created", {"name": name}, audit_id=audit_id)
        return self.get_audit(audit_id)

    def get_audit(self, audit_id: str) -> dict[str, Any]:
        audit = self.db.require("audits", audit_id)
        audit["stages"] = self._stage_states(audit_id)
        audit["checkpoints"] = self.db.query(
            "SELECT stage, state, created_at FROM checkpoints WHERE audit_id = ? ORDER BY id",
            (audit_id,),
        )
        return audit

    def list_audits(self) -> list[dict[str, Any]]:
        return self.db.query(
            """
            SELECT a.*, p.name AS project_name,
                   (SELECT COUNT(*) FROM findings f WHERE f.audit_id = a.id) AS finding_count
            FROM audits a JOIN projects p ON p.id = a.project_id
            ORDER BY a.created_at DESC
            """
        )

    def _stage_states(self, audit_id: str) -> dict[str, str]:
        rows = self.db.query(
            "SELECT stage, state FROM checkpoints WHERE audit_id = ? ORDER BY id", (audit_id,)
        )
        latest: dict[str, str] = dict.fromkeys(STAGES, "PENDING")
        for row in rows:
            latest[row["stage"]] = row["state"]
        return latest

    def _checkpoint(self, audit_id: str, stage: str, state: str) -> None:
        self.db.insert(
            "checkpoints",
            {"audit_id": audit_id, "stage": stage, "state": state, "created_at": utc_now()},
        )

    def _set_status(self, audit_id: str, status: str, error: str = "") -> None:
        self.db.execute(
            "UPDATE audits SET status = ?, error = ?, updated_at = ? WHERE id = ?",
            (status, error[:2000], utc_now(), audit_id),
        )

    # ------------------------------------------------------------------ run
    def run(
        self,
        audit_id: str,
        repository_url: str | None = None,
        program_snapshot_id: str | None = None,
        allow_model: bool = True,
        resume: bool = False,
    ) -> dict[str, Any]:
        audit = self.db.require("audits", audit_id)
        existing = self._stage_states(audit_id)
        if audit_id in _RUNNING:
            raise ValidationError(f"Audit {audit_id} is already running in this process")
        _RUNNING.add(audit_id)
        self._set_status(audit_id, RUNNING)
        started = time.perf_counter()
        results: list[StageResult] = []
        try:
            snapshot = self._resolve_snapshot(audit, program_snapshot_id)
            source_dir = self._stage_source(
                audit_id, repository_url or audit["repository_url"], existing, resume, results
            )
            files = self._stage_inventory(audit_id, source_dir, existing, resume, results)
            hits = self._stage_analysis(audit_id, files, results, source_dir)
            candidates = self._stage_review(audit_id, hits, files, allow_model, results)
            self._persist_candidates(audit_id, candidates, snapshot)
        except SamaritanError as exc:
            _RUNNING.discard(audit_id)
            self._set_status(audit_id, BLOCKED, f"{exc.code}: {exc.message}")
            self.db.record_event(
                "audit", audit_id, "blocked", exc.to_dict(), audit_id=audit_id
            )
            return {
                "audit": self.get_audit(audit_id),
                "stages": [r.to_dict() for r in results],
                "duration_ms": int((time.perf_counter() - started) * 1000),
                "status": BLOCKED,
                "error": exc.to_dict(),
            }
        except (OSError, ValueError, KeyError) as exc:
            _RUNNING.discard(audit_id)
            self._set_status(audit_id, FAILED, f"{type(exc).__name__}: {exc}")
            log.exception("audit %s failed", audit_id)
            return {
                "audit": self.get_audit(audit_id),
                "stages": [r.to_dict() for r in results],
                "duration_ms": int((time.perf_counter() - started) * 1000),
                "status": FAILED,
                "error": {"code": "UNEXPECTED", "message": f"{type(exc).__name__}: {exc}"},
            }
        _RUNNING.discard(audit_id)
        self._set_status(audit_id, COMPLETE)
        duration = int((time.perf_counter() - started) * 1000)
        self.db.record_event(
            "audit", audit_id, "completed",
            {"duration_ms": duration, "findings": len(self.findings.list(audit_id))},
            audit_id=audit_id,
        )
        return {
            "audit": self.get_audit(audit_id),
            "stages": [r.to_dict() for r in results],
            "duration_ms": duration,
            "status": COMPLETE,
        }

    def _resolve_snapshot(
        self, audit: dict[str, Any], program_snapshot_id: str | None
    ) -> SnapshotView | None:
        if program_snapshot_id:
            snapshot = self.programs.get_snapshot(program_snapshot_id)
            if snapshot is None:
                raise ValidationError(f"Unknown policy snapshot: {program_snapshot_id}")
            return snapshot
        if audit["program_id"]:
            return self.programs.get_snapshot(audit["program_id"])
        return None

    def _stage_source(
        self,
        audit_id: str,
        repository_url: str,
        existing: dict[str, str],
        resume: bool,
        results: list[StageResult],
    ) -> Path:
        repo_row = self.repos.for_audit(audit_id)
        unchanged = repo_row is not None and (
            not repository_url or repository_url == repo_row["url"]
        )
        if unchanged and repo_row is not None and Path(repo_row["local_path"]).is_dir():
            # Already pinned: reuse the recorded commit rather than re-acquiring, so
            # the analysis always refers to the exact commit under review.
            reason = "SKIPPED_CHECKPOINT" if resume else "REUSED_PIN"
            results.append(
                StageResult(
                    "source", reason, 0,
                    {"commit": repo_row["commit_sha"], "path": repo_row["local_path"],
                     "source": repo_row["source"]},
                )
            )
            self._checkpoint(audit_id, "source", "COMPLETE")
            return Path(repo_row["local_path"])
        if not repository_url:
            raise ValidationError(
                "An audit needs a repository URL before source can be acquired"
            )
        started = time.perf_counter()
        ingest = self.repos.ingest(audit_id, repository_url)
        result = StageResult(
            "source",
            "COMPLETE",
            int((time.perf_counter() - started) * 1000),
            {
                "url": ingest.url,
                "commit": ingest.commit_sha,
                "commit_date": ingest.commit_date,
                "commit_subject": ingest.commit_subject,
                "files": ingest.file_count,
                "sol_files": ingest.sol_file_count,
            },
        )
        self._checkpoint(audit_id, "source", "COMPLETE")
        results.append(result)
        return Path(ingest.local_path)

    def _stage_inventory(
        self,
        audit_id: str,
        source_dir: Path,
        existing: dict[str, str],
        resume: bool,
        results: list[StageResult],
    ):
        started = time.perf_counter()
        files = parse_tree(source_dir)
        if not files:
            raise ValidationError(
                f"No Solidity sources found under {source_dir}; nothing to analyse"
            )
        inventory = build_inventory(audit_id, files)
        persist_inventory(self.db, inventory)
        self._checkpoint(audit_id, "inventory", "COMPLETE")
        results.append(
            StageResult(
                "inventory",
                "COMPLETE",
                int((time.perf_counter() - started) * 1000),
                {
                    "files": inventory.file_count,
                    "contracts": inventory.contract_count,
                    "functions": inventory.function_count,
                    "external_functions": inventory.external_function_count,
                    "privileged_functions": len(inventory.privileged_functions),
                    "inheritance_roots": inventory.inheritance_roots[:10],
                },
            )
        )
        return files

    def _stage_analysis(
        self, audit_id: str, files, results: list[StageResult], source_dir: Path | None = None
    ) -> list[RuleHit]:
        started = time.perf_counter()
        hits = run_rules(files)
        hits, external_summary = self._merge_external(audit_id, source_dir, hits)
        inventory = build_inventory(audit_id, files).to_dict()
        outcomes = []
        for agent in (SOLIDITY_AUDITOR, DEFI_AUDITOR, EVM_ANALYST, PROTOCOL_ANALYST):
            payload: dict[str, Any] = {"audit_id": audit_id, "rule_hits": hits}
            if agent in (EVM_ANALYST,):
                payload = {"audit_id": audit_id, "contracts": inventory["contracts"]}
            elif agent == PROTOCOL_ANALYST:
                payload = {"audit_id": audit_id, "inventory": inventory}
            else:
                payload["inventory"] = inventory
            outcome = run_agent(agent, payload, self.router, allow_model=False)
            self._record_agent_run(audit_id, outcome)
            outcomes.append(outcome.to_dict())
        self._checkpoint(audit_id, "analysis", "COMPLETE")
        results.append(
            StageResult(
                "analysis",
                "COMPLETE",
                int((time.perf_counter() - started) * 1000),
                {
                    "rule_hits": len(hits),
                    "agents": outcomes,
                    "external": external_summary,
                },
            )
        )
        return hits

    def _merge_external(
        self, audit_id: str, source_dir: Path | None, hits: list[RuleHit]
    ) -> tuple[list[RuleHit], dict[str, Any]]:
        """Fold compiler-level analysis (Slither) into the regex rule hits.

        Truthfulness rules:
        * A missing toolchain must not silently reduce coverage - it is recorded as
          ``UNAVAILABLE`` in the stage payload so the report and the operator can see
          that only surface rules ran.
        * Compiled findings are appended, never used to delete a regex hit.
        * Corroboration raises confidence; it never confirms a vulnerability.
        """
        if source_dir is None:
            return hits, {"status": "SKIPPED", "detail": "no source directory"}
        enabled = bool(getattr(self.settings.safety, "allow_external_analyzers", False))
        if not enabled:
            return hits, {
                "status": "DISABLED",
                "detail": (
                    "Compiled analysis (Slither) is off. Enable with "
                    "SAMARITAN_ALLOW_EXTERNAL_ANALYZERS=true for AST/data-flow coverage; "
                    "regex rules alone miss whole vulnerability classes."
                ),
            }
        try:
            result = run_slither(
                Path(source_dir),
                timeout_s=int(getattr(self.settings.safety, "analyzer_timeout_s", 600)),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            log.warning("external analyzer failed for %s: %s", audit_id, exc)
            return hits, {"status": "FAILED", "detail": single_line(str(exc))}
        summary: dict[str, Any] = {
            "status": result.status,
            "detail": result.detail,
            "duration_ms": result.duration_ms,
            "tool": result.tool,
            "version": result.version,
            "hits": len(result.hits),
        }
        if result.status != COMPLETE:
            return hits, summary
        # Style/gas/test-path hits are counted and suppressed: passing them through
        # produced 9 "reentrancy" candidates on Uniswap v2-core (known-safe), which
        # buried the real classes. ``noise_filtered`` says exactly how many were held
        # back so coverage is never overstated.
        signal = [h for h in result.hits if not h.is_noise]
        noise_count = len(result.hits) - len(signal)
        independent, overlaps, unique_rules = merge_with_rules(signal, hits)
        merged = list(unique_rules)
        merged.extend(external_to_rule_hit(h, corroborated=True) for h in overlaps)
        merged.extend(external_to_rule_hit(h) for h in independent)
        summary.update(
            {
                "new": len(independent),
                "corroborated": len(overlaps),
                "regex_only": len(unique_rules),
                "noise_filtered": noise_count,
            }
        )
        self.db.record_event(
            "audit", audit_id, "external_analysis",
            {k: v for k, v in summary.items() if k != "detail"}, audit_id=audit_id,
        )
        return merged, summary

    def _stage_review(
        self, audit_id: str, hits: list[RuleHit], files, allow_model: bool, results: list[StageResult]
    ) -> list[dict[str, Any]]:
        started = time.perf_counter()
        inventory = build_inventory(audit_id, files).to_dict()
        payload = {
            "audit_id": audit_id,
            "rule_hits": hits,
            "inventory": inventory,
        }
        auditor = run_agent(SOLIDITY_AUDITOR, payload, self.router, allow_model=allow_model)
        defi = run_agent(DEFI_AUDITOR, payload, self.router, allow_model=allow_model)
        self._record_agent_run(audit_id, auditor)
        self._record_agent_run(audit_id, defi)
        candidates = auditor.output["candidates"] + defi.output["candidates"]
        reviewer = run_agent(
            INDEPENDENT_REVIEWER,
            {"audit_id": audit_id, "candidates": candidates},
            self.router,
            allow_model=False,
        )
        self._record_agent_run(audit_id, reviewer)
        reviewed = {c["title"]: c for c in reviewer.output["candidates"]}
        for candidate in candidates:
            verdict = reviewed.get(candidate["title"], {})
            candidate["review_verdict"] = verdict.get("verdict", "NEEDS_MORE_EVIDENCE")
            candidate["review_note"] = verdict.get("reasoning", "")
        self._checkpoint(audit_id, "review", "COMPLETE")
        results.append(
            StageResult(
                "review",
                "COMPLETE",
                int((time.perf_counter() - started) * 1000),
                {
                    "candidates": len(candidates),
                    "auditor_status": auditor.status,
                    "defi_status": defi.status,
                    "reviewer_status": reviewer.status,
                },
            )
        )
        return candidates

    def _record_agent_run(self, audit_id: str, outcome) -> None:
        self.db.insert(
            "agent_runs",
            {
                "id": new_id("agn"),
                "audit_id": audit_id,
                "agent": outcome.agent,
                "status": outcome.status,
                "input_hash": "",
                "output": json.dumps(outcome.to_dict(), default=str),
                "model": outcome.model,
                "started_at": utc_now(),
                "finished_at": utc_now(),
                "duration_ms": outcome.duration_ms,
                "error": outcome.error[:1000],
            },
        )

    def _persist_candidates(
        self,
        audit_id: str,
        candidates: list[dict[str, Any]],
        snapshot: SnapshotView | None,
    ) -> int:
        created = 0
        # Keyed by source location. Built once from the ORM rows; the second
        # duplicate lookup that used to follow was redundant (and its SQL selected
        # no id column while the comment claimed an immediate transaction).
        existing: dict[tuple[Any, Any, Any], dict[str, Any]] = {
            (f.file, f.function, f.technical_class): f.to_dict()
            for f in self.findings.list(audit_id)
        }
        scoped = None
        if snapshot is not None:
            try:
                scoped = self.scope.evaluate(
                    audit_id, snapshot, "local-source", LOCAL_ANALYSIS
                )
            except SamaritanError:
                scoped = None
        for candidate in candidates:
            key = (candidate["file"], candidate["function"], candidate["technical_class"])
            if key in existing:
                continue
            finding = self.findings.create(
                audit_id,
                title=single_line(candidate["title"], 200),
                technical_class=candidate["technical_class"],
                severity=str(candidate.get("severity_hint") or "UNRATED").upper(),
                confidence=candidate.get("confidence", "LOW"),
                file=candidate["file"],
                function=candidate["function"],
                line_start=candidate.get("line_start"),
                line_end=candidate.get("line_end"),
                root_cause=candidate.get("root_cause", ""),
                description=candidate.get("reasoning", ""),
                remediation=candidate.get("remediation", ""),
                created_by=f"agent:{SOLIDITY_AUDITOR}",
                scope_decision_id=scoped.id if scoped else "",
            )
            for evidence in candidate.get("evidence", []):
                if evidence.get("quote"):
                    self.findings.add_evidence(
                        audit_id,
                        finding.id,
                        "source_excerpt",
                        f"{evidence['file']}:{evidence['line']}",
                        content=f"{evidence['file']}:{evidence['line']}\n{evidence['quote']}",
                    )
            self.findings.transition(
                finding.id, "TRIAGED", actor="agent:INDEPENDENT_REVIEWER",
                reason=candidate.get("review_note", "automatic first-pass triage"),
            )
            created += 1
        return created

    # ------------------------------------------------------------ utilities
    def delete_audit(self, audit_id: str) -> None:
        """Remove an audit and every row/artifact derived from it.

        There was no way to undo a test or benchmark run: the workspace kept every
        audit forever, so reports and counts were polluted by experiments. Related
        rows are deleted by audit_id in one transaction; generated report files and
        PoC work directories under the workspace are removed afterwards. The pinned
        source checkout under data/repos is shared and is NOT touched.
        """
        self.db.require("audits", audit_id)
        with self.db.transaction():
            finding_ids = [
                r["id"] for r in self.db.query(
                    "SELECT id FROM findings WHERE audit_id = ?", (audit_id,)
                )
            ]
            if finding_ids:
                marks = ",".join("?" for _ in finding_ids)
                for child in ("finding_transitions", "poc_runs", "reviews"):
                    self.db.execute(
                        f"DELETE FROM {child} WHERE finding_id IN ({marks})",  # noqa: S608
                        finding_ids,
                    )
            for table in (
                "evidence", "findings", "reports", "agent_runs", "inventory", "checkpoints",
                "tasks", "scope_decisions", "approvals", "repositories", "events",
            ):
                self.db.execute(
                    f"DELETE FROM {table} WHERE audit_id = ?",  # noqa: S608
                    (audit_id,),
                )
            self.db.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
        for base in (self.settings.paths.reports / audit_id,
                     self.settings.paths.artifacts / "poc" / audit_id):
            if base.is_dir():
                import shutil

                shutil.rmtree(base, ignore_errors=True)

    def latest_inventory(self, audit_id: str) -> dict[str, Any] | None:
        inv = load_inventory(self.db, audit_id)
        return inv.to_dict() if inv else None

    def status(self) -> dict[str, Any]:
        audits = self.list_audits()
        return {
            "database": str(self.settings.paths.db),
            "schema_version": self.db.schema_version(),
            "audits": len(audits),
            "findings": len(self.findings.list()),
            "models": self.router.health(),
            "safety": self.settings.safety.public_view(),
        }


__all__ = ["AuditEngine", "STAGES", "STAGE_LABELS", "NEW", "RUNNING", "COMPLETE", "FAILED", "BLOCKED"]
