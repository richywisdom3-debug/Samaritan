"""Interactive first-launch onboarding tutorial state and content.

The tutorial is rendered by the real server-rendered application (``base.html``)
and driven by the existing static front-end. State is persisted in SQLite so
completion, skip, mode, and an interrupted step survive restarts. The safe demo
is static, clearly labelled as simulated, and never touches findings or targets.
"""

from __future__ import annotations

from typing import Any

from .database import Database
from .errors import ValidationError
from .utils import utc_now

ONBOARDING_MODES = ("beginner", "advanced")

ONBOARDING_STEPS: tuple[dict[str, Any], ...] = (
    {
        "id": "welcome",
        "title": "Welcome to SAMARITAN",
        "beginner": (
            "SAMARITAN is a local workspace for authorized Web3 security research. "
            "It helps you study source code, reproduce issues locally, keep evidence, and "
            "prepare reports for human review. It never contacts live targets or submits "
            "reports automatically."
        ),
        "advanced": (
            "SAMARITAN combines pinned source ingestion, deterministic inventory and "
            "pattern analysis, optional Slither compilation, policy snapshots with a scope "
            "gate, local PoC execution, finding lifecycle tracking, and validated report "
            "generation. All state is stored locally in SQLite and artifacts under the "
            "workspace root."
        ),
        "technical": (
            "Entry points: `samaritan` CLI, the FastAPI loopback server on 127.0.0.1, and "
            "the server-rendered HTML workspace. SDL/safety gates default to deny."
        ),
        "targets": [".brand"],
        "page": "/",
        "link_label": "Open Dashboard",
        "demo": False,
    },
    {
        "id": "safe_demo",
        "title": "Try a safe demonstration",
        "beginner": (
            "This optional demonstration uses a clearly labelled simulated sample. It does "
            "not scan any target, create a real finding, exploit anything, or transfer funds."
        ),
        "advanced": (
            "The demonstration panel returns a simulated policy snapshot, candidate finding, "
            "local verification result, and an unresolved impact-mapping validation result. "
            "It exercises the UI flow without writing to the findings database or contacting "
            "the network."
        ),
        "targets": [".onboarding-card"],
        "page": "/",
        "link_label": "",
        "demo": True,
    },
    {
        "id": "dashboard_navigation",
        "title": "Dashboard and navigation",
        "beginner": (
            "The dashboard summarises audits, findings, policy snapshots, capability status, "
            "and recent activity. Use the top navigation to move between Console, Dashboard, "
            "Audits, Programs, Findings, PoC lab, Reports, Agents, and Config."
        ),
        "advanced": (
            "Every card and table on the dashboard is rendered from the live database state. "
            "The navigation links map directly to the FastAPI page routes and the same service "
            "layer used by the CLI and JSON API."
        ),
        "targets": ["#dashboard-cards", "#nav-dashboard"],
        "page": "/",
        "link_label": "Dashboard",
        "demo": False,
    },
    {
        "id": "networks_status",
        "title": "Supported networks and integration status",
        "beginner": (
            "The implemented analysis path today is local Solidity/EVM source analysis. "
            "Solana support is experimental and refuses unsupported inputs. There is no live "
            "chain RPC connection and no live deployment-testing capability; never assume "
            "coverage that is not shown as available."
        ),
        "advanced": (
            "Capability status on the dashboard reports actual tools and engines: source "
            "parsing, Solidity inventory, regex rules, optional Slither compilation, and "
            "local Foundry/Python PoC engines. Chain adapters for block/transaction parsing "
            "and live RPC verification are not implemented, so multi-chain live coverage "
            "must not be claimed."
        ),
        "technical": (
            "If a tool is missing, the analysis pipeline records UNAVAILABLE/DISABLED rather "
            "than silently treating the run as clean."
        ),
        "targets": ["#capability-status", "#nav-dashboard"],
        "page": "/",
        "link_label": "View capability status",
        "demo": False,
    },
    {
        "id": "agents",
        "title": "AI agents and orchestration",
        "beginner": (
            "Ten specialist agents are registered with explicit roles and refusal rules. "
            "Each has a deterministic path, so the workspace works without a configured "
            "model provider. Agents produce candidate leads; they cannot confirm a finding, "
            "approve scope, or submit a report."
        ),
        "advanced": (
            "The registry separates coordinator, Solidity/EVM/DeFi/protocol/Solana, PoC, "
            "impact, independent-review, and reporting roles. The audit engine runs "
            "deterministic stages with checkpoint/resume, records agent runs, and optionally "
            "uses an operator-configured model provider without changing safety gates."
        ),
        "targets": ["#agent-cards", "#nav-agents"],
        "page": "/agents",
        "link_label": "Open Agents",
        "demo": False,
    },
    {
        "id": "audit_workflow",
        "title": "Start and monitor an authorized investigation",
        "beginner": (
            "Open Audits to create a review. Give it a name, a repository URL or a pinned "
            "local checkout, and optionally a policy snapshot. Running the audit executes "
            "source, inventory, analysis, and review stages and records checkpoints and "
            "candidates. Nothing is fetched from a live deployment."
        ),
        "advanced": (
            "The engine pins an exact git commit, builds contract/function inventory, runs "
            "in-tree rules and optional Slither, persists findings with source excerpts, and "
            "records independent-review verdicts. A failed or incomplete run remains visibly "
            "FAILED/BLOCKED with its error rather than being reported as clean."
        ),
        "targets": ["#audit-form", "main"],
        "page": "/audits",
        "link_label": "Open Audits",
        "demo": False,
    },
    {
        "id": "research_engines",
        "title": "Research and analysis engines",
        "beginner": (
            "Programs stores versioned policy snapshots and checks scope decisions against "
            "recorded rules. Analysis combines source rules with optional compiled analysis. "
            "Tool output and policy snapshots are evidence to review, not proof of a "
            "vulnerability."
        ),
        "advanced": (
            "Snapshots preserve the retrieved source text and parsed terms (impacts, rewards, "
            "known issues, restrictions), and expose a research completion gate. Analysis "
            "merges regex candidates with Slither candidates without deleting regex hits; "
            "compiler findings can raise confidence but never confirm a vulnerability."
        ),
        "targets": ["#program-form-panel", "#program-form", "main"],
        "page": "/programs",
        "link_label": "Open Programs",
        "demo": False,
    },
    {
        "id": "verification_evidence",
        "title": "Verification, PoC, and evidence",
        "beginner": (
            "The PoC lab runs local reproductions in an isolated work directory with a "
            "timeout. Findings keep their source excerpts, evidence records, and PoC run "
            "history. A result is shown as DEMONSTRATED only when the harness emits the "
            "explicit result marker."
        ),
        "advanced": (
            "Forge is used when available; otherwise the deterministic Python scenario "
            "harness runs and is labelled as such. PoC execution never contacts a live "
            "deployment, and outcome reporting distinguishes demonstrated, not demonstrated, "
            "blocked, and inconclusive runs."
        ),
        "targets": ["#poc-engines", "main"],
        "page": "/poc",
        "link_label": "Open PoC lab",
        "demo": False,
    },
    {
        "id": "findings_reports",
        "title": "Findings, severity, and professional reports",
        "beginner": (
            "Findings move through an explicit lifecycle: candidate/triaged leads come "
            "first, and confirmation requires local evidence and independent human review. "
            "Reports are generated in Markdown, HTML, JSON, and PDF, with validation "
            "that flags missing impact mapping. A human reviews and submits reports."
        ),
        "advanced": (
            "Each finding carries root cause, preconditions, evidence references, PoC runs, "
            "review verdicts, and exact policy impact mapping when resolved. Report "
            "validation refuses unsupported claims and unresolved impact mappings instead "
            "of fabricating a submission-ready report."
        ),
        "targets": ["main"],
        "page": "/findings",
        "link_label": "Open Findings",
        "demo": False,
    },
    {
        "id": "settings_safety",
        "title": "Settings, permissions, and safety controls",
        "beginner": (
            "Config shows the effective workspace settings and safety gates. Live target "
            "testing, desktop control, and report submission are not enabled as automatic "
            "capabilities. Only the compiled-analysis switch can be toggled at runtime, "
            "and credentials are never displayed."
        ),
        "advanced": (
            "Safety gates that could produce external effects remain environment-controlled. "
            "The workspace binds to loopback only, retrieves public policy pages only with "
            "explicit opt-in, stores artifacts locally, and requires human approval before "
            "scope-gated external activity. You can restart this tutorial from Config."
        ),
        "targets": ["#safety-controls", "main"],
        "page": "/config",
        "link_label": "Open Config",
        "demo": False,
    },
)

ONBOARDING_STEPS = tuple(ONBOARDING_STEPS)


def safe_demo_payload() -> dict[str, Any]:
    """Return a static, clearly labelled demonstration workflow. Writes nothing."""
    return {
        "simulated": True,
        "label": "SAFE DEMONSTRATION — SIMULATED SAMPLE, NOT A REAL VULNERABILITY",
        "notice": (
            "This demonstrates the workflow using fixed sample data. It does not scan "
            "targets, exploit systems, create findings, transfer funds, or submit anything."
        ),
        "steps": [
            {
                "stage": "1. Policy snapshot",
                "detail": "Simulated policy: one sample impact and one mock asset entry.",
            },
            {
                "stage": "2. Candidate finding",
                "detail": "Simulated candidate in a sample contract; state TRIAGED, severity UNRATED.",
            },
            {
                "stage": "3. Local verification",
                "detail": "Simulated local harness result: DEMONSTRATED for a synthetic model only.",
            },
            {
                "stage": "4. Impact mapping",
                "detail": "Simulated report validation returns ok=false because impact mapping is unresolved.",
            },
            {
                "stage": "5. Human review",
                "detail": "Simulated output stays in draft. Nothing is submitted or published.",
            },
        ],
        "sample_finding": {
            "id": "SIMULATED-001",
            "title": "Simulated sample finding (not a real vulnerability)",
            "state": "TRIAGED",
            "severity": "UNRATED",
            "report_validation": {"ok": False, "gaps": ["impact mapping unresolved"]},
        },
    }


class OnboardingStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    def _ensure_row(self) -> dict[str, Any]:
        """Insert the singleton row atomically if it is missing.

        ``INSERT OR IGNORE`` avoids the SELECT-then-INSERT race that produced
        ``IntegrityError`` on concurrent first requests. It runs inside a
        ``BEGIN IMMEDIATE`` transaction so concurrent callers serialize on the
        write lock instead of colliding.
        """
        with self.db.transaction():
            self.db.conn.execute(
                "INSERT OR IGNORE INTO onboarding_state "
                "(id, completed, skipped, mode, current_step, updated_at) "
                "VALUES ('default', 0, 0, 'beginner', 0, ?)",
                (utc_now(),),
            )
        return self.db.require("onboarding_state", "default")

    def _row(self) -> dict[str, Any]:
        row = self.db.query_one("SELECT * FROM onboarding_state WHERE id = 'default'")
        if row is None:
            row = self._ensure_row()
        return row

    def _serialize(self, row: dict[str, Any]) -> dict[str, Any]:
        step = max(0, min(int(row["current_step"]), len(ONBOARDING_STEPS) - 1))
        completed = bool(row["completed"])
        skipped = bool(row["skipped"])
        return {
            "completed": completed,
            "skipped": skipped,
            "mode": row["mode"] if row["mode"] in ONBOARDING_MODES else "beginner",
            "current_step": step,
            "step_count": len(ONBOARDING_STEPS),
            "needs_onboarding": not completed and not skipped,
            "updated_at": row["updated_at"],
        }

    def state(self) -> dict[str, Any]:
        # Fast path: a pure read when the row already exists.
        row = self.db.query_one("SELECT * FROM onboarding_state WHERE id = 'default'")
        if row is None:
            row = self._ensure_row()
        return self._serialize(row)

    def update(self, payload: dict[str, Any]) -> dict[str, Any]:
        action = str(payload.get("action") or "").strip()
        if not action:
            raise ValidationError("Onboarding action is required")
        last = len(ONBOARDING_STEPS) - 1

        # Validate before taking the write lock so a bad request cannot leave a
        # partial transaction behind.
        requested_mode: str | None = None
        requested_step: int | None = None
        if action == "set_mode":
            requested_mode = str(payload.get("mode") or "").strip()
            if requested_mode not in ONBOARDING_MODES:
                raise ValidationError(
                    f"Unknown learning mode {requested_mode!r}; expected one of "
                    f"{ONBOARDING_MODES}"
                )
        elif action in {"go", "pause"}:
            if "step" in payload and payload.get("step") is not None:
                raw_step = payload.get("step")
                if isinstance(raw_step, bool) or not isinstance(raw_step, (int, str)):
                    raise ValidationError("Onboarding step must be an integer")
                try:
                    requested_step = int(raw_step)
                except (TypeError, ValueError) as exc:
                    raise ValidationError("Onboarding step must be an integer") from exc
                if requested_step < 0 or requested_step > last:
                    raise ValidationError(
                        f"Onboarding step must be between 0 and {last}"
                    )
        elif action not in {"next", "previous", "skip", "complete", "restart"}:
            raise ValidationError(
                f"Unknown onboarding action {action!r}; expected set_mode, go, pause, "
                "next, previous, skip, complete, or restart"
            )

        # The read, the state transition and the write all happen under one
        # BEGIN IMMEDIATE transaction, so concurrent requests (mode toggle +
        # step navigation, double Next) cannot lose each other's updates.
        with self.db.transaction():
            self.db.conn.execute(
                "INSERT OR IGNORE INTO onboarding_state "
                "(id, completed, skipped, mode, current_step, updated_at) "
                "VALUES ('default', 0, 0, 'beginner', 0, ?)",
                (utc_now(),),
            )
            row = self.db.require("onboarding_state", "default")
            completed = bool(row["completed"])
            skipped = bool(row["skipped"])
            mode = row["mode"] if row["mode"] in ONBOARDING_MODES else "beginner"
            step = max(0, min(int(row["current_step"]), last))

            if action == "set_mode":
                if requested_mode is not None:
                    mode = requested_mode
            elif action in {"go", "pause"}:
                if requested_step is not None:
                    step = requested_step
            elif action == "next":
                step = min(step + 1, last)
            elif action == "previous":
                step = max(step - 1, 0)
            elif action == "skip":
                skipped = True
                completed = False
            elif action == "complete":
                completed = True
                skipped = False
                step = last
            elif action == "restart":
                completed = False
                skipped = False
                step = 0

            self.db.conn.execute(
                "UPDATE onboarding_state SET completed = ?, skipped = ?, mode = ?, "
                "current_step = ?, updated_at = ? WHERE id = 'default'",
                (int(completed), int(skipped), mode, step, utc_now()),
            )
        self.db.record_event(
            "onboarding", "default", action,
            {"completed": completed, "skipped": skipped, "mode": mode, "current_step": step},
        )
        return self.state()
