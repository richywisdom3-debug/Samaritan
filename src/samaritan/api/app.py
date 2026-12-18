"""FastAPI application: JSON API for the CLI/GUI plus the server-rendered workspace.

Design rules enforced here:

* Loopback binding only (enforced in ``Settings.validate``).
* Every mutation goes through the same service layer the CLI uses, so the GUI can
  never display a state the backend cannot produce.
* No endpoint fabricates data: a missing inventory, policy snapshot or PoC run is
  reported as absent, never as an empty success.
* Errors are structured ``{"error": {"code", "message", "context"}}``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from ..agents.registry import REGISTRY
from ..bounty.findings import STATES
from ..bounty.program import retrieve_immunefi
from ..config import Settings
from ..console import HELP_LINES, Console
from ..core.engine import STAGE_LABELS, AuditEngine
from ..database import Database
from ..desktop import DesktopController, DesktopDisabled, DesktopUnsupported
from ..errors import NotFoundError, OutOfRangeError, SamaritanError, ValidationError
from ..media import ImageStore, normalize
from ..observability import get_logger, setup_logging
from ..onboarding import (
    ONBOARDING_MODES,
    ONBOARDING_STEPS,
    OnboardingStore,
    safe_demo_payload,
)
from ..reporting import ReportStore
from ..security.scope import ACTIVITY_KINDS
from ..utils import utc_now
from ..verification.poc import SCENARIOS, PocLab
from ..verification.runner import detect_tools

log = get_logger("api")

PACKAGE_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = PACKAGE_DIR / "templates"
STATIC_DIR = PACKAGE_DIR / "static"

TOOL_PROBES = ("git", "forge", "cast", "anvil", "solc", "slither", "echidna")

SAFETY_STATEMENT = (
    "SAMARITAN analyses source you already hold, executes proofs of concept in a local "
    "sandbox, and prepares reports. It never submits reports, never contacts a live "
    "deployment and never publishes anything. A human researcher reviews and submits."
)

def create_app(settings: Settings, db: Database) -> FastAPI:
    setup_logging(settings.paths.logs, settings.log_level)
    app = FastAPI(
        title="SAMARITAN",
        version="0.1.0",
        description="Offline-first Web3 security research workspace (loopback only).",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )

    engine = AuditEngine(settings, db)
    findings = engine.findings
    onboarding = OnboardingStore(db)
    images = ImageStore(settings.paths.images, db)
    reports = ReportStore(db, findings, settings.paths.reports, images)
    poc = PocLab(settings.paths.artifacts / "poc", findings, _python_exe())
    desktop = DesktopController(settings.safety, settings.paths.artifacts / "screenshots")

    # Expose the service graph so the CLI, tests and any operator tooling share the
    # exact objects the HTTP layer uses (no second, divergent code path).
    app.state.settings = settings
    app.state.db = db
    app.state.engine = engine
    app.state.onboarding = onboarding
    app.state.findings = findings
    app.state.reports = reports
    app.state.poc = poc
    app.state.images = images
    app.state.desktop = desktop

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
    templates.env.filters["pretty"] = lambda value: json.dumps(value, indent=2, default=str)

    # ------------------------------------------------------------ error layer
    # The error hierarchy already declares its own HTTP status, so there is a single
    # source of truth for how a failure is presented to the API consumer.
    @app.exception_handler(SamaritanError)
    async def samaritan_error(_: Request, exc: SamaritanError) -> JSONResponse:
        return JSONResponse(
            status_code=getattr(exc, "http_status", 500), content={"error": exc.to_dict()}
        )

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > settings.max_request_bytes:
            return JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "code": "PAYLOAD_TOO_LARGE",
                        "message": "Request body exceeds the configured limit.",
                    }
                },
            )
        return await call_next(request)

    def tools() -> dict[str, Any]:
        return detect_tools(TOOL_PROBES)

    # -------------------------------------------------------------- API: core
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "samaritan",
            "version": "0.1.0",
            "schema_version": db.schema_version(),
            "time": utc_now(),
            "loopback_only": True,
        }

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        payload = engine.status()
        payload["tools"] = tools()
        payload["poc_engines"] = poc.engines()
        payload["safety_statement"] = SAFETY_STATEMENT
        payload["workspace"] = str(settings.paths.root)
        payload["activity_kinds"] = list(ACTIVITY_KINDS)
        return payload

    @app.get("/api/config")
    def config() -> dict[str, Any]:
        payload = settings.as_dict()
        payload["safety_statement"] = SAFETY_STATEMENT
        payload["tools"] = tools()
        return payload

    @app.post("/api/config")
    def update_config(payload: dict[str, Any]) -> dict[str, Any]:
        """Persist runtime-safe switches so the GUI can toggle them without env vars.

        Only the two analysis switches are writable here. Safety gates that gate
        external effects (live target testing, report submission, desktop control)
        stay environment-only and can never be turned on over HTTP.
        """
        allowed = {"allow_external_analyzers", "analyzer_timeout_s"}
        updated: dict[str, Any] = {}
        for key, value in (payload or {}).items():
            if key not in allowed:
                raise ValidationError(
                    f"Setting {key!r} is not changeable at runtime; it is controlled by "
                    "the environment."
                )
            if key == "allow_external_analyzers":
                settings.safety.allow_external_analyzers = bool(value)
            elif key == "analyzer_timeout_s":
                settings.safety.analyzer_timeout_s = max(5, min(int(value), 7200))
            updated[key] = getattr(settings.safety, key)
        db.record_event("config", "runtime", "updated", updated)
        out = settings.as_dict()
        out["safety_statement"] = SAFETY_STATEMENT
        out["tools"] = tools()
        out["updated"] = updated
        return out

    @app.get("/api/agents")
    def agents() -> dict[str, Any]:
        return {
            "agents": [
                {
                    "name": spec.name,
                    "purpose": spec.purpose,
                    "experimental": spec.experimental,
                    "tools": list(spec.allowed_tools),
                    "inputs": list(spec.input_schema),
                    "outputs": list(spec.output_schema),
                    "max_seconds": spec.max_seconds,
                    "refusals": list(spec.refusal_conditions),
                    "deterministic": spec.deterministic is not None,
                }
                for spec in REGISTRY.values()
            ]
        }

    @app.get("/api/poc/scenarios")
    def poc_scenarios() -> dict[str, Any]:
        return {
            "engines": poc.engines(),
            "scenarios": [
                {
                    "id": s.id,
                    "technical_class": s.technical_class,
                    "title": s.title,
                    "consequence": s.consequence,
                    "has_forge_test": bool(s.forge_test),
                }
                for s in SCENARIOS
            ],
        }

    @app.get("/api/events")
    def events(limit: int = 100) -> dict[str, Any]:
        rows = db.query(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),)
        )
        return {"events": rows}

    # ---------------------------------------------------------- API: onboarding
    @app.get("/api/onboarding")
    def onboarding_state() -> dict[str, Any]:
        return onboarding.state()

    @app.post("/api/onboarding")
    def update_onboarding(payload: dict[str, Any]) -> dict[str, Any]:
        return onboarding.update(payload)

    @app.post("/api/onboarding/restart")
    def restart_onboarding() -> dict[str, Any]:
        return onboarding.update({"action": "restart"})

    @app.get("/api/onboarding/demo")
    def onboarding_demo() -> dict[str, Any]:
        return safe_demo_payload()

    @app.get("/api/onboarding/meta")
    def onboarding_meta() -> dict[str, Any]:
        return {
            "modes": list(ONBOARDING_MODES),
            "step_count": len(ONBOARDING_STEPS),
            "steps": [
                {
                    "id": step["id"],
                    "title": step["title"],
                    "targets": list(step["targets"]),
                    "page": step["page"],
                }
                for step in ONBOARDING_STEPS
            ],
        }

    # ------------------------------------------------------------ API: programs
    @app.get("/api/programs")
    def programs() -> dict[str, Any]:
        return {
            "programs": engine.programs.list_programs(),
            "snapshots": engine.programs.list_snapshots(),
        }

    @app.post("/api/programs/fetch")
    def fetch_program(payload: dict[str, Any]) -> dict[str, Any]:
        slug = str(payload.get("slug", "")).strip()
        # Default to the configured safety setting. Defaulting to True let any local
        # HTTP client fetch policy pages even when SAMARITAN_ALLOW_NETWORK_FETCH was
        # off, contradicting the documented gate.
        allow_network = bool(payload.get("allow_network", settings.safety.allow_network_fetch))
        snapshot = retrieve_immunefi(engine.programs, slug, allow_network=allow_network)
        return snapshot.to_dict()

    @app.get("/api/programs/{snapshot_id}")
    def program_snapshot(snapshot_id: str) -> dict[str, Any]:
        snapshot = engine.programs.get_snapshot(snapshot_id)
        if snapshot is None:
            raise NotFoundError(f"Policy snapshot not found: {snapshot_id}")
        return snapshot.to_dict()

    def _snapshot_or_404(snapshot_id: str):
        snapshot = engine.programs.get_snapshot(snapshot_id)
        if snapshot is None:
            raise NotFoundError(f"Policy snapshot not found: {snapshot_id}")
        return snapshot

    @app.get("/api/programs/{snapshot_id}/research-gate")
    def program_research_gate(snapshot_id: str) -> dict[str, Any]:
        return engine.research.gate(_snapshot_or_404(snapshot_id))

    @app.get("/api/programs/{snapshot_id}/research-sources")
    def program_research_sources(snapshot_id: str) -> dict[str, Any]:
        snapshot = _snapshot_or_404(snapshot_id)
        return {"sources": engine.research.list_sources(snapshot.program_id)}

    @app.post("/api/programs/{snapshot_id}/research/record")
    def record_program_research(snapshot_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        snapshot = _snapshot_or_404(snapshot_id)
        source_urls = payload.get("source_urls") or []
        if not isinstance(source_urls, list):
            raise ValidationError("source_urls must be a list")
        return engine.research.record_item(
            snapshot,
            str(payload.get("item", "")).strip(),
            str(payload.get("status", "")).strip(),
            str(payload.get("evidence", "")),
            source_urls=[str(u) for u in source_urls],
            actor=str(payload.get("actor", "human:operator")),
        )

    @app.post("/api/programs/{snapshot_id}/research/source")
    def record_program_source(snapshot_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        snapshot = _snapshot_or_404(snapshot_id)
        return engine.research.add_source(
            snapshot,
            str(payload.get("title", "")),
            str(payload.get("url", "")),
            source_type=str(payload.get("source_type", "program_page")),
            status=str(payload.get("status", "CAPTURED")),
            excerpt=str(payload.get("excerpt", "")),
            local_path=str(payload.get("local_path", "")),
            accessed_at=str(payload.get("accessed_at", "")),
            notes=str(payload.get("notes", "")),
        )

    @app.post("/api/scope/evaluate")
    def evaluate_scope(payload: dict[str, Any]) -> dict[str, Any]:
        snapshot_id = str(payload.get("snapshot_id", "")).strip()
        audit_id = str(payload.get("audit_id", "")).strip()
        asset = str(payload.get("asset", "")).strip()
        activity = str(payload.get("activity", "LOCAL_SOURCE_ANALYSIS")).strip().upper()
        snapshot = engine.programs.get_snapshot(snapshot_id)
        if snapshot is None:
            raise NotFoundError(f"Policy snapshot not found: {snapshot_id}")
        db.require("audits", audit_id)
        decision = engine.scope.evaluate(audit_id, snapshot, asset, activity)
        return decision.to_dict()

    # -------------------------------------------------------------- API: audits
    @app.get("/api/audits")
    def list_audits() -> dict[str, Any]:
        return {"audits": engine.list_audits()}

    @app.post("/api/audits")
    def create_audit(payload: dict[str, Any]) -> dict[str, Any]:
        # `program_snapshot_id` is the documented key; earlier GUI code posted it as
        # `program` and the value was silently dropped, creating an audit with no
        # policy snapshot. Accept both names.
        snapshot_id = str(
            payload.get("program_snapshot_id") or payload.get("program") or ""
        ).strip()
        return engine.create_audit(
            name=str(payload.get("name", "")).strip(),
            repository_url=str(payload.get("repository_url", "")).strip(),
            program_snapshot_id=snapshot_id or None,
        )

    @app.get("/api/audit-programs")
    def audit_program_options() -> dict[str, Any]:
        return {
            "programs": engine.programs.list_programs(),
            "snapshots": engine.programs.list_snapshots(),
        }

    @app.get("/api/audits/{audit_id}")
    def get_audit(audit_id: str) -> dict[str, Any]:
        audit = engine.get_audit(audit_id)
        audit["findings"] = [f.to_dict() for f in findings.list(audit_id)]
        audit["inventory"] = engine.latest_inventory(audit_id)
        audit["reports"] = reports.list(audit_id)
        return audit

    @app.post("/api/audits/{audit_id}/run")
    def run_audit(audit_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = payload or {}
        return engine.run(
            audit_id,
            allow_model=bool(body.get("allow_model", True)),
            resume=bool(body.get("resume", False)),
        )

    @app.delete("/api/audits/{audit_id}")
    def delete_audit(audit_id: str) -> dict[str, Any]:
        engine.delete_audit(audit_id)
        return {"deleted": audit_id}

    @app.get("/api/audits/{audit_id}/inventory")
    def audit_inventory(audit_id: str) -> dict[str, Any]:
        inventory = engine.latest_inventory(audit_id)
        if inventory is None:
            raise NotFoundError("No inventory stored for this audit")
        return inventory

    @app.post("/api/audits/{audit_id}/reports")
    def audit_reports(audit_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = payload or {}
        formats = _formats(body)
        return reports.generate_audit(audit_id, formats)

    # ------------------------------------------------------------ API: findings
    @app.get("/api/findings")
    def list_findings(audit_id: str = "", state: str = "") -> dict[str, Any]:
        if state and state not in STATES:
            raise ValidationError(f"Unknown state: {state}")
        rows = findings.list(audit_id or None, state or None)
        return {"findings": [f.to_dict() for f in rows]}

    @app.get("/api/findings/{finding_id}")
    def get_finding(finding_id: str) -> dict[str, Any]:
        finding = findings.get(finding_id)
        return {
            "finding": finding.to_dict(),
            "evidence": findings.evidence_for(finding_id),
            "poc_runs": findings.poc_runs(finding_id),
            "reviews": findings.reviews(finding_id),
            "transitions": findings.transitions(finding_id),
            "allowed_transitions": sorted(_allowed(finding.state)),
        }

    @app.post("/api/findings/{finding_id}/transition")
    def transition_finding(finding_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        finding = findings.transition(
            finding_id,
            str(payload.get("state", "")).strip(),
            actor=str(payload.get("actor", "human:operator")),
            reason=str(payload.get("reason", "")),
        )
        return finding.to_dict()

    @app.post("/api/findings/{finding_id}/review")
    def review_finding(finding_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        review_id = findings.add_review(
            finding_id,
            str(payload.get("reviewer", "")).strip(),
            str(payload.get("verdict", "")).strip(),
            str(payload.get("rationale", "")).strip(),
        )
        return {"review_id": review_id}

    @app.post("/api/findings/{finding_id}/impact")
    def map_finding_impact(finding_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        snapshot_id = str(payload.get("snapshot_id", "")).strip()
        impact_id = str(payload.get("impact_id", "")).strip()
        snapshot = engine.programs.get_snapshot(snapshot_id)
        if snapshot is None:
            raise NotFoundError(f"Policy snapshot not found: {snapshot_id}")
        impact = next((i for i in snapshot.profile.impacts if i.id == impact_id), None)
        if impact is None:
            raise ValidationError(f"Impact {impact_id!r} is not present in this snapshot")
        finding = findings.set_impact(
            finding_id, impact.description, impact.id, impact.severity, snapshot.id
        )
        return finding.to_dict()

    @app.post("/api/findings/{finding_id}/verify")
    def verify_finding(finding_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = payload or {}
        return poc.run(finding_id, timeout=int(body.get("timeout", 180)))

    @app.post("/api/findings/{finding_id}/reports")
    def finding_reports(finding_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = payload or {}
        audit_id = str(body.get("audit_id", "")).strip() or findings.get(finding_id).audit_id
        return reports.generate_finding(audit_id, finding_id, _formats(body))

    # ------------------------------------------------- API: desktop control
    # Local host only, gated by SafetyConfig.allow_desktop_control. There is no remote
    # path to these endpoints and no background thread that drives input on its own:
    # every action is an explicit operator request.
    @app.get("/api/desktop/status")
    def desktop_status() -> dict[str, Any]:
        return desktop.status()

    @app.get("/api/desktop/events")
    def desktop_events(limit: int = 50) -> dict[str, Any]:
        return {"events": desktop.recent(max(1, min(limit, 200)))}

    @app.post("/api/desktop/move")
    def desktop_move(payload: dict[str, Any]) -> dict[str, Any]:
        event = desktop.move(int(payload.get("x", 0)), int(payload.get("y", 0)))
        _raise_desktop(event)
        return event.to_dict()

    @app.post("/api/desktop/click")
    def desktop_click(payload: dict[str, Any]) -> dict[str, Any]:
        x, y = payload.get("x"), payload.get("y")
        event = desktop.click(
            None if x is None else int(x),
            None if y is None else int(y),
            button=str(payload.get("button", "left")),
            double=bool(payload.get("double", False)),
        )
        _raise_desktop(event)
        return event.to_dict()

    @app.post("/api/desktop/type")
    def desktop_type(payload: dict[str, Any]) -> dict[str, Any]:
        event = desktop.type_text(str(payload.get("text", "")))
        _raise_desktop(event)
        return event.to_dict()

    @app.post("/api/desktop/key")
    def desktop_key(payload: dict[str, Any]) -> dict[str, Any]:
        event = desktop.hotkey(str(payload.get("combo", "")))
        _raise_desktop(event)
        return event.to_dict()

    @app.post("/api/desktop/screenshot")
    def desktop_screenshot(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = payload or {}
        result = desktop.screenshot(str(body.get("label", "capture")))
        if not result.get("ok"):
            _raise_desktop_error(str(result.get("error", "screenshot failed")))
        return result

    @app.post("/api/desktop/stop")
    def desktop_stop() -> dict[str, Any]:
        return desktop.stop()

    # ---------------------------------------------------------- API: images
    # Uploads arrive as base64 JSON so the browser uses the same request path as every
    # other action here. Only audited bytes reach ImageStore, which re-encodes from
    # decoded pixels and recomputes the digest itself.
    @app.post("/api/findings/{finding_id}/images")
    def upload_finding_image(finding_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        finding = findings.get(finding_id)
        data = _decode_upload(payload)
        return images.add(
            finding.audit_id,
            finding_id,
            str(payload.get("filename", "image")),
            data,
            label=str(payload.get("label", "")),
        )

    @app.get("/api/findings/{finding_id}/images")
    def list_finding_images(finding_id: str) -> dict[str, Any]:
        return {"images": images.list_for_finding(finding_id)}

    @app.get("/api/audits/{audit_id}/images")
    def list_audit_images(audit_id: str) -> dict[str, Any]:
        return {"images": images.list_for_audit(audit_id)}

    @app.get("/api/images/{image_id}")
    def show_image(image_id: str):
        row, data = images.read(image_id)
        return Response(
            content=data,
            media_type=row["mime"],
            headers={
                "Cache-Control": "private, max-age=300",
                "X-Content-Type-Options": "nosniff",
                # Uploaded filename/mime never reach a response header; an image id
                # comes from our own prefix and the subtype is an allowlisted token.
                "Content-Disposition": (
                    f'inline; filename="image-{row["id"]}.'
                    f'{row["mime"].split("/")[-1] if "/" in row["mime"] else "bin"}"'
                ),
            },
        )

    @app.delete("/api/images/{image_id}")
    def delete_image(image_id: str) -> dict[str, Any]:
        images.remove(image_id)
        return {"deleted": image_id}

    @app.post("/api/images/probe")
    def probe_image(payload: dict[str, Any]) -> dict[str, Any]:
        """Validate an image without storing it, so the GUI can show real dimensions."""
        cleaned = normalize(_decode_upload(payload))
        return {
            "mime": cleaned.mime,
            "width": cleaned.width,
            "height": cleaned.height,
            "bytes": len(cleaned.data),
            "source_format": cleaned.source_format,
        }

    # ------------------------------------------------------------- API: reports
    @app.get("/api/reports")
    def list_reports(audit_id: str = "") -> dict[str, Any]:
        return {"reports": reports.list(audit_id or None)}

    @app.post("/api/reports/{report_id}/review")
    def review_report(report_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return reports.set_review_state(
            report_id,
            str(payload.get("state", "REVIEWED")).strip(),
            str(payload.get("note", "")),
        )

    @app.get("/api/reports/{report_id}/download")
    def download_report(report_id: str):
        row = db.query_one("SELECT * FROM reports WHERE id = ?", (report_id,))
        if row is None:
            raise NotFoundError(f"Report not found: {report_id}")
        path = Path(row["path"]).resolve()
        try:
            path.relative_to(settings.paths.reports.resolve())
        except ValueError as exc:
            raise ValidationError(
                "Report path escapes the workspace reports directory"
            ) from exc
        if not path.exists():
            raise NotFoundError("Report artifact is missing from disk")
        filename = path.name
        if path.suffix in {".md", ".html", ".json"}:
            return PlainTextResponse(
                path.read_text(encoding="utf-8"),
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        return FileResponse(path, filename=filename, media_type="application/pdf")

    # ------------------------------------------------------------------ pages
    def page(request: Request, template: str, **context: Any) -> HTMLResponse:
        base: dict[str, Any] = {
            "request": request,
            "workspace": str(settings.paths.root),
            "version": "0.1.0",
            "safety_statement": SAFETY_STATEMENT,
            "network_enabled": settings.safety.allow_network_fetch,
            "states": STATES,
            "stage_labels": STAGE_LABELS,
            "activity_kinds": ACTIVITY_KINDS,
            "onboarding": onboarding.state(),
            "onboarding_steps": ONBOARDING_STEPS,
            "onboarding_modes": ONBOARDING_MODES,
        }
        base.update(context)
        # Starlette >= 0.42 takes the request first; the ordering here is explicit
        # rather than positional so a version bump cannot silently shuffle arguments.
        return templates.TemplateResponse(request=request, name=template, context=base)

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request) -> HTMLResponse:
        all_findings = findings.list()
        by_state: dict[str, int] = {}
        for finding in all_findings:
            by_state[finding.state] = by_state.get(finding.state, 0) + 1
        return page(
            request,
            "dashboard.html",
            audits=engine.list_audits(),
            finding_count=len(all_findings),
            by_state=by_state,
            tools=tools(),
            poc_engines=poc.engines(),
            models=engine.router.health(),
            snapshots=engine.programs.list_snapshots(),
            events=db.query("SELECT * FROM events ORDER BY id DESC LIMIT 12"),
        )

    @app.get("/audits", response_class=HTMLResponse)
    def audits_page(request: Request) -> HTMLResponse:
        return page(
            request,
            "audits.html",
            audits=engine.list_audits(),
            snapshots=engine.programs.list_snapshots(),
        )

    @app.get("/audits/{audit_id}", response_class=HTMLResponse)
    def audit_page(request: Request, audit_id: str) -> HTMLResponse:
        audit = engine.get_audit(audit_id)
        return page(
            request,
            "audit_detail.html",
            audit=audit,
            inventory=engine.latest_inventory(audit_id),
            findings=findings.list(audit_id),
            reports=reports.list(audit_id),
            repo=engine.repos.for_audit(audit_id),
            agent_runs=db.query(
                "SELECT * FROM agent_runs WHERE audit_id = ? ORDER BY id DESC LIMIT 20",
                (audit_id,),
            ),
        )

    @app.get("/programs", response_class=HTMLResponse)
    def programs_page(request: Request) -> HTMLResponse:
        return page(
            request,
            "programs.html",
            programs=engine.programs.list_programs(),
            snapshots=engine.programs.list_snapshots(),
        )

    @app.get("/findings", response_class=HTMLResponse)
    def findings_page(request: Request, state: str = "") -> HTMLResponse:
        return page(
            request,
            "findings.html",
            findings=findings.list(state=state or None),
            active_state=state,
        )

    @app.get("/findings/{finding_id}", response_class=HTMLResponse)
    def finding_page(request: Request, finding_id: str) -> HTMLResponse:
        finding = findings.get(finding_id)
        snapshot = (
            engine.programs.get_snapshot(finding.impact_snapshot_id)
            if finding.impact_snapshot_id
            else None
        )
        return page(
            request,
            "finding_detail.html",
            finding=finding,
            evidence=findings.evidence_for(finding_id),
            images=images.list_for_finding(finding_id),
            poc_runs=findings.poc_runs(finding_id),
            reviews=findings.reviews(finding_id),
            transitions=findings.transitions(finding_id),
            allowed_transitions=sorted(_allowed(finding.state)),
            audit=db.require("audits", finding.audit_id),
            snapshot=snapshot,
            reports=[r for r in reports.list(finding.audit_id) if r["finding_id"] == finding_id],
            poc_engines=poc.engines(),
        )

    @app.get("/poc", response_class=HTMLResponse)
    def poc_page(request: Request) -> HTMLResponse:
        return page(
            request,
            "poc.html",
            scenarios=SCENARIOS,
            engines=poc.engines(),
            runs=db.query(
                """
                SELECT r.*, f.title AS finding_title
                FROM poc_runs r LEFT JOIN findings f ON f.id = r.finding_id
                ORDER BY r.id DESC LIMIT 40
                """
            ),
        )

    @app.get("/reports", response_class=HTMLResponse)
    def reports_page(request: Request) -> HTMLResponse:
        return page(request, "reports.html", reports=reports.list())

    @app.get("/agents", response_class=HTMLResponse)
    def agents_page(request: Request) -> HTMLResponse:
        return page(
            request,
            "agents.html",
            agents=list(REGISTRY.values()),
            agent_runs=db.query(
                """
                SELECT a.*, au.name AS audit_name
                FROM agent_runs a LEFT JOIN audits au ON au.id = a.audit_id
                ORDER BY a.id DESC LIMIT 30
                """
            ),
            models=engine.router.health(),
        )

    @app.get("/config", response_class=HTMLResponse)
    def config_page(request: Request) -> HTMLResponse:
        return page(
            request,
            "config.html",
            config=settings.as_dict(),
            safety=settings.safety.public_view(),
            tools=tools(),
        )

    # ------------------------------------------------------------ API: console
    @app.get("/api/console/messages")
    def console_messages(thread: str = "main", limit: int = 200) -> dict[str, Any]:
        loaded = Console(settings, db, engine, findings, reports, poc).history(
            thread, max(1, min(limit, 500))
        )
        return {
            "thread": thread,
            "messages": loaded,
            "threads": Console(settings, db, engine, findings, reports, poc).threads(),
            "helpers": [{"command": c, "description": d} for c, d in HELP_LINES],
        }

    @app.post("/api/console/say")
    def console_say(payload: dict[str, Any]) -> dict[str, Any]:
        text = str(payload.get("text", "")).strip()
        thread = str(payload.get("thread", "main"))
        reply = Console(settings, db, engine, findings, reports, poc).say(text, thread)
        return reply.to_dict()

    @app.get("/console", response_class=HTMLResponse)
    def console_page(request: Request) -> HTMLResponse:
        surface = Console(settings, db, engine, findings, reports, poc)
        return page(
            request,
            "console.html",
            messages=surface.history("main"),
            threads=surface.threads(),
            helpers=[{"command": c, "description": d} for c, d in HELP_LINES],
            models=surface.router.health(),
        )

    return app


_ALLOWED_FORMATS = ("md", "html", "json", "pdf")


def _formats(body: dict[str, Any]) -> tuple[str, ...]:
    """Validate requested report formats instead of passing arbitrary strings through.

    Previously ``tuple(body.get("formats") or (...))`` turned "md" into ('m','d')
    and accepted any junk; unknown formats are now refused with a 400 and formats
    must be a list of strings.
    """
    raw = body.get("formats")
    if raw is None:
        return _ALLOWED_FORMATS
    if isinstance(raw, str) or not isinstance(raw, (list, tuple)):
        raise ValidationError("formats must be a list of format names")
    formats = tuple(str(item) for item in raw)
    unknown = [fmt for fmt in formats if fmt not in _ALLOWED_FORMATS]
    if unknown or not formats:
        raise ValidationError(
            f"Unsupported report format(s): {unknown or list(formats)}; allowed: {list(_ALLOWED_FORMATS)}"
        )
    return formats


def _allowed(state: str) -> frozenset[str] | set[str]:
    from ..bounty.findings import ALLOWED_TRANSITIONS

    return ALLOWED_TRANSITIONS.get(state, set())


def _python_exe() -> str:
    import sys

    return sys.executable


def _raise_desktop_error(message: str) -> None:
    """Map a desktop failure onto its real HTTP status.

    A closed safety gate is 403 and an unsupported platform is 501; collapsing both to
    400 would tell the operator their request was malformed when it was actually refused.
    """
    text = (message or "desktop control failed").strip()
    low = text.lower()
    if "disabled" in low or "allow_desktop_control" in low:
        raise DesktopDisabled(text)
    if "outside the screen" in low or "unknown mouse button" in low:
        raise OutOfRangeError(text)
    raise DesktopUnsupported(text)


def _raise_desktop(event: Any) -> None:
    if not event.ok:
        _raise_desktop_error(event.error)


def _decode_upload(payload: dict[str, Any]) -> bytes:
    """Decode a base64 upload body, refusing anything that is not clean base64."""
    import base64
    import binascii

    raw = payload.get("content_base64")
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationError("content_base64 is required")
    blob = raw.strip()
    if blob.startswith("data:"):
        # Tolerate a data: URL from the browser, but ignore the declared type entirely:
        # the format is decided by decoding the bytes, never by a label.
        _, _, blob = blob.partition(",")
    blob = blob.replace("\n", "").replace("\r", "")
    if len(blob) > 40_000_000:
        raise ValidationError("Encoded upload is larger than the 30 MB payload limit")
    try:
        return base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationError(f"content_base64 is not valid base64: {exc}") from exc
