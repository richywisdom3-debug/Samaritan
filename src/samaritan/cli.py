"""SAMARITAN command line interface.

Every command prints either human-readable output or ``--json`` machine output.
Exit codes are stable: 0 success, 1 failure/blocked, 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .agents.registry import REGISTRY, validate_registry
from .blockchain.ingest import RepoStore
from .bounty.findings import STATES, FindingStore
from .bounty.program import ProgramStore, retrieve_immunefi
from .bounty.research import (
    GATE_ITEM_KEYS,
    RESEARCH_STATUSES,
    SOURCE_STATUSES,
    SOURCE_TYPES,
)
from .config import Settings, load_settings
from .core.engine import AuditEngine
from .database import open_database
from .errors import SamaritanError
from .observability import setup_logging
from .reporting import ReportStore
from .security.scope import EXTERNAL_TESTING, LOCAL_ANALYSIS, ScopeGate
from .utils import utc_now
from .verification.poc import SCENARIOS, PocLab
from .verification.runner import detect_tools, tool_version

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="samaritan",
        description="Offline-first Web3 security research workspace. Local analysis and "
                    "local PoC only; nothing is submitted or published for you.",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--root", help="workspace root (overrides SAMARITAN_ROOT)")
    parser.add_argument("--db", help="database path (overrides SAMARITAN_DB)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="workspace, database and provider summary")
    sub.add_parser("doctor", help="environment and toolchain diagnostics")
    sub.add_parser("selftest", help="run the full self-verification suite")
    sub.add_parser("agents", help="list registered agents and schemas")
    sub.add_parser("scenarios", help="list validated PoC scenarios")
    chat = sub.add_parser("chat", help="operator console: give directions in natural language")
    chat.add_argument("message", nargs="*", help="direction to run; omit for interactive mode")
    chat.add_argument("--thread", default="main", help="conversation thread id")

    init = sub.add_parser("init", help="create the workspace layout and database")
    init.add_argument("--force", action="store_true", help="re-run migrations on an existing db")

    program = sub.add_parser("program", help="program policy snapshots")
    program_sub = program.add_subparsers(dest="program_command", required=True)
    fetch = program_sub.add_parser("fetch", help="retrieve and version a program policy")
    fetch.add_argument("--immunefi", required=True, metavar="SLUG",
                       help="Immunefi program slug, e.g. ssvnetwork")
    fetch.add_argument("--allow-network", action="store_true",
                       help="allow this single public policy retrieval (only the policy "
                            "page is fetched; no source or finding data leaves this machine)")
    program_sub.add_parser("list", help="list stored snapshots")
    show = program_sub.add_parser("show", help="show one snapshot")
    show.add_argument("snapshot_id")
    scope = program_sub.add_parser("scope", help="record a scope decision for an asset")
    scope.add_argument("--snapshot", required=True)
    scope.add_argument("--address", required=True)
    scope.add_argument("--audit", required=True)
    scope.add_argument("--activity", default="local-source",
                       choices=["local-source", "external-testing", "policy-retrieval",
                                "source-retrieval", "report-submission"])
    gate = program_sub.add_parser(
        "research-gate", help="show the mandatory program research completion gate"
    )
    gate.add_argument("--snapshot", required=True)
    rec = program_sub.add_parser(
        "research-record", help="record one research gate item with evidence"
    )
    rec.add_argument("--snapshot", required=True)
    rec.add_argument("--item", required=True, choices=list(GATE_ITEM_KEYS))
    rec.add_argument("--status", required=True, choices=list(RESEARCH_STATUSES))
    rec.add_argument("--evidence", required=True)
    rec.add_argument("--source-url", action="append", default=[])
    rec.add_argument("--actor", default="human:operator")
    source = program_sub.add_parser(
        "research-source", help="register a primary research source"
    )
    source.add_argument("--snapshot", required=True)
    source.add_argument("--title", required=True)
    source.add_argument("--url", required=True)
    source.add_argument("--source-type", default="program_page", choices=list(SOURCE_TYPES))
    source.add_argument("--status", default="CAPTURED", choices=list(SOURCE_STATUSES))
    source.add_argument("--excerpt", default="")
    source.add_argument("--local-path", default="")
    source.add_argument("--notes", default="")
    source.add_argument("--accessed-at", default="")
    sources = program_sub.add_parser("research-sources", help="list registered research sources")
    sources.add_argument("--snapshot", required=True)

    audit = sub.add_parser("audit", help="audit lifecycle")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    new = audit_sub.add_parser("new", help="create an audit")
    new.add_argument("--name", required=True)
    new.add_argument("--repo", default="", help="https clone URL")
    new.add_argument("--program", default="", help="policy snapshot id")
    run = audit_sub.add_parser("run", help="execute (or resume) an audit")
    run.add_argument("audit_id")
    run.add_argument("--resume", action="store_true")
    run.add_argument("--no-model", action="store_true", help="deterministic only")
    local = audit_sub.add_parser("local", help="pin an existing local git checkout")
    local.add_argument("audit_id")
    local.add_argument("path")
    audit_sub.add_parser("list", help="list audits")
    adel = audit_sub.add_parser("delete", help="delete an audit and its derived rows/reports")
    adel.add_argument("audit_id")
    show_audit = audit_sub.add_parser("show", help="show one audit with stages")
    show_audit.add_argument("audit_id")
    inv = audit_sub.add_parser("inventory", help="print the stored inventory")
    inv.add_argument("audit_id")

    findings = sub.add_parser("findings", help="finding lifecycle")
    findings_sub = findings.add_subparsers(dest="findings_command", required=True)
    flist = findings_sub.add_parser("list", help="list findings")
    flist.add_argument("--audit")
    flist.add_argument("--state", choices=list(STATES))
    fshow = findings_sub.add_parser("show", help="show one finding")
    fshow.add_argument("finding_id")
    ftrans = findings_sub.add_parser("transition", help="move a finding to a new state")
    ftrans.add_argument("finding_id")
    ftrans.add_argument("state", choices=list(STATES))
    ftrans.add_argument("--actor", default="human:operator")
    ftrans.add_argument("--reason", default="")
    freview = findings_sub.add_parser("review", help="attach an independent review")
    freview.add_argument("finding_id")
    freview.add_argument("verdict",
                         choices=["CONFIRMED", "REJECTED", "NEEDS_MORE_EVIDENCE", "INCONCLUSIVE"])
    freview.add_argument("--reviewer", required=True)
    freview.add_argument("--rationale", required=True)
    fimpact = findings_sub.add_parser("impact", help="map a finding to exact policy wording")
    fimpact.add_argument("finding_id")
    fimpact.add_argument("--snapshot", required=True)
    fimpact.add_argument("--impact-id", required=True)

    verify = sub.add_parser("verify", help="run a local PoC for a finding")
    verify.add_argument("finding_id")
    verify.add_argument("--timeout", type=int, default=180)

    report = sub.add_parser("report", help="generate reports")
    report_sub = report.add_subparsers(dest="report_command", required=True)
    rfind = report_sub.add_parser("finding", help="generate a finding report")
    rfind.add_argument("finding_id")
    rfind.add_argument("--audit", required=True)
    rfind.add_argument("--formats", default="md,html,json,pdf")
    raudit = report_sub.add_parser("audit", help="generate the consolidated audit report")
    raudit.add_argument("audit_id")
    raudit.add_argument("--formats", default="md,html,json,pdf")
    rlist = report_sub.add_parser("list", help="list generated reports")
    rlist.add_argument("--audit")

    serve = sub.add_parser("serve", help="start the local web workspace")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--host", default="127.0.0.1")
    return parser


# --------------------------------------------------------------------- helpers
class Context:
    def __init__(self, args: argparse.Namespace) -> None:
        env: dict[str, str] = {}
        if args.root:
            env["SAMARITAN_ROOT"] = args.root
        if args.db:
            env["SAMARITAN_DB"] = args.db
        self.args = args
        self.settings: Settings = load_settings(env=env)
        self.settings.ensure_dirs()
        setup_logging(self.settings.paths.logs)
        self.db = open_database(self.settings.paths.db)
        self.engine = AuditEngine(self.settings, self.db)
        self.findings: FindingStore = self.engine.findings
        self.programs: ProgramStore = self.engine.programs
        self.repos: RepoStore = self.engine.repos
        self.scope: ScopeGate = self.engine.scope
        self.reports = ReportStore(self.db, self.findings, self.settings.paths.reports)
        self.poc = PocLab(self.settings.paths.artifacts / "poc", self.findings, sys.executable)
        self.json = args.json


def emit(ctx: Context, payload: Any, human: str = "") -> None:
    if ctx.json:
        print(json.dumps(payload, indent=2, default=str))
    elif human:
        print(human)
    else:
        print(json.dumps(payload, indent=2, default=str))


def _kv(rows: Sequence[tuple[str, Any]]) -> str:
    width = max(len(str(k)) for k, _ in rows) if rows else 0
    return "\n".join(f"  {str(k).ljust(width)}  {v}" for k, v in rows)


# -------------------------------------------------------------------- commands
def cmd_status(ctx: Context) -> int:
    payload = ctx.engine.status()
    payload["tools"] = detect_tools(
        ["git", "forge", "cast", "anvil", "solc", "slither", "echidna"]
    )
    payload["poc_engines"] = ctx.poc.engines()
    emit(
        ctx,
        payload,
        _kv(
            [
                ("workspace", ctx.settings.paths.root),
                ("database", ctx.settings.paths.db),
                ("schema version", payload["schema_version"]),
                ("audits", payload["audits"]),
                ("findings", payload["findings"]),
                ("model providers", "available" if payload["models"]["available"] else "none configured (deterministic mode)"),
                ("forge", payload["tools"]["forge"]["path"] or "not installed"),
            ]
        ),
    )
    return EXIT_OK


def cmd_chat(ctx: Context) -> int:
    """Operator console: one direction, or an interactive session with no args."""
    from .console import Console

    surface = Console(
        ctx.settings, ctx.db, ctx.engine, ctx.findings, ctx.reports, ctx.poc
    )
    words = list(getattr(ctx.args, "message", []) or [])
    thread = getattr(ctx.args, "thread", "main") or "main"
    if words:
        reply = surface.say(" ".join(words), thread)
        emit(ctx, reply.to_dict(), reply.content)
        return EXIT_OK if reply.ok else EXIT_FAIL

    # Interactive: no model is required for any workspace direction.
    print("SAMARITAN console. 'help' lists directions, 'exit' leaves.")
    while True:
        try:
            line = input("samaritan> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return EXIT_OK
        if not line:
            continue
        if line.lower() in {"exit", "quit", ":q"}:
            return EXIT_OK
        reply = surface.say(line, thread)
        print(reply.content)
        if not reply.ok:
            print("[failed]")


def cmd_doctor(ctx: Context) -> int:
    tools = ["git", "forge", "cast", "anvil", "solc", "slither", "echidna"]
    report: dict[str, Any] = {
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "platform": sys.platform,
        "workspace": str(ctx.settings.paths.root),
        "writable": {},
        "tools": {},
        "schema_version": ctx.db.schema_version(),
        "agents": len(REGISTRY),
        "agent_problems": validate_registry(),
    }
    for name in ("reports", "artifacts", "logs", "repos"):
        path = getattr(ctx.settings.paths, name)
        probe = Path(path) / f".probe_{utc_now().replace(':', '')}"
        try:
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            report["writable"][name] = True
        except OSError:
            report["writable"][name] = False
    for tool in tools:
        report["tools"][tool] = {
            "path": detect_tools([tool])[tool]["path"],
            "version": (tool_version(tool) or "").splitlines()[0] if detect_tools([tool])[tool]["path"] else "",
            "required": tool in {"git"},
        }
    optional_missing = [
        name for name, info in report["tools"].items() if not info["path"] and not info["required"]
    ]
    report["optional_missing"] = optional_missing
    report["note"] = (
        "Missing optional tools limit on-chain-semantics PoC execution to the deterministic "
        "scenario harness; this is reported honestly in every report rather than simulated."
    )
    emit(
        ctx,
        report,
        _kv(
            [
                ("python", report["python"]),
                ("workspace", report["workspace"]),
                ("schema version", report["schema_version"]),
                ("agents", f"{report['agents']} registered, "
                           f"{len(report['agent_problems'])} problems"),
                ("dirs writable", ", ".join(k for k, v in report["writable"].items() if v) or "none"),
                ("git", report["tools"]["git"]["path"] or "MISSING"),
                ("forge", report["tools"]["forge"]["path"] or "not installed"),
                ("missing optional", ", ".join(optional_missing) or "none"),
            ]
        ),
    )
    return EXIT_OK if all(report["writable"].values()) and not report["agent_problems"] else EXIT_FAIL


def cmd_init(ctx: Context) -> int:
    ctx.settings.ensure_dirs()
    version = ctx.db.schema_version()
    emit(
        ctx,
        {"root": str(ctx.settings.paths.root), "schema_version": version},
        f"workspace ready at {ctx.settings.paths.root} (schema v{version})",
    )
    return EXIT_OK


def cmd_agents(ctx: Context) -> int:
    specs = [
        {
            "name": s.name,
            "purpose": s.purpose,
            "experimental": s.experimental,
            "tools": list(s.allowed_tools),
            "inputs": list(s.input_schema),
            "outputs": list(s.output_schema),
            "max_seconds": s.max_seconds,
            "refusals": list(s.refusal_conditions),
            "deterministic": s.deterministic is not None,
        }
        for s in REGISTRY.values()
    ]
    problems = validate_registry()
    emit_rows: list[dict[str, Any]] = specs
    emit(
        ctx,
        {"agents": specs, "problems": problems},
        "\n".join(
            f"{s['name']:24s} {'experimental ' if s['experimental'] else ''}"
            f"{s['purpose'][:70]}" for s in emit_rows
        ) + (f"\n\nregistry problems: {problems}" if problems else ""),
    )
    return EXIT_OK if not problems else EXIT_FAIL


def cmd_scenarios(ctx: Context) -> int:
    rows = [
        {
            "id": s.id,
            "technical_class": s.technical_class,
            "title": s.title,
            "consequence": s.consequence,
            "has_forge_test": bool(s.forge_test),
        }
        for s in SCENARIOS
    ]
    emit(ctx, {"scenarios": rows, "engines": ctx.poc.engines()},
         "\n".join(f"{r['id']:30s} {r['technical_class']}" for r in rows))
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ctx = Context(args)
    try:
        return dispatch(args, ctx)
    except SamaritanError as exc:
        if ctx.json:
            print(json.dumps({"error": exc.to_dict()}, indent=2, default=str))
        else:
            print(f"error [{exc.code}]: {exc.message}", file=sys.stderr)
        return EXIT_FAIL
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_FAIL


def dispatch(args: argparse.Namespace, ctx: Context) -> int:
    handlers = {
        "status": cmd_status,
        "doctor": cmd_doctor,
        "init": cmd_init,
        "agents": cmd_agents,
        "scenarios": cmd_scenarios,
        "chat": cmd_chat,
    }
    if args.command in handlers:
        return handlers[args.command](ctx)
    match args.command:
        case "program":
            return _dispatch_program(args, ctx)
        case "audit":
            return _dispatch_audit(args, ctx)
        case "findings":
            return _dispatch_findings(args, ctx)
        case "verify":
            return _dispatch_verify(args, ctx)
        case "report":
            return _dispatch_report(args, ctx)
        case "selftest":
            from .selftest import run_selftest

            result = run_selftest(ctx.settings, ctx.db)
            emit(ctx, result, _render_selftest(result))
            return EXIT_OK if result["ok"] else EXIT_FAIL
        case "serve":
            return _dispatch_serve(args, ctx)
    raise SamaritanError(f"Unknown command: {args.command}")


def _render_selftest(result: dict[str, Any]) -> str:
    lines = []
    for check in result["checks"]:
        mark = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "SKIP", "BLOCKED": "BLOCK"}[check["status"]]
        lines.append(f"[{mark}] {check['name']:<34s} {check['detail'][:96]}")
    lines.append("")
    lines.append(
        f"{result['passed']} passed, {result['failed']} failed, "
        f"{result['blocked']} blocked, {result['skipped']} skipped "
        f"in {result['duration_ms']} ms"
    )
    lines.append(f"result: {'OK' if result['ok'] else 'FAILED'}")
    return "\n".join(lines)


def _dispatch_program(args: argparse.Namespace, ctx: Context) -> int:
    if args.program_command == "fetch":
        # The flag is additive: the configured setting can enable retrieval, and a
        # one-off --allow-network can enable it for this command alone. It can never
        # be used to disable a policy the operator already configured.
        allowed = ctx.settings.safety.allow_network_fetch or args.allow_network
        snapshot = retrieve_immunefi(ctx.programs, args.immunefi, allow_network=allowed)
        emit(
            ctx,
            snapshot.to_dict(),
            _kv(
                [
                    ("snapshot", snapshot.id),
                    ("program", snapshot.profile.name),
                    ("slug", snapshot.profile.slug),
                    ("version", snapshot.version),
                    ("status", snapshot.status),
                    ("max bounty", snapshot.profile.max_bounty),
                    ("assets", len(snapshot.profile.assets)),
                    ("repositories", len(snapshot.profile.repositories)),
                    ("impacts", len(snapshot.profile.impacts)),
                    ("poc required", snapshot.profile.poc_required),
                    ("policy updated", snapshot.profile.policy_updated_at),
                    ("content hash", snapshot.content_hash[:16]),
                ]
            ),
        )
        return EXIT_OK
    if args.program_command == "list":
        rows = [
            {
                "id": r["id"], "program": r["program_id"], "version": r["version"],
                "status": r["status"], "retrieved_at": r["retrieved_at"],
                "source": r["source_url"],
            }
            for r in ctx.programs.list_snapshots()
        ]
        emit(ctx, {"snapshots": rows},
             "\n".join(f"{r['id']}  v{r['version']}  {r['status']:10s} {r['source']}"
                       for r in rows) or "no snapshots")
        return EXIT_OK
    if args.program_command == "show":
        shown = ctx.programs.get_snapshot(args.snapshot_id)
        if shown is None:
            raise SamaritanError(f"Snapshot not found: {args.snapshot_id}")
        emit(ctx, shown.to_dict(), json.dumps(shown.to_dict(), indent=2, default=str)[:6000])
        return EXIT_OK
    if args.program_command == "scope":
        scoped = ctx.programs.get_snapshot(args.snapshot)
        if scoped is None:
            raise SamaritanError(f"Snapshot not found: {args.snapshot}")
        decision = ctx.scope.evaluate(
            args.audit,
            scoped,
            args.address,
            EXTERNAL_TESTING if args.activity == "external-testing" else LOCAL_ANALYSIS,
        ).to_dict()
        # ScopeDecision.to_dict() exposes `state` and `rationale` (a string), not
        # `verdict`/`reasons`. Reading the wrong keys crashed the command after the
        # decision had already been persisted, so the CLI reported nothing at all.
        emit(ctx, decision,
             _kv([("decision", decision["state"]), ("asset", args.address),
                  ("activity", args.activity), ("rationale", decision["rationale"])]))
        return EXIT_OK
    if args.program_command in {"research-gate", "research-record", "research-source",
                                "research-sources"}:
        research_snapshot = ctx.programs.get_snapshot(args.snapshot)
        if research_snapshot is None:
            raise SamaritanError(f"Snapshot not found: {args.snapshot}")
        if args.program_command == "research-gate":
            result = ctx.engine.research.gate(research_snapshot)
            emit(
                ctx,
                result,
                _kv(
                    [
                        ("snapshot", result["snapshot_id"]),
                        ("claim", result["claim"]),
                        ("verified", f"{result['verified_items']}/{result['required_items']}"),
                        ("blocking", ", ".join(result["blocking"]) or "none"),
                    ]
                ),
            )
            return EXIT_OK if result["complete"] else EXIT_FAIL
        if args.program_command == "research-record":
            result = ctx.engine.research.record_item(
                research_snapshot,
                args.item,
                args.status,
                args.evidence,
                source_urls=args.source_url,
                actor=args.actor,
            )
            emit(ctx, result, f"{result['item']} -> {result['status']}")
            return EXIT_OK
        if args.program_command == "research-source":
            result = ctx.engine.research.add_source(
                research_snapshot,
                args.title,
                args.url,
                source_type=args.source_type,
                status=args.status,
                excerpt=args.excerpt,
                local_path=args.local_path,
                accessed_at=args.accessed_at,
                notes=args.notes,
            )
            emit(ctx, result, f"source {result['id']} recorded ({result['status']})")
            return EXIT_OK
        rows = ctx.engine.research.list_sources(research_snapshot.program_id)
        emit(
            ctx,
            {"sources": rows},
            "\n".join(
                f"{r['id']}  {r['status']:12s} {r['source_type']:14s} {r['url']}"
                for r in rows
            ) or "no research sources recorded",
        )
        return EXIT_OK
    raise SamaritanError(f"Unknown program command: {args.program_command}")


def _dispatch_audit(args: argparse.Namespace, ctx: Context) -> int:
    if args.audit_command == "new":
        audit = ctx.engine.create_audit(
            args.name, repository_url=args.repo, program_snapshot_id=args.program or None
        )
        emit(ctx, audit, _kv([("audit", audit["id"]), ("status", audit["status"])]))
        return EXIT_OK
    if args.audit_command == "local":
        audit = ctx.engine.get_audit(args.audit_id)
        ingest = ctx.repos.ingest_local(audit["id"], Path(args.path))
        emit(ctx, ingest.__dict__,
             _kv([("commit", ingest.commit_sha), ("sol files", ingest.sol_file_count),
                  ("path", ingest.local_path)]))
        return EXIT_OK
    if args.audit_command == "run":
        result = ctx.engine.run(args.audit_id, resume=args.resume, allow_model=not args.no_model)
        lines = [f"audit {args.audit_id} -> {result['status']} in {result['duration_ms']} ms"]
        for stage in result["stages"]:
            lines.append(f"  {stage['stage']:10s} {stage['status']:18s} {stage['duration_ms']:6d} ms")
        findings = ctx.findings.list(args.audit_id)
        lines.append(f"  findings: {len(findings)}")
        for finding in findings:
            lines.append(f"    {finding.id} {finding.state:10s} {finding.technical_class:24s} "
                         f"{finding.file}:{finding.line_start}")
        if result.get("error"):
            lines.append(f"  error: {result['error']}")
        emit(ctx, result, "\n".join(lines))
        return EXIT_OK if result["status"] == "COMPLETE" else EXIT_FAIL
    if args.audit_command == "delete":
        ctx.engine.delete_audit(args.audit_id)
        emit(ctx, {"deleted": args.audit_id}, f"audit {args.audit_id} deleted")
        return EXIT_OK
    if args.audit_command == "list":
        rows = ctx.engine.list_audits()
        emit(ctx, {"audits": rows},
             "\n".join(f"{r['id']}  {r['status']:9s} {r['finding_count']:3d} findings  {r['name']}"
                       for r in rows) or "no audits")
        return EXIT_OK
    if args.audit_command == "show":
        audit = ctx.engine.get_audit(args.audit_id)
        emit(ctx, audit,
             _kv([("audit", audit["id"]), ("status", audit["status"]),
                  ("repository", audit["repository_url"]), ("commit", audit["commit_sha"]),
                  ("stages", json.dumps(audit["stages"])), ("error", audit["error"] or "-")]))
        return EXIT_OK
    if args.audit_command == "inventory":
        inventory = ctx.engine.latest_inventory(args.audit_id)
        if inventory is None:
            raise SamaritanError("No inventory stored for this audit")
        contracts = inventory["contracts"]
        inventory_out = {k: v for k, v in inventory.items() if k != "contracts"}
        inventory_out["contracts"] = len(contracts)
        emit(ctx, inventory,
             _kv([(k, v) for k, v in inventory_out.items() if not isinstance(v, (dict, list))]))
        return EXIT_OK
    raise SamaritanError(f"Unknown audit command: {args.audit_command}")


def _dispatch_findings(args: argparse.Namespace, ctx: Context) -> int:
    if args.findings_command == "list":
        rows = ctx.findings.list(args.audit, args.state)
        emit(ctx, {"findings": [f.to_dict() for f in rows]},
             "\n".join(f"{f.id}  {f.state:20s} {f.technical_class:24s} {f.file}:{f.line_start}  "
                       f"{f.title[:60]}" for f in rows) or "no findings")
        return EXIT_OK
    if args.findings_command == "show":
        finding = ctx.findings.get(args.finding_id)
        payload = finding.to_dict()
        payload["evidence"] = ctx.findings.evidence_for(finding.id)
        payload["poc_runs"] = ctx.findings.poc_runs(finding.id)
        payload["reviews"] = ctx.findings.reviews(finding.id)
        payload["transitions"] = ctx.findings.transitions(finding.id)
        emit(ctx, payload)
        return EXIT_OK
    if args.findings_command == "transition":
        finding = ctx.findings.transition(
            args.finding_id, args.state, actor=args.actor, reason=args.reason
        )
        emit(ctx, finding.to_dict(), f"{finding.id} -> {finding.state}")
        return EXIT_OK
    if args.findings_command == "review":
        review_id = ctx.findings.add_review(
            args.finding_id, args.reviewer, args.verdict, args.rationale
        )
        emit(ctx, {"review": review_id}, f"review {review_id} recorded")
        return EXIT_OK
    if args.findings_command == "impact":
        snapshot = ctx.programs.get_snapshot(args.snapshot)
        if snapshot is None:
            raise SamaritanError(f"Snapshot not found: {args.snapshot}")
        impact = next(
            (i for i in snapshot.profile.impacts if i.id == args.impact_id), None
        )
        if impact is None:
            raise SamaritanError(
                f"Impact {args.impact_id!r} is not in snapshot {args.snapshot}"
            )
        finding = ctx.findings.set_impact(
            args.finding_id, impact.description, impact.id, impact.severity, snapshot.id
        )
        emit(
            ctx,
            finding.to_dict(),
            f"{finding.id} impact -> {impact.description} ({impact.severity})",
        )
        return EXIT_OK
    raise SamaritanError(f"Unknown findings command: {args.findings_command}")


def _dispatch_verify(args: argparse.Namespace, ctx: Context) -> int:
    result = ctx.poc.run(args.finding_id, timeout=args.timeout)
    lines = [
        f"finding {args.finding_id} -> {result['outcome']} (engine {result['engine']})",
        f"  {result.get('consequence', '') or result.get('blocked_reason', '')}",
    ]
    if result.get("stdout"):
        lines.append("  --- harness output ---")
        lines.extend("  " + line for line in result["stdout"].strip().splitlines()[-12:])
    emit(ctx, result, "\n".join(lines))
    return EXIT_OK if result["outcome"] == "DEMONSTRATED" else EXIT_FAIL


def _dispatch_report(args: argparse.Namespace, ctx: Context) -> int:
    if args.report_command == "finding":
        formats = tuple(f.strip() for f in args.formats.split(",") if f.strip())
        out = ctx.reports.generate_finding(args.audit, args.finding_id, formats)
        lines = [f"finding {args.finding_id}: validation ok={out['validation']['ok']}"]
        for gap in out["validation"]["gaps"]:
            lines.append(f"  gap: {gap}")
        for entry in out["files"]:
            lines.append(f"  {entry['format']:5s} v{entry['version']} {entry['path']}")
        emit(ctx, out, "\n".join(lines))
        return EXIT_OK
    if args.report_command == "audit":
        formats = tuple(f.strip() for f in args.formats.split(",") if f.strip())
        out = ctx.reports.generate_audit(args.audit_id, formats)
        emit(ctx, out, "\n".join(f"  {e['format']:5s} v{e['version']} {e['path']}"
                                 for e in out["files"]))
        return EXIT_OK
    if args.report_command == "list":
        rows = ctx.reports.list(args.audit)
        emit(ctx, {"reports": rows},
             "\n".join(f"{r['id']}  {r['kind']:8s} {r['format']:5s} v{r['version']} "
                       f"{r['review_state']:9s} {r['path']}" for r in rows) or "no reports")
        return EXIT_OK
    raise SamaritanError(f"Unknown report command: {args.report_command}")


def _dispatch_serve(args: argparse.Namespace, ctx: Context) -> int:
    import uvicorn

    from .api.app import create_app

    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        raise SamaritanError(
            "The workspace binds to loopback only. Remote exposure would bypass the "
            "no-external-service requirement; use an SSH tunnel instead."
        )
    app = create_app(ctx.settings, ctx.db)
    print(f"SAMARITAN workspace on http://{args.host}:{args.port} (loopback only)")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
