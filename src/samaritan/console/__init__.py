"""The operator console: one conversational surface that actually drives the workspace.

Design rules:

* Every direction a human types is mapped to a real service call on the same object
  graph the CLI and HTTP API use. The console never simulates an action.
* A reply is assembled from the return value of that call, so a failed operation is
  reported as a failure and never as success.
* Free-text is answered by a configured model *if one is available*. The model may
  propose a console command; that proposal is re-entered through the same parser and
  therefore can never reach anything the parser does not already allow. With no model
  configured the console still works and says plainly that it has no model - SAMARITAN
  remains standalone.
* Conversation transcripts are persisted so a direction and its outcome are auditable.
"""

from __future__ import annotations

import builtins
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..agents.providers import ModelRouter
from ..config import Settings
from ..database import Database
from ..desktop import DesktopDisabled, DesktopUnsupported
from ..errors import SamaritanError, ValidationError
from ..observability import get_logger
from ..security.redaction import redact_text
from ..utils import new_id, truncate, utc_now

log = get_logger("console")

MAX_MESSAGE_CHARS = 8000
MAX_MODEL_REPLY = 4000
DEFAULT_THREAD = "main"


@dataclass
class ConsoleReply:
    """One console turn, always tied to what actually happened."""

    role: str
    content: str
    intent: str = ""
    model: str = ""
    provider: str = ""
    duration_ms: int = 0
    detail: dict[str, Any] = field(default_factory=dict)
    ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "content": redact_text(self.content),
            "intent": self.intent,
            "model": self.model,
            "provider": self.provider,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
            "ok": self.ok,
        }


HELP_LINES = (
    ("help", "show every direction the console understands"),
    ("status", "workspace, database, tool and provider summary"),
    ("agents", "registered specialist agents and their purpose"),
    ("programs", "stored program-policy snapshots"),
    ("audits", "all audits with finding counts"),
    ("audit new <name>", "create an audit"),
    ("audit run <audit_id>", "pin, inventory and analyse an audit"),
    ("audit delete <audit_id>", "delete an audit and its derived rows/reports"),
    ("findings", "all findings with state and severity"),
    ("finding <finding_id>", "full detail for one finding"),
    ("poc <finding_id>", "execute the local proof-of-concept harness"),
    ("report <finding_id>", "generate md/html/json/pdf for one finding"),
    ("reports", "generated report artifacts"),
    ("tools", "detected external toolchain"),
    ("config", "effective configuration (secrets never shown)"),
    ("desktop", "keyboard/mouse control status and recent actions"),
    ("screenshot [label]", "capture this screen to the artifacts folder"),
    ("move <x> <y>", "move the pointer (desktop control must be enabled)"),
    ("click [x y] [left|right|middle]", "click, optionally at a point"),
    ("type <text>", "type text into the focused window"),
    ("key <combo>", "press a key combination, e.g. 'key ctrl+c'"),
    ("stop", "release every held key and mouse button"),
)

# Directions the console accepts. Kept explicit so a model proposal can only ever
# reach an action that is already implemented and reviewed.
INTENTS = (
    "help",
    "status",
    "agents",
    "programs",
    "audits",
    "audit_new",
    "audit_run",
    "audit_delete",
    "findings",
    "finding",
    "poc",
    "report",
    "reports",
    "tools",
    "config",
    "desktop",
    "screenshot",
    "move",
    "click",
    "type_text",
    "key",
    "stop",
)


def _strip(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


class Console:
    """Conversational control surface over the live service graph."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        engine: Any,
        findings: Any,
        reports: Any,
        poc: Any,
        router: ModelRouter | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.engine = engine
        self.findings = findings
        self.reports = reports
        self.poc = poc
        self.router = router or ModelRouter.from_settings(settings)

    # ----------------------------------------------------------- persistence
    def _persist(self, thread_id: str, reply: ConsoleReply) -> None:
        self.db.insert(
            "console_messages",
            {
                "id": new_id("msg"),
                "thread_id": thread_id[:64],
                "role": reply.role,
                "content": truncate(redact_text(reply.content), 20000),
                "intent": reply.intent,
                "model": reply.model,
                "provider": reply.provider,
                "duration_ms": reply.duration_ms,
                "detail": json.dumps(reply.detail, default=str),
                "created_at": utc_now(),
            },
        )

    def history(
        self, thread: str = DEFAULT_THREAD, limit: int = 200
    ) -> builtins.list[dict[str, Any]]:
        return self.db.query(
            "SELECT * FROM console_messages WHERE thread_id = ? ORDER BY rowid LIMIT ?",
            (thread[:64], limit),
        )

    def threads(self) -> builtins.list[dict[str, Any]]:
        return self.db.query(
            """
            SELECT thread_id, COUNT(*) AS messages, MAX(created_at) AS last_at
            FROM console_messages GROUP BY thread_id ORDER BY MAX(rowid) DESC
            """
        )

    # --------------------------------------------------------------- dispatch
    def say(self, text: str, thread: str = DEFAULT_THREAD) -> ConsoleReply:
        """Record an operator direction and dispatch it through the real services."""
        text = truncate(_strip(text), MAX_MESSAGE_CHARS)
        if not text:
            raise ValidationError("A console message cannot be empty")
        self._persist(
            thread,
            ConsoleReply(role="operator", content=text, intent="input"),
        )
        reply = self.dispatch(text)
        self._persist(thread, reply)
        return reply

    def dispatch(self, text: str) -> ConsoleReply:
        started = time.perf_counter()
        try:
            intent, args = self.parse(text)
            handler = getattr(self, f"_do_{intent}", None)
            if handler is None:
                raise ValidationError(f"Unknown console intent {intent!r}")
            reply = handler(args)
            reply.intent = intent
        except SamaritanError as exc:
            reply = ConsoleReply(
                role="assistant",
                content=f"{exc.__class__.__name__}: {exc}",
                intent="error",
                ok=False,
                detail=exc.to_dict() if hasattr(exc, "to_dict") else {},
            )
        reply.duration_ms = int((time.perf_counter() - started) * 1000)
        return reply

    # ----------------------------------------------------------------- parser
    @staticmethod
    def parse(text: str) -> tuple[str, str]:
        """Map a typed direction onto an intent plus its argument.

        Natural phrasing is accepted ("run the poc for fnd_x", "show me the findings")
        so the console is usable without memorising syntax.
        """
        raw = _strip(text)
        low = raw.lower()
        for filler in ("please ", "can you ", "could you ", "i want you to ", "now "):
            if low.startswith(filler):
                raw = raw[len(filler) :].strip()
                low = raw.lower()
                break

        def ident() -> str:
            match = re.search(r"\b([a-z]{3}_[0-9a-f]{6,})\b", low)
            return match.group(1) if match else ""

        if low in {"help", "?", "commands", "what can you do"}:
            return "help", ""
        if low in {"status", "state", "summary"}:
            return "status", ""
        # A question mark means the operator is asking, not commanding. Answer it with
        # the model (or say there is none) instead of silently running a listing.
        if raw.endswith("?"):
            return "ask", raw
        if "agent" in low:
            return "agents", ""
        if "tool" in low or "toolchain" in low:
            return "tools", ""
        if "config" in low or "setting" in low:
            return "config", ""
        # Desktop control. Checked before the ask fallback so "type ..." and
        # "click ..." reach a real handler rather than being sent to a model.
        if low in {"desktop", "desktop status", "control status", "keyboard", "mouse"}:
            return "desktop", ""
        if low.startswith("screenshot") or low.startswith("capture screen"):
            label = re.sub(r"^(screenshot|capture screen)\s*", "", raw, count=1,
                           flags=re.IGNORECASE).strip()
            return "screenshot", label
        if low in {"stop", "halt", "release", "panic", "stop control"}:
            return "stop", ""
        if re.match(r"^(move|pointer)\b", low):
            return "move", re.sub(r"^(move|pointer)\s*", "", raw, count=1,
                                   flags=re.IGNORECASE).strip()
        if re.match(r"^(double[- ]?click|click|tap)\b", low) or low == "click":
            # Keep the whole remainder: the handler needs the optional x/y and button.
            rest = re.sub(r"^(double[- ]?click|click|tap)\s*", "", raw, count=1,
                          flags=re.IGNORECASE).strip()
            return "click", ("double " if "double" in low else "") + rest
        if re.match(r"^type\b", low) or re.match(r"^write\b", low):
            text = re.sub(r"^(type|write)\s*:?\s*", "", raw, count=1, flags=re.IGNORECASE)
            return "type_text", text
        if re.match(r"^(key|press|hotkey)\b", low):
            combo = re.sub(r"^(key|press|hotkey)\s*:?\s*", "", raw, count=1,
                           flags=re.IGNORECASE).strip()
            return "key", combo

        if re.match(r"^(audit delete|delete audit|remove audit)\b", low):
            return "audit_delete", (ident() or re.sub(r"^.*?\baudit\s+delete\b", "", raw,
                                                        flags=re.IGNORECASE).strip())
        if re.match(r"^(audit run|run audit|audit resume)\b", low):
            return "audit_run", (ident() or re.sub(r"^.*?\baudit\s+run\b", "", raw,
                                                      flags=re.IGNORECASE).strip())
        # "audit new X" / "new audit X" / "create an audit called X" all name an audit.
        # "audits" and "audit run" must not match, hence the word-boundary pair.
        if re.match(r"^(audit|create|new)\b", low) and re.search(r"\baudit\b", low):
            name = re.sub(r"^.*?\baudit\b", "", raw, count=1, flags=re.IGNORECASE).strip()
            name = re.sub(r"^(new|named|called)\b", "", name, flags=re.IGNORECASE).strip()
            if name.lower().startswith("for "):
                name = name[4:].strip()
            return "audit_new", name.strip(" :\"'") or ""
        if low.startswith("audit") and ident():
            return "audit_run", ident()
        if "audit" in low:
            return "audits", ""
        if "program" in low or "policy" in low:
            return "programs", ""

        if re.search(r"\bpoc\b", low) or "reproduce" in low or "proof of concept" in low:
            if not ident():
                raise ValidationError(
                    "Which finding should be reproduced? Give a finding id, e.g. 'poc fnd_1234abcd'."
                )
            return "poc", ident()
        if low.startswith("report") and ident():
            return "report", ident()
        if "report" in low:
            return "reports", ""
        if low.startswith("finding ") and ident():
            return "finding", ident()
        if "finding" in low:
            return "findings", ""
        # Unmatched text is answered, not guessed at.
        return "ask", raw

    # --------------------------------------------------------------- handlers
    def _do_help(self, _: str) -> ConsoleReply:
        lines = [f"{name:22s} {desc}" for name, desc in HELP_LINES]
        lines.append("")
        lines.append("Anything else is answered by the configured model, which may also")
        lines.append("propose one of the directions above; the proposal is re-parsed here.")
        return ConsoleReply(role="assistant", content="\n".join(lines), detail={"intents": INTENTS})

    def _do_status(self, _: str) -> ConsoleReply:
        status = self.engine.status()
        model = self.router.health()
        tools = self.poc.engines()
        lines = [
            f"workspace      {self.settings.paths.root}",
            f"database       {self.settings.paths.db} "
            f"(schema v{self.db.schema_version()})",
            f"audits         {status.get('audits', 0)}",
            f"findings       {status.get('findings', 0)}",
            f"reports        {status.get('reports', 0)}",
            f"model          {'available' if model.get('available') else 'none configured'}",
            "poc engines    "
            + ", ".join(f"{k}={'yes' if v.get('available') else 'no'}"
                        for k, v in tools.items()),
            f"network fetch  {'enabled' if self.settings.safety.allow_network_fetch else 'off'}",
            f"submission     "
            f"{'enabled' if self.settings.safety.allow_report_submission else 'off (human only)'}",
        ]
        return ConsoleReply(role="assistant", content="\n".join(lines), detail={
            "status": status, "models": model, "engines": tools,
        })

    def _do_agents(self, _: str) -> ConsoleReply:
        from ..agents.registry import REGISTRY

        rows: list[dict[str, Any]] = [
            {"name": s.name, "purpose": s.purpose, "experimental": s.experimental}
            for s in REGISTRY.values()
        ]
        content = "\n".join(
            f"{r['name']:26s}{' [experimental]' if r['experimental'] else ''} {r['purpose'][:80]}"
            for r in rows
        )
        return ConsoleReply(role="assistant", content=content, detail={"agents": rows})

    def _do_programs(self, _: str) -> ConsoleReply:
        rows = self.engine.programs.list_snapshots()
        if not rows:
            return ConsoleReply(
                role="assistant",
                content="No program policy snapshots are stored yet. Use the Programs page "
                "or `samaritan program fetch` to capture one.",
                detail={"programs": []},
            )
        content = "\n".join(
            f"{r['id']}  {r.get('program_id', ''):26s} v{r.get('version', '?')}  "
            f"{r.get('status', ''):12s} {r.get('source_url', '')[:60]}"
            for r in rows
        )
        return ConsoleReply(role="assistant", content=content, detail={"programs": rows})

    def _do_audits(self, _: str) -> ConsoleReply:
        rows = self.engine.list_audits()
        if not rows:
            return ConsoleReply(
                role="assistant",
                content="No audits exist yet. Say 'audit new <name>' to create one.",
                detail={"audits": []},
            )
        content = "\n".join(
            f"{r['id']}  {r['name'][:40]:40s} {r['status']:22s} "
            f"findings={r.get('finding_count', 0)}"
            for r in rows
        )
        return ConsoleReply(role="assistant", content=content, detail={"audits": rows})

    def _do_audit_new(self, name: str) -> ConsoleReply:
        if not name:
            raise ValidationError("A new audit needs a name, e.g. 'audit new SSV core review'")
        audit = self.engine.create_audit(name)
        return ConsoleReply(
            role="assistant",
            content=f"Created audit {audit['id']} ({audit['name']}). "
            f"Run it with 'audit run {audit['id']}' once a repository is attached.",
            detail={"audit": {"id": audit["id"], "name": audit["name"]}},
        )

    def _do_audit_delete(self, audit_id: str) -> ConsoleReply:
        if not audit_id:
            raise ValidationError("Which audit should be deleted? Give an audit id.")
        self.engine.delete_audit(audit_id)
        return ConsoleReply(
            role="assistant",
            content=f"Deleted audit {audit_id} and every row and report derived from it.",
            detail={"deleted": audit_id},
        )

    def _do_audit_run(self, audit_id: str) -> ConsoleReply:
        if not audit_id:
            raise ValidationError("Which audit? Give an audit id, e.g. 'audit run aud_1234abcd'")
        result = self.engine.run(audit_id)
        audit = self.engine.get_audit(audit_id)
        return ConsoleReply(
            role="assistant",
            content=f"Audit {audit_id} finished with status {audit['status']}. "
            f"Findings now: {result.get('findings', 0)}.",
            detail={"run": result, "audit": {"id": audit_id, "status": audit["status"]}},
        )

    def _do_findings(self, _: str) -> ConsoleReply:
        rows = self.findings.list()
        if not rows:
            return ConsoleReply(
                role="assistant", content="No findings recorded.", detail={"findings": []}
            )
        content = "\n".join(
            f"{f.id}  {f.state:20s} {f.severity:8s} {f.technical_class[:28]:28s} {f.title[:60]}"
            for f in rows
        )
        return ConsoleReply(
            role="assistant", content=content,
            detail={"findings": [f.to_dict() for f in rows]},
        )

    def _do_finding(self, finding_id: str) -> ConsoleReply:
        finding = self.findings.get(finding_id)
        lines = [
            f"id            {finding.id}",
            f"state         {finding.state}",
            f"severity      {finding.severity}",
            f"class         {finding.technical_class}",
            f"location      {finding.file}:{finding.line_start} ({finding.function})",
            f"impact        {finding.impact or '(not mapped)'}",
            "",
            truncate(finding.root_cause or "(no root cause recorded)", 1200),
        ]
        return ConsoleReply(
            role="assistant", content="\n".join(lines), detail={"finding": finding.to_dict()}
        )

    def _do_poc(self, finding_id: str) -> ConsoleReply:
        run = self.poc.run(finding_id)
        outcome = run.get("outcome", "UNKNOWN")
        lines = [
            f"poc run        {run.get('id', '')}",
            f"engine         {run.get('engine', '')}",
            f"outcome        {outcome}",
        ]
        if run.get("blocked_reason"):
            lines.append(f"blocked        {run['blocked_reason']}")
        return ConsoleReply(
            role="assistant", content="\n".join(lines), ok=outcome != "BLOCKED",
            detail={"poc": {k: v for k, v in run.items() if k != "plan"}},
        )

    def _do_report(self, finding_id: str) -> ConsoleReply:
        finding = self.findings.get(finding_id)
        result = self.reports.generate_finding(finding.audit_id, finding_id)
        names = [Path(f.get("path", "")).name for f in result.get("files", [])]
        validation = result.get("validation", {})
        return ConsoleReply(
            role="assistant",
            content=f"Generated {len(names)} artifact(s) for {finding_id}: "
            + ", ".join(n for n in names if n)
            + f"\nvalidation     ok={validation.get('ok')}",
            detail={"report": {"files": names, "validation": validation}},
        )

    def _do_reports(self, _: str) -> ConsoleReply:
        rows = self.reports.list()
        if not rows:
            return ConsoleReply(
                role="assistant", content="No reports generated yet.", detail={"reports": []}
            )
        content = "\n".join(
            f"{r['id']}  {r.get('kind', ''):8s} {r.get('format', ''):5s} "
            f"{r.get('review_state', ''):9s} {Path(r.get('path', '')).name}"
            for r in rows
        )
        return ConsoleReply(role="assistant", content=content, detail={"reports": rows})

    def _do_tools(self, _: str) -> ConsoleReply:
        from ..verification.runner import detect_tools

        probes = ("git", "forge", "cast", "anvil", "solc", "slither", "echidna", "node", "npx")
        found = detect_tools(probes)
        content = "\n".join(
            f"{name:10s} {'available' if info.get('available') else 'missing'}"
            for name, info in found.items()
        )
        if not found.get("forge", {}).get("available"):
            content += (
                "\n\nNo forge/cast/anvil: on-chain reproduction is unavailable, so PoCs run "
                "through the deterministic Python harness and are labelled accordingly."
            )
        return ConsoleReply(role="assistant", content=content, detail={"tools": found})

    def _do_config(self, _: str) -> ConsoleReply:
        # as_dict() already returns public_view for each provider: presence of a key,
        # never the key itself.
        snapshot = self.settings.as_dict()
        return ConsoleReply(
            role="assistant",
            content="\n".join(f"{k:16s} {v}" for k, v in snapshot.items()
                              if k in {"host", "port", "log_level", "paths"}),
            detail={"config": snapshot},
        )

    # -------------------------------------------------------- desktop control
    @staticmethod
    def _desktop_raise(message: str) -> None:
        """Re-raise a desktop failure as a disabled-vs-unsupported error.

        Disabled means the operator has not opted in; unsupported means the platform
        cannot do it. Conflating the two would tell the operator to flip a switch that
        would not help, so the message decides which one is raised.
        """
        text = message or "desktop control failed"
        if "disabled" in text.lower() or "set samaritan_allow_desktop_control" in text.lower():
            raise DesktopDisabled(text)
        raise DesktopUnsupported(text)

    def _desktop_ctrl(self) -> Any:
        """Lazily create the controller so importing the console never touches input."""
        controller = getattr(self, "_desktop", None)
        if controller is None:
            from ..desktop import DesktopController

            controller = DesktopController(
                self.settings.safety, self.settings.paths.artifacts / "screenshots"
            )
            self._desktop = controller
        return controller

    def _do_desktop(self, _: str) -> ConsoleReply:
        status = self._desktop_ctrl().status()
        if not status["enabled"]:
            content = (
                "Desktop control is OFF.\n"
                "Set SAMARITAN_ALLOW_DESKTOP_CONTROL=true and restart to enable "
                "keyboard and mouse control on this machine."
            )
        else:
            size = status["screen"]
            content = "\n".join(
                [
                    f"Desktop control  ENABLED on {status['platform']} ({status['backend']})",
                    f"Screen           {size.get('width', '?')}x{size.get('height', '?')}",
                    f"Panic hotkey     {status['panic_hotkey']}",
                    f"Screenshots      {status['screenshots_dir']}",
                    f"Actions logged   {status['events']}",
                ]
            )
        return ConsoleReply(role="assistant", content=content, detail=status)

    def _do_screenshot(self, label: str) -> ConsoleReply:
        result = self._desktop_ctrl().screenshot(label or "capture")
        if not result.get("ok"):
            self._desktop_raise(result.get("error", "screenshot failed"))
        return ConsoleReply(
            role="assistant",
            content=(
                f"Captured {result['width']}x{result['height']} to {result['path']}"
                f" ({result['duration_ms']} ms)"
            ),
            detail=result,
        )

    def _parse_point(self, args: str) -> tuple[int, int] | None:
        numbers = re.findall(r"-?\d+", args or "")
        if len(numbers) < 2:
            return None
        return int(numbers[0]), int(numbers[1])

    def _do_move(self, args: str) -> ConsoleReply:
        point = self._parse_point(args)
        if point is None:
            raise ValidationError("Give coordinates, e.g. 'move 640 400'")
        event = self._desktop_ctrl().move(*point)
        if not event.ok:
            self._desktop_raise(event.error)
        return ConsoleReply(
            role="assistant",
            content=f"Pointer moved to {point[0]},{point[1]} ({event.duration_ms} ms)",
            detail=event.to_dict(),
        )

    def _do_click(self, args: str) -> ConsoleReply:
        double = "double" in (args or "").lower()
        button = "left"
        for candidate in ("right", "middle", "left"):
            if candidate in (args or "").lower():
                button = candidate
                break
        cleaned = re.sub(r"double|left|right|middle", " ", (args or "").lower())
        point = self._parse_point(cleaned)
        controller = self._desktop_ctrl()
        event = (
            controller.click(point[0], point[1], button=button, double=double)
            if point
            else controller.click(button=button, double=double)
        )
        if not event.ok:
            self._desktop_raise(event.error)
        where = f" at {point[0]},{point[1]}" if point else " at the current pointer"
        return ConsoleReply(
            role="assistant",
            content=f"{'Double-' if double else ''}{button} click{where} ({event.duration_ms} ms)",
            detail=event.to_dict(),
        )

    def _do_type_text(self, text: str) -> ConsoleReply:
        if not text:
            raise ValidationError("Give the text to type, e.g. 'type hello world'")
        event = self._desktop_ctrl().type_text(text)
        if not event.ok:
            self._desktop_raise(event.error)
        return ConsoleReply(
            role="assistant",
            content=f"Typed {event.detail.get('chars', 0)} characters ({event.duration_ms} ms)",
            detail=event.to_dict(),
        )

    def _do_key(self, combo: str) -> ConsoleReply:
        if not combo:
            raise ValidationError("Give a key combination, e.g. 'key ctrl+c'")
        event = self._desktop_ctrl().hotkey(combo)
        if not event.ok:
            self._desktop_raise(event.error)
        return ConsoleReply(
            role="assistant",
            content=f"Pressed {combo} ({event.duration_ms} ms)",
            detail=event.to_dict(),
        )

    def _do_stop(self, _: str) -> ConsoleReply:
        result = self._desktop_ctrl().stop()
        return ConsoleReply(
            role="assistant",
            content=(
                "All keys and mouse buttons released."
                if result["released"]
                else f"Release did not run: {result['error']}"
            ),
            detail=result,
            ok=result["released"],
        )

    # ----------------------------------------------------------- model turn
    def _workspace_digest(self) -> str:
        status = self.engine.status()
        return (
            f"audits={status.get('audits', 0)} findings={status.get('findings', 0)} "
            f"reports={status.get('reports', 0)} "
            f"agents={len(__import__('samaritan.agents.registry', fromlist=['REGISTRY']).REGISTRY)} "
            f"tools_available={','.join(k for k, v in self.poc.engines().items() if v.get('available'))}"
        )

    def _do_ask(self, text: str) -> ConsoleReply:
        """Answer free text. Uses a model when configured; otherwise says so plainly."""
        provider = self.router.select()
        if not provider.available():
            return ConsoleReply(
                role="assistant",
                content=(
                    "No model is configured, so I can only run the workspace directions.\n"
                    "Say 'help' for the list. To enable conversational answers set\n"
                    "SAMARITAN_FREEPI_API_KEY and SAMARITAN_FREEPI_MODEL (or configure\n"
                    "another OpenAI-compatible provider). Every workspace command works "
                    "without a model."
                ),
                intent="ask",
                ok=True,
                detail={"model_available": False},
            )
        system = (
            "You are the SAMARITAN operator console for an offline Web3 security research "
            "workspace. Answer briefly and factually. If the operator is asking you to "
            "perform a workspace action you may reply with a single line beginning "
            "'COMMAND: ' followed by exactly one of: "
            + ", ".join(HELP_LINES[i][0] for i in range(len(HELP_LINES)))
            + ". Never claim an action was performed; you only propose it. "
            "Never suggest submitting a bounty, contacting a live contract, or publishing "
            "anything - a human does that outside this tool. Current workspace: "
            + self._workspace_digest()
        )
        response = self.router.complete(system, text, max_tokens=700)
        if not response.ok:
            return ConsoleReply(
                role="assistant",
                content=f"The model could not answer: {response.error}",
                intent="ask",
                model=response.model,
                provider=response.provider,
                ok=False,
                detail={"model_available": True, "usage": response.usage},
            )
        content = truncate(response.text.strip(), MAX_MODEL_REPLY)
        detail: dict[str, Any] = {
            "model_available": True,
            "usage": response.usage,
            "workspace": self._workspace_digest(),
        }
        proposed = self._extract_command(content)
        if proposed:
            detail["proposed_command"] = proposed
            executed = self.dispatch(proposed)
            detail["execution"] = executed.to_dict()
            content = (
                content + f"\n\n--- ran: {proposed}\n{executed.content}"
            )
        return ConsoleReply(
            role="assistant", content=content, intent="ask",
            model=response.model, provider=response.provider, detail=detail,
        )

    @staticmethod
    def _extract_command(content: str) -> str:
        match = re.search(r"^COMMAND:\s*(.+)$", content, re.MULTILINE | re.IGNORECASE)
        if not match:
            return ""
        candidate = _strip(match.group(1)).strip("`.\"'")
        # Only an already-implemented direction may run; anything else is ignored.
        try:
            intent, _ = Console.parse(candidate)
        except SamaritanError:
            return ""
        return candidate if intent in INTENTS else ""
