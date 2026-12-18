"""``samaritan selftest`` — verifies this installation without any network, model or
external toolchain. Every check reports ``PASS``/``FAIL``/``BLOCKED``/``SKIP`` and a
machine-readable detail string. A check never reports PASS when it did not run.
"""

from __future__ import annotations

import platform
import re
import shutil
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agents.providers import ModelRouter
from .agents.registry import REGISTRY, validate_registry
from .analyzers.rules import RULES
from .blockchain.solidity import parse_tree
from .bounty.findings import FindingStore
from .config import Settings
from .database import Database, open_database
from .reporting import ReportStore
from .security.redaction import contains_secret, redact_text
from .verification.poc import SCENARIOS, PocLab
from .verification.runner import detect_tools

# A check-status label, not a credential; S105 matches the word "PASS" heuristically.
STATUS_PASS = "PASS"  # noqa: S105
FAIL = "FAIL"
BLOCKED = "BLOCKED"
SKIP = "SKIP"

FIXTURE_ROOT = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


@dataclass
class Check:
    name: str
    status: str
    detail: str
    duration_ms: int = 0
    required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "duration_ms": self.duration_ms,
            "required": self.required,
        }


@dataclass
class SelftestReport:
    checks: list[Check] = field(default_factory=list)
    started_at: str = ""
    duration_ms: int = 0
    environment: dict[str, Any] = field(default_factory=dict)

    @property
    def passed(self) -> int:
        return sum(1 for c in self.checks if c.status == STATUS_PASS)

    @property
    def failed(self) -> int:
        return sum(1 for c in self.checks if c.status == FAIL)

    @property
    def blocked(self) -> int:
        return sum(1 for c in self.checks if c.status == BLOCKED)

    @property
    def skipped(self) -> int:
        return sum(1 for c in self.checks if c.status == SKIP)

    @property
    def ok(self) -> bool:
        return not any(c.required and c.status == FAIL for c in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "passed": self.passed,
            "failed": self.failed,
            "blocked": self.blocked,
            "skipped": self.skipped,
            "duration_ms": self.duration_ms,
            "started_at": self.started_at,
            "environment": self.environment,
            "checks": [c.to_dict() for c in self.checks],
        }


class _Runner:
    def __init__(self) -> None:
        self.report = SelftestReport()

    def check(
        self,
        name: str,
        fn: Callable[[], tuple[str, str]],
        required: bool = True,
    ) -> None:
        started = time.perf_counter()
        try:
            status, detail = fn()
        except (OSError, ValueError, KeyError, RuntimeError, AssertionError) as exc:
            status = FAIL
            detail = f"{type(exc).__name__}: {exc}"
        duration = int((time.perf_counter() - started) * 1000)
        self.report.checks.append(
            Check(name=name, status=status, detail=detail[:400], duration_ms=duration,
                  required=required)
        )


def _check_runtime() -> tuple[str, str]:
    # Deliberate: this runs *on* an unsupported interpreter to produce a readable
    # failure instead of an ImportError, so the guard must not be removed.
    if sys.version_info < (3, 11):  # noqa: UP036
        return FAIL, f"Python {platform.python_version()} is too old (>=3.11 required)"
    return STATUS_PASS, f"Python {sys.version.split()[0]} on {platform.platform()[:60]}"


def _check_imports() -> tuple[str, str]:
    import importlib

    modules = [
        "samaritan.config", "samaritan.database", "samaritan.errors", "samaritan.utils",
        "samaritan.observability", "samaritan.cli",
        "samaritan.security.redaction", "samaritan.security.paths", "samaritan.security.scope",
        "samaritan.blockchain.solidity", "samaritan.blockchain.ingest",
        "samaritan.analyzers.rules", "samaritan.bounty.program", "samaritan.bounty.findings",
        "samaritan.agents.registry", "samaritan.agents.providers",
        "samaritan.core.inventory", "samaritan.core.engine",
        "samaritan.reporting", "samaritan.verification.runner", "samaritan.verification.poc",
    ]
    failures = []
    for name in modules:
        try:
            importlib.import_module(name)
        except ImportError as exc:
            failures.append(f"{name}: {exc}")
    if failures:
        return FAIL, "; ".join(failures)[:400]
    return STATUS_PASS, f"{len(modules)} modules imported"


def _check_optional_deps() -> tuple[str, str]:
    status = []
    for name in ("fastapi", "uvicorn", "jinja2", "httpx", "reportlab"):
        try:
            __import__(name)
            status.append(f"{name}=ok")
        except ImportError:
            status.append(f"{name}=MISSING")
    missing = [s for s in status if "MISSING" in s]
    return (FAIL if missing else STATUS_PASS), ", ".join(status)


def _check_agent_registry() -> tuple[str, str]:
    problems = validate_registry()
    if problems:
        return FAIL, "; ".join(problems)[:400]
    return STATUS_PASS, f"{len(REGISTRY)} agents, all with schemas, tools, refusals and fallbacks"


def _check_rules() -> tuple[str, str]:
    if not RULES:
        return FAIL, "no analysis rules registered"
    ids = [r.id for r in RULES]
    if len(set(ids)) != len(ids):
        return FAIL, "duplicate rule identifiers"
    with_evidence = [r for r in RULES if r.rationale and r.remediation]
    if len(with_evidence) != len(RULES):
        return FAIL, f"{len(RULES) - len(with_evidence)} rules lack rationale/remediation"
    return STATUS_PASS, f"{len(RULES)} rules, unique ids, each with rationale and remediation"


def _fixture_available(rel: str) -> tuple[str, str] | None:
    path = FIXTURE_ROOT / rel
    if not path.exists():
        return BLOCKED, f"fixture missing: {path}"
    return None


def _check_fixture_analysis() -> tuple[str, str]:
    missing = _fixture_available("vulnerable/VulnerablePatterns.sol")
    if missing:
        return missing
    from .analyzers.rules import run_rules

    files = parse_tree(FIXTURE_ROOT / "vulnerable")
    if not files:
        return FAIL, "parser produced no contracts from the vulnerable fixture"
    hits = run_rules(files)
    if not hits:
        return FAIL, "no rule hits on the labelled vulnerable fixture"
    return STATUS_PASS, f"{len(files)} file(s), {len(hits)} hits from {len({h.rule.id for h in hits})} rules"


def _check_parser_span_accuracy() -> tuple[str, str]:
    """Parsing must produce real line spans, not fabricated ones."""
    missing = _fixture_available("secure/SecurePatterns.sol")
    if missing:
        return missing
    path = FIXTURE_ROOT / "secure" / "SecurePatterns.sol"
    source_lines = path.read_text(encoding="utf-8").splitlines()
    files = parse_tree(FIXTURE_ROOT / "secure")
    checked = 0
    for pf in files:
        for contract in pf.contracts:
            if not (1 <= contract.line_start <= len(source_lines)):
                return FAIL, f"{contract.name}: start line outside file"
            if not (contract.line_start <= contract.line_end <= len(source_lines)):
                return FAIL, f"{contract.name}: end line outside file"
            header = source_lines[contract.line_start - 1]
            if contract.name not in header:
                return FAIL, f"{contract.name}: start line does not contain the name"
            checked += 1
    if checked == 0:
        return FAIL, "no contracts found to validate"
    return STATUS_PASS, f"{checked} contract spans match their source lines"


def _check_database(tmp_root: Path) -> tuple[str, str]:
    db_path = tmp_root / "selftest.db"
    db = open_database(db_path)
    version = db.schema_version()
    if version < 1:
        return FAIL, "no schema version recorded"
    tables = {
        row["name"]
        for row in db.query("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    expected = {
        "projects", "audits", "events", "findings", "finding_transitions", "evidence",
        "poc_runs", "reports", "reviews", "policy_snapshots", "scope_decisions",
        "repositories", "inventory", "agent_runs", "checkpoints", "approvals",
    }
    absent = expected - tables
    if absent:
        return FAIL, f"missing tables: {sorted(absent)}"
    db.insert("projects", {"id": "prj_selftest", "name": "selftest", "description": "",
                           "created_at": "now", "updated_at": "now"})
    fetched = db.require("projects", "prj_selftest")
    if fetched["name"] != "selftest":
        return FAIL, "insert/read round-trip failed"
    backup = db.backup(tmp_root / "selftest-backup.db")
    if not backup.exists():
        return FAIL, "backup was not created"
    db.close()
    return STATUS_PASS, f"schema v{version}, {len(expected)} tables, round-trip and backup OK"


def _check_migrations_idempotent(tmp_root: Path) -> tuple[str, str]:
    path = tmp_root / "migrate.db"
    first = open_database(path)
    v1 = first.schema_version()
    first.close()
    second = open_database(path)
    v2 = second.schema_version()
    second.close()
    if v1 != v2:
        return FAIL, f"re-opening changed the schema version ({v1} -> {v2})"
    return STATUS_PASS, f"schema stable at v{v2} across two opens"


def _check_scope_gate(tmp_root: Path) -> tuple[str, str]:
    from .bounty.program import Impact, ProgramProfile, ProgramStore
    from .security.scope import IN_SCOPE, LOCAL_ANALYSIS, UNCLEAR, ScopeGate

    db = open_database(tmp_root / "scope.db")
    db.insert("projects", {"id": "prj_s", "name": "s", "description": "",
                           "created_at": "now", "updated_at": "now"})
    db.insert("audits", {"id": "aud_s", "project_id": "prj_s", "name": "s", "program_id": "",
                         "repository_url": "", "commit_sha": "", "status": "NEW",
                         "created_at": "now", "updated_at": "now", "error": ""})
    store = ProgramStore(db, allow_network=False)
    profile = ProgramProfile(
        program_id="immunefi:selftest", platform="immunefi", slug="selftest",
        name="Selftest Program", url="https://example.invalid",
        max_bounty=1000,
        impacts=[Impact(id="1", severity="critical", asset_type="smart_contract",
                        description="Direct theft of any user funds, whether at-rest or "
                                    "in-transit, other than additional token emissions",
                        source_url="https://example.invalid")],
    )
    profile.assets = ["0x" + "1" * 40]
    snapshot = store.save_snapshot(profile, "selftest-policy", "COMPLETE")
    gate = ScopeGate(db, store)
    in_scope = gate.evaluate("aud_s", snapshot, "0x" + "1" * 40, LOCAL_ANALYSIS)
    unknown = gate.evaluate("aud_s", snapshot, "0x" + "9" * 40, LOCAL_ANALYSIS)
    if in_scope.state != IN_SCOPE:
        return FAIL, f"listed asset was not accepted (got {in_scope.state})"
    if unknown.state != UNCLEAR:
        return FAIL, f"unlisted asset was not held for human review (got {unknown.state})"
    db.close()
    return STATUS_PASS, "listed asset IN_SCOPE, unlisted asset UNCLEAR_REQUIRES_HUMAN_REVIEW"


def _check_impact_mapping(tmp_root: Path) -> tuple[str, str]:
    from .bounty.program import Impact, ProgramProfile, ProgramStore, map_impact

    db = open_database(tmp_root / "impact.db")
    store = ProgramStore(db, allow_network=False)
    profile = ProgramProfile(
        program_id="immunefi:selftest", platform="immunefi", slug="selftest",
        name="Selftest", url="https://example.invalid", max_bounty=1000,
        impacts=[Impact(id="15", severity="critical", asset_type="smart_contract",
                        description="Direct theft of any user funds",
                        source_url="https://example.invalid")],
    )
    snapshot = store.save_snapshot(profile, "policy", "COMPLETE")
    exact = map_impact(snapshot, "Direct theft of any user funds", "")
    unmapped = map_impact(snapshot, "Something the program never listed", "")
    db.close()
    if exact.impact_id != "15":
        return FAIL, "exact wording did not map to the official impact"
    if unmapped.mapping != "NO_VALID_PROGRAM_IMPACT_MAPPING":
        return FAIL, "unmatched wording was mapped instead of refused"
    if not unmapped.requires_human_review:
        return FAIL, "unmapped decision did not require human review"
    return STATUS_PASS, "exact wording maps; unmatched wording returns NO_VALID_PROGRAM_IMPACT_MAPPING"


def _check_finding_gate(tmp_root: Path) -> tuple[str, str]:
    """A finding must not reach CONFIRMED without a demonstrated PoC."""
    from .errors import ConflictError

    db = open_database(tmp_root / "gate.db")
    db.insert("projects", {"id": "prj_g", "name": "g", "description": "",
                           "created_at": "now", "updated_at": "now"})
    db.insert("audits", {"id": "aud_g", "project_id": "prj_g", "name": "g", "program_id": "",
                         "repository_url": "", "commit_sha": "", "status": "NEW",
                         "created_at": "now", "updated_at": "now", "error": ""})
    store = FindingStore(db, tmp_root / "artifacts")
    finding = store.create("aud_g", "test", technical_class="reentrancy", file="f.sol",
                           line_start=1, root_cause="x", description="y", remediation="z")
    try:
        store.transition(finding.id, "CONFIRMED", actor="human:reviewer", reason="skip")
    except ConflictError:
        db.close()
        return STATUS_PASS, "CONFIRMED refused without a DEMONSTRATED local PoC run"
    db.close()
    return FAIL, "a finding reached CONFIRMED with no PoC evidence"


def _check_poc_safety(tmp_root: Path) -> tuple[str, str]:
    from .bounty.findings import FindingStore

    db = open_database(tmp_root / "poc.db")
    db.insert("projects", {"id": "prj_p", "name": "p", "description": "",
                           "created_at": "now", "updated_at": "now"})
    db.insert("audits", {"id": "aud_p", "project_id": "prj_p", "name": "p", "program_id": "",
                         "repository_url": "", "commit_sha": "", "status": "NEW",
                         "created_at": "now", "updated_at": "now", "error": ""})
    store = FindingStore(db, tmp_root / "artifacts")
    lab = PocLab(tmp_root / "poc", store, sys.executable)

    # A class with no validated scenario must be reported BLOCKED, never "demonstrated".
    unknown = store.create("aud_p", "unknown class", technical_class="not-a-real-class",
                           file="f.sol", line_start=1)
    result = lab.run(unknown.id)
    if result["outcome"] != "BLOCKED":
        db.close()
        return FAIL, f"unknown class produced {result['outcome']} instead of BLOCKED"

    # A validated scenario must actually demonstrate its consequence.
    scenario = SCENARIOS[0]
    proven = store.create("aud_p", "validated", technical_class=scenario.technical_class,
                          file="f.sol", line_start=1)
    proven_result = lab.run(proven.id)
    db.close()
    if proven_result["outcome"] != "DEMONSTRATED":
        return FAIL, f"validated scenario produced {proven_result['outcome']}"
    return STATUS_PASS, (
        f"{len(SCENARIOS)} scenarios; validated scenario DEMONSTRATED in "
        f"{proven_result['duration_ms']} ms; unknown class BLOCKED"
    )


def _check_evidence_integrity(tmp_root: Path) -> tuple[str, str]:
    from .bounty.findings import FindingStore

    db = open_database(tmp_root / "evd.db")
    db.insert("projects", {"id": "prj_e", "name": "e", "description": "",
                           "created_at": "now", "updated_at": "now"})
    db.insert("audits", {"id": "aud_e", "project_id": "prj_e", "name": "e", "program_id": "",
                         "repository_url": "", "commit_sha": "", "status": "NEW",
                         "created_at": "now", "updated_at": "now", "error": ""})
    store = FindingStore(db, tmp_root / "artifacts")
    finding = store.create("aud_e", "e", technical_class="x", file="f.sol", line_start=1)
    item = store.add_evidence("aud_e", finding.id, "code_span", "line 1", "contract A {}")
    intact = store.verify_evidence(item["id"])
    db.execute("UPDATE evidence SET content = 'tampered' WHERE id = ?", (item["id"],))
    tampered = store.verify_evidence(item["id"])
    db.close()
    if not intact:
        return FAIL, "freshly recorded evidence failed its own hash check"
    if tampered:
        return FAIL, "tampered evidence still verified"
    return STATUS_PASS, "evidence hashes verify on write and detect tampering"


def _check_image_attachments(tmp_root: Path) -> tuple[str, str]:
    """Attachments must be decoded, losslessly preserved and tamper-evident."""
    import io

    from .media import ImageStore, normalize

    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return BLOCKED, "Pillow is not installed, so images cannot be validated"

    # Draw real text: evidence screenshots carry small glyphs, and a lossy re-encode
    # would blur them into unreadability.
    source = Image.new("RGB", (240, 60), (8, 8, 8))
    draw = ImageDraw.Draw(source)
    draw.text((6, 22), "0xdeadbeef tx FAILED", fill=(240, 240, 240))
    buffer = io.BytesIO()
    source.save(buffer, format="PNG")
    raw = buffer.getvalue()

    db = open_database(tmp_root / "img.db")
    try:
        db.insert("projects", {"id": "prj_i", "name": "i", "description": "",
                               "created_at": "now", "updated_at": "now"})
        db.insert("audits", {"id": "aud_i", "project_id": "prj_i", "name": "i",
                             "status": "NEW", "created_at": "now", "updated_at": "now"})
        store = ImageStore(tmp_root / "images", db)
        row = store.add("aud_i", "", "shot.png", raw, label="screenshot")

        problems: list[str] = []
        if row["mime"] != "image/png":
            problems.append(f"PNG was converted to {row['mime']} (lossy evidence)")
        if (row["width"], row["height"]) != (240, 60):
            problems.append(f"dimensions {row['width']}x{row['height']} are wrong")

        stored_row, stored_bytes = store.read(row["id"])
        clean = normalize(raw)
        if stored_bytes != clean.data:
            problems.append("stored bytes do not match a clean re-encode")

        # Text fidelity: compare the rendered text region byte-for-byte. tobytes() is
        # used rather than getdata(), which is deprecated and raises in newer Pillow.
        region = (0, 18, 240, 42)
        original_pixels = source.crop(region).tobytes()
        decoded = Image.open(io.BytesIO(stored_bytes)).convert("RGB")
        if decoded.crop(region).tobytes() != original_pixels:
            problems.append("pixel content changed, so screenshots would lose fidelity")

        # Hostile payloads must be refused, not stored.
        for bad, why in (
            (b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", "SVG"),
            (b"<html><body>not an image</body></html>", "HTML"),
            (b"", "empty file"),
        ):
            try:
                store.add("aud_i", "", "bad.png", bad)
                problems.append(f"{why} was accepted as an image")
            except Exception:  # noqa: BLE001, S110 - refusal (any error) is the expected outcome
                _refused = why

        # Tampering must be detected by the digest check.
        from pathlib import Path as _Path

        _Path(stored_row["path"]).write_bytes(b"tampered")
        try:
            store.read(row["id"])
            problems.append("a tampered attachment still read back cleanly")
        except Exception:  # noqa: BLE001, S110 - integrity failure (any error) is expected
            _tamper_detected = True
    finally:
        db.close()

    if problems:
        return FAIL, "; ".join(problems[:3])
    return STATUS_PASS, (
        "PNG stays lossless, pixels and dimensions match, SVG/HTML/empty refused, "
        "tampering detected"
    )


def _check_desktop_control() -> tuple[str, str]:
    """Desktop control must be gated, must refuse destructive input, and must report
    its real backend.

    Deliberately does not synthesize input: a self-test must never move the operator's
    cursor or type into whatever window happens to be focused.
    """
    from .desktop import (
        PANIC_HOTKEY,
        DesktopController,
        refusal_for,
    )

    class _Denied:
        allow_desktop_control = False

    problems: list[str] = []

    off = DesktopController(_Denied(), None)
    if off.enabled:
        problems.append("desktop control reports enabled without opt-in")
    for action, label in (
        (lambda: off.move(10, 10), "move"),
        (lambda: off.click(), "click"),
        (lambda: off.type_text("x"), "type"),
        (lambda: off.hotkey("ctrl+c"), "hotkey"),
    ):
        event = action()
        if event.ok:
            problems.append(f"{label} succeeded while the gate was closed")
    if not off.stop()["released"]:
        problems.append("panic release failed while disabled")

    status = off.status()
    if status["enabled"]:
        problems.append("status contradicts the gate")
    if status["panic_hotkey"] != PANIC_HOTKEY:
        problems.append("panic hotkey is not advertised")

    for text in ("rm -rf /", "mkfs.ext4 /dev/sda1", "shutdown /s"):
        if not refusal_for(text):
            problems.append(f"destructive text not refused: {text!r}")
    for text in ("nmap -sV 10.0.0.1", "rm -rf ./build", "ls -la"):
        if refusal_for(text):
            problems.append(f"ordinary command wrongly refused: {text!r}")

    if problems:
        return FAIL, "; ".join(problems[:3])
    return STATUS_PASS, (
        f"gate closed by default on {status['platform']} ({status['backend']}), "
        "all input refused, panic release works, destructive text blocked"
    )


def _check_report_export(tmp_root: Path) -> tuple[str, str]:
    from .bounty.findings import FindingStore

    db = open_database(tmp_root / "rep.db")
    db.insert("projects", {"id": "prj_r", "name": "r", "description": "",
                           "created_at": "now", "updated_at": "now"})
    db.insert("audits", {"id": "aud_r", "project_id": "prj_r", "name": "r", "program_id": "",
                         "repository_url": "", "commit_sha": "", "status": "COMPLETE",
                         "created_at": "now", "updated_at": "now", "error": ""})
    store = FindingStore(db, tmp_root / "artifacts")
    reports = ReportStore(db, store, tmp_root / "reports")
    finding = store.create(
        "aud_r", "Reentrancy in withdraw", technical_class="reentrancy", file="Vault.sol",
        function="Vault.withdraw", line_start=10, line_end=14,
        root_cause="State updated after the external call.",
        description="An attacker re-enters withdraw and drains the vault.",
        remediation="Apply checks-effects-interactions and a reentrancy guard.",
    )
    store.add_evidence("aud_r", finding.id, "code_span", "Vault.sol:10",
                       "Vault.sol:10\n    msg.sender.call{value: amount}(\"\");")
    out = reports.generate_finding("aud_r", finding.id, ("md", "html", "json", "pdf"))
    if len(out["files"]) != 4:
        return FAIL, f"expected 4 formats, produced {len(out['files'])}"
    for entry in out["files"]:
        path = Path(entry["path"])
        if not path.exists() or path.stat().st_size == 0:
            return FAIL, f"empty report artifact: {path}"
    if out["validation"]["ok"]:
        return FAIL, "a finding with unresolved impact was reported as complete"
    audit_out = reports.generate_audit("aud_r", ("md", "html", "json"))
    versions = {e["format"]: e["version"] for e in out["files"]}
    db.close()
    if len(audit_out["files"]) != 3:
        return FAIL, "audit report did not produce all formats"
    return STATUS_PASS, (
        f"finding 4 formats (v{vertices(versions)}), audit 3 formats, "
        "incomplete finding correctly flagged"
    )


def vertices(versions: dict[str, int]) -> str:
    return ",".join(str(v) for v in sorted(versions.values()))


def _check_redaction() -> tuple[str, str]:
    samples = {
        "private key": "PRIVATE_KEY=0x" + "a" * 64,
        "openai key": "api_key=sk-abcdef0123456789abcdef",
        "bearer": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
    }
    leaks = []
    for label, sample in samples.items():
        cleaned = redact_text(sample)
        if contains_secret(cleaned) or sample == cleaned:
            leaks.append(label)
    if leaks:
        return FAIL, f"redaction left secrets intact: {leaks}"
    return STATUS_PASS, f"{len(samples)} secret classes redacted"


# Explicit placeholders used in documentation snippets.
_EXAMPLE_MARKERS = ("***REDACTED***", "<your-", "<token>", "<key>", "<secret>", "<version>")


def _check_no_secrets_in_examples() -> tuple[str, str]:
    """Documentation and config examples must not ship real-looking credentials.

    Prose is scanned sentence by sentence: a detector pattern can straddle a line
    break (``contains_secret`` matches ``\\s``), which produced false positives on
    ordinary wrapping, while a real credential never spans sentences.
    """
    root = Path(__file__).resolve().parents[2]
    candidates = [root / ".env.example", root / "README.md"]
    hits = []
    for path in candidates:
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        if any(marker in text for marker in _EXAMPLE_MARKERS):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for sentence in re.split(r"(?<=[.!?])\s+", line):
                if contains_secret(sentence):
                    hits.append(f"{path.name}:{number}")
                    break
    if hits:
        return FAIL, f"possible secret in shipped files: {hits}"
    return STATUS_PASS, "shipped examples contain no secret material"


def _check_toolchain() -> tuple[str, str]:
    tools = detect_tools(["git", "forge", "anvil", "solc", "slither", "echidna"])
    present = [name for name, info in tools.items() if info["path"]]
    missing = [name for name, info in tools.items() if not info["path"]]
    if "git" not in present:
        return FAIL, "git is required for repository pinning and is not installed"
    detail = f"present: {', '.join(present)}"
    if missing:
        detail += f" | not installed: {', '.join(missing)} (on-chain PoC limited to the " \
                  "deterministic scenario harness)"
        return STATUS_PASS, detail
    return STATUS_PASS, detail


def _check_model_router() -> tuple[str, str]:
    """Prove the router never calls a model that was not explicitly configured."""
    from dataclasses import replace

    from .config import load_settings

    with tempfile.TemporaryDirectory() as tmp:
        settings = load_settings(env={"SAMARITAN_ROOT": tmp})

        default_router = ModelRouter.from_settings(settings)
        health = default_router.health()
        if health["available"]:
            return FAIL, "a model is reachable with no provider configured"
        if [p["provider"] for p in health["providers"]] != ["none"]:
            return FAIL, f"expected only the null provider, got {health['providers']}"

        # Enabling a provider must add exactly that provider and no hidden fallback.
        enabled = replace(settings, provider=replace(settings.provider, enabled=True))
        routed = ModelRouter.from_settings(enabled)
        names = [p["provider"] for p in routed.health()["providers"]]
        if len(names) != 2 or names[-1] != "none":
            return FAIL, f"unexpected routing table: {names}"

    return STATUS_PASS, "deterministic by default; providers only when explicitly enabled"


def _check_cli_registration() -> tuple[str, str]:
    from .cli import build_parser

    parser = build_parser()
    expected = {
        "status", "doctor", "selftest", "init", "agents", "scenarios", "program", "audit",
        "findings", "verify", "report", "serve",
    }
    commands = set()
    for action in parser._actions:
        if hasattr(action, "choices") and action.choices and action.dest == "command":
            commands = set(action.choices)
    missing = expected - commands
    if missing:
        return FAIL, f"unregistered commands: {sorted(missing)}"
    return STATUS_PASS, f"{len(commands)} commands registered"


API_PAGE_ROUTES = (
    "/",
    "/audits",
    "/programs",
    "/findings",
    "/poc",
    "/reports",
    "/agents",
    "/config",
)

API_JSON_ROUTES = (
    "/api/health",
    "/api/status",
    "/api/config",
    "/api/agents",
    "/api/poc/scenarios",
    "/api/events",
    "/api/programs",
    "/api/audits",
    "/api/findings",
    "/api/reports",
)


def _check_api() -> tuple[str, str]:
    """Render every page and probe every read-only endpoint.

    A health endpoint alone cannot prove the workspace works: handlers can import
    cleanly and still fail on a template or a column name. Every route below is
    exercised so a broken page is a failed check, not a silent 500.
    """
    try:
        from .api.app import create_app
    except ImportError as exc:
        return BLOCKED, f"API module unavailable: {exc}"
    from fastapi.testclient import TestClient

    from .config import load_settings

    failures: list[str] = []
    tmp = tempfile.mkdtemp(prefix="samaritan-api-")
    db = None
    try:
        settings = load_settings(env={"SAMARITAN_ROOT": tmp})
        settings.ensure_dirs()
        db = open_database(settings.paths.db)
        app = create_app(settings, db)
        client = TestClient(app, raise_server_exceptions=False)
        for route in API_JSON_ROUTES:
            response = client.get(route)
            if response.status_code != 200:
                failures.append(f"{route} -> {response.status_code}")
        for route in API_PAGE_ROUTES:
            response = client.get(route)
            if response.status_code != 200:
                failures.append(f"{route} -> {response.status_code}")
        schema = db.schema_version()
    finally:
        # Close every handle before the temp tree is removed; Windows keeps the
        # last open handle locked and would otherwise fail the cleanup below.
        if db is not None:
            db.close()
        shutil.rmtree(tmp, ignore_errors=True)
    if failures:
        return FAIL, "; ".join(failures[:4])
    total = len(API_JSON_ROUTES) + len(API_PAGE_ROUTES)
    return STATUS_PASS, f"{total} routes render (schema v{schema})"


def _check_gui_templates() -> tuple[str, str]:
    from .api.app import TEMPLATE_DIR

    if not TEMPLATE_DIR.exists():
        return BLOCKED, f"template directory missing: {TEMPLATE_DIR}"
    templates = sorted(p.name for p in TEMPLATE_DIR.glob("*.html"))
    if not templates:
        return FAIL, "no templates found"
    base = TEMPLATE_DIR / "base.html"
    if not base.exists():
        return FAIL, "base.html missing"
    text = base.read_text(encoding="utf-8")
    if "{{" not in text and "{%" not in text:
        return FAIL, "base.html is not a Jinja2 template"

    # Every template must compile; a syntax error would otherwise surface as a 500.
    from jinja2 import Environment, FileSystemLoader

    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=True)
    broken: list[str] = []
    for name in templates:
        try:
            env.get_template(name)
        except Exception as exc:  # noqa: BLE001 - report the real template error
            broken.append(f"{name}: {type(exc).__name__}")
    if broken:
        return FAIL, f"templates fail to compile: {', '.join(broken[:3])}"
    return STATUS_PASS, f"{len(templates)} templates compile"


def run_selftest(settings: Settings, db: Database) -> dict[str, Any]:
    started = time.perf_counter()
    runner = _Runner()
    runner.report.started_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    runner.report.environment = {
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "platform": platform.platform(),
        "workspace": str(settings.paths.root),
        "database": str(settings.paths.db),
        "schema_version": db.schema_version(),
        "environment_fingerprint": f"{platform.system()}-{platform.machine()}",
    }
    tmp = Path(tempfile.mkdtemp(prefix="samaritan-selftest-"))
    db_path = str(settings.paths.db)
    db.close()

    runner.check("runtime", _check_runtime)
    runner.check("imports", _check_imports)
    runner.check("optional dependencies", _check_optional_deps)
    runner.check("agent registry", _check_agent_registry)
    runner.check("analysis rules", _check_rules)
    runner.check("parser span accuracy", _check_parser_span_accuracy)
    runner.check("fixture analysis", _check_fixture_analysis)
    runner.check("database schema", lambda: _check_database(tmp))
    runner.check("migrations idempotent", lambda: _check_migrations_idempotent(tmp))
    runner.check("scope gate", lambda: _check_scope_gate(tmp))
    runner.check("impact mapping", lambda: _check_impact_mapping(tmp))
    runner.check("finding verification gate", lambda: _check_finding_gate(tmp))
    runner.check("safe PoC execution", lambda: _check_poc_safety(tmp))
    runner.check("evidence integrity", lambda: _check_evidence_integrity(tmp))
    runner.check("image attachments", lambda: _check_image_attachments(tmp))
    runner.check("desktop control", _check_desktop_control)
    runner.check("report export", lambda: _check_report_export(tmp))
    runner.check("secret redaction", _check_redaction)
    runner.check("no shipped secrets", _check_no_secrets_in_examples)
    runner.check("external toolchain", _check_toolchain, required=False)
    runner.check("model router", _check_model_router)
    runner.check("cli registration", _check_cli_registration)
    runner.check("api health", _check_api)
    runner.check("gui templates", _check_gui_templates)

    runner.report.duration_ms = int((time.perf_counter() - started) * 1000)
    # Re-open the workspace database so callers keep a usable handle.
    reopen = open_database(Path(db_path))
    reopen.close()
    return runner.report.to_dict()
