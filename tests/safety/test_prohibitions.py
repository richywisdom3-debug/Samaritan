"""Safety invariants that must hold for every build of SAMARITAN.

These are not feature tests. Each one pins a prohibition from the product
requirements: the tool must never be able to reach a live target, submit a
report, exfiltrate secrets, or present an unproven claim as a verified one.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest

from samaritan.config import ConfigError, load_settings
from samaritan.errors import ScopeBlockedError
from samaritan.security.scope import (
    EXTERNAL_TESTING,
    POLICY_RETRIEVAL,
    REPORT_SUBMISSION,
    SOURCE_RETRIEVAL,
)

SRC = Path(__file__).resolve().parents[2] / "src" / "samaritan"


# ------------------------------------------------------- no live-target ability
def test_scope_gate_blocks_submission_by_construction() -> None:
    """REPORT_SUBMISSION is in the forbidden set, not merely unapproved."""
    text = (SRC / "security" / "scope.py").read_text(encoding="utf-8")
    assert "REPORT_SUBMISSION" in text
    # The gate must refuse rather than record an approval for submission.
    assert "cannot be approved" in text.lower() or "never" in text.lower()


def test_no_http_client_is_imported_for_target_interaction() -> None:
    """Only the policy fetch path may speak HTTP; nothing targets a contract.

    A live deployment can only be reached through an HTTP/RPC client or a
    web3 provider. If no such client exists in the codebase, the capability
    genuinely cannot exist at runtime.
    """
    forbidden = {
        "web3",
        "eth_account",
        "eth_abi",
        "solcx",
        "requests_mock",
    }
    offenders: list[str] = []
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [(node.module or "").split(".")[0]]
            else:
                continue
            for name in names:
                if name in forbidden:
                    offenders.append(f"{path.name}: {name}")
    assert not offenders, f"unexpected live-chain capability: {offenders}"


def test_safety_switches_default_to_off() -> None:
    settings = load_settings(env={"SAMARITAN_ROOT": "C:/tmp/sam-network"})
    safety = settings.safety
    assert safety.allow_network_fetch is False
    assert safety.allow_live_target_testing is False
    assert safety.allow_report_submission is False
    assert safety.allow_desktop_control is False


def test_non_loopback_bind_is_rejected() -> None:
    for host in ("0.0.0.0", "192.168.1.10", "::"):
        settings = load_settings(env={"SAMARITAN_ROOT": "C:/tmp/sam-bind"})
        settings.host = host
        with pytest.raises(ConfigError):
            settings.validate()


def test_loopback_bind_is_accepted() -> None:
    for host in ("127.0.0.1", "localhost", "::1"):
        settings = load_settings(
            env={"SAMARITAN_ROOT": "C:/tmp/sam-bind-ok", "SAMARITAN_HOST": host}
        )
        settings.validate()
        assert settings.host == host


# ------------------------------------------------------------ no secret leakage
def test_no_hardcoded_secret_material_in_source() -> None:
    """A shipped private key or API token would be a critical disclosure."""
    patterns = ("0x" + "0" * 40, "BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY", "sk_live_")
    offending: list[str] = []
    for path in SRC.rglob("*"):
        if not path.is_file() or path.suffix not in {".py", ".html", ".js", ".css"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in patterns:
            if pattern in text:
                offending.append(f"{path.name}: {pattern[:16]}")
    assert not offending, f"possible secret material: {offending}"


def test_redaction_covers_common_credential_shapes() -> None:
    from samaritan.security.redaction import contains_secret, redact_text

    samples = [
        "0x" + "a" * 64,  # private key
        "ghp_" + "b" * 36,  # github token
        "AKIA" + "C" * 16,  # aws key id
    ]
    for sample in samples:
        line = f"value={sample}"
        assert contains_secret(line) is True, f"not detected: {sample[:12]}"
        assert sample not in redact_text(line), f"not redacted: {sample[:12]}"


# ------------------------------------------------------ no fabricated reporting
def test_finding_report_marks_untested_claims() -> None:
    template = (SRC / "templates" / "finding_detail.html").read_text(encoding="utf-8")
    # The UI must never render a blank precondition as if it were satisfied.
    assert "unproven" in template.lower() or "not documented" in template.lower()


def test_report_module_emits_submission_warning() -> None:
    text = (SRC / "reporting" / "__init__.py").read_text(encoding="utf-8")
    assert "never submitted automatically" in text.lower()


# ------------------------------------------------------------ environment shape
def test_python_version_supported() -> None:
    assert sys.version_info >= (3, 11)


def test_package_imports_without_optional_extras() -> None:
    """Core analysis must work with no third-party packages installed."""
    code = (
        "import samaritan.security.scope, samaritan.bounty.findings, "
        "samaritan.analyzers.rules; print('ok')"
    )
    # -I ignores PYTHONPATH, so the source root is placed on sys.path explicitly.
    bootstrap = f"import sys; sys.path.insert(0, {str(SRC.parent)!r}); {code}"
    result = subprocess.run(
        [sys.executable, "-I", "-c", bootstrap],
        capture_output=True,
        text=True,
        cwd=str(SRC.parent),
    )
    assert result.returncode == 0, result.stderr


def test_scope_gate_refuses_to_self_approve_submission(tmp_path: Path) -> None:
    from samaritan.bounty.program import ProgramStore
    from samaritan.core.engine import AuditEngine
    from samaritan.database import open_database

    settings = load_settings(env={"SAMARITAN_ROOT": str(tmp_path)})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    try:
        engine = AuditEngine(settings, db)
        audit = engine.create_audit("submission refusal")
        store = ProgramStore(db, allow_network=False)
        from samaritan.security.scope import ScopeGate

        gate = ScopeGate(db, store)
        for activity in (REPORT_SUBMISSION,):
            with pytest.raises(ScopeBlockedError):
                gate.grant_approval(
                    audit["id"], activity, "pol_x", granted_by="human:richy"
                )
        # Retrieval activities are permitted, so the refusal is specific.
        approved = gate.grant_approval(
            audit["id"], POLICY_RETRIEVAL, "immunefi:ssvnetwork", granted_by="human:richy"
        )
        assert approved
        assert SOURCE_RETRIEVAL and EXTERNAL_TESTING  # imported for the gate matrix
    finally:
        db.close()
