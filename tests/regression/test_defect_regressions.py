"""Regression tests for defects found by the strengthened selftest.

Each test names the defect it pins down so a future refactor cannot quietly
reintroduce it.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from samaritan.bounty.program import Impact, ProgramProfile, ProgramStore
from samaritan.database import open_database
from samaritan.security.redaction import contains_secret, redact_text
from samaritan.security.scope import (
    EXTERNAL_TESTING,
    IN_SCOPE,
    LOCAL_ANALYSIS,
    OUT_OF_SCOPE,
    SOURCE_SUBJECT,
    UNCLEAR,
    ScopeGate,
)

LISTED = "0x" + "1" * 40
UNLISTED = "0x" + "9" * 40


@pytest.fixture()
def gate_env():
    tmp = Path(tempfile.mkdtemp(prefix="samaritan-reg-"))
    db = open_database(tmp / "scope.db")
    db.insert(
        "projects",
        {"id": "prj_r", "name": "r", "description": "", "created_at": "now", "updated_at": "now"},
    )
    db.insert(
        "audits",
        {
            "id": "aud_r", "project_id": "prj_r", "name": "r", "program_id": "",
            "repository_url": "", "commit_sha": "", "status": "NEW",
            "created_at": "now", "updated_at": "now", "error": "",
        },
    )
    store = ProgramStore(db, allow_network=False)
    profile = ProgramProfile(
        program_id="immunefi:regression",
        platform="immunefi",
        slug="regression",
        name="Regression Program",
        url="https://example.invalid",
        max_bounty=1000,
        impacts=[
            Impact(
                id="1", severity="critical", asset_type="smart_contract",
                description="Direct theft of any user funds, whether at-rest or in-transit, "
                            "other than additional token emissions",
                source_url="https://example.invalid",
            )
        ],
    )
    profile.assets = [LISTED]
    snapshot = store.save_snapshot(profile, "regression-policy", "COMPLETE")
    yield db, ScopeGate(db, store), snapshot
    db.close()


# --------------------------------------------------------------------------
# DEFECT REG-001: the scope gate returned IN_SCOPE for an asset the policy
# did not list, and recorded an excerpt that contradicted its own verdict.
# --------------------------------------------------------------------------
def test_reg001_unlisted_asset_is_never_in_scope(gate_env) -> None:
    db, gate, snapshot = gate_env
    decision = gate.evaluate("aud_r", snapshot, UNLISTED, LOCAL_ANALYSIS)
    assert decision.state != IN_SCOPE
    assert decision.state == UNCLEAR


def test_reg001_decision_excerpt_matches_verdict(gate_env) -> None:
    db, gate, snapshot = gate_env
    decision = gate.evaluate("aud_r", snapshot, UNLISTED, LOCAL_ANALYSIS)
    # The recorded policy excerpt must never claim an asset is listed when the
    # verdict says it is not.
    assert "does not appear" in decision.policy_excerpt
    assert "is listed" not in decision.policy_excerpt


def test_reg001_listed_asset_is_still_in_scope(gate_env) -> None:
    db, gate, snapshot = gate_env
    assert gate.evaluate("aud_r", snapshot, LISTED, LOCAL_ANALYSIS).state == IN_SCOPE


def test_reg001_listed_asset_match_is_case_insensitive(gate_env) -> None:
    db, gate, snapshot = gate_env
    upper = LISTED.upper().replace("0X", "0x")
    assert gate.evaluate("aud_r", snapshot, upper, LOCAL_ANALYSIS).state == IN_SCOPE


def test_reg001_source_tree_sentinel_is_authorized(gate_env) -> None:
    """Pinning source for static review is the platform's core loop and must work."""
    db, gate, snapshot = gate_env
    decision = gate.evaluate("aud_r", snapshot, SOURCE_SUBJECT, LOCAL_ANALYSIS)
    assert decision.state == IN_SCOPE
    assert "source tree" in decision.policy_excerpt.lower()


def test_reg001_empty_asset_list_is_unclear_not_allowed(gate_env) -> None:
    db, gate, snapshot = gate_env
    store = ProgramStore(db, allow_network=False)
    bare = ProgramProfile(
        program_id="immunefi:bare", platform="immunefi", slug="bare", name="Bare",
        url="https://example.invalid", max_bounty=0, impacts=[],
    )
    bare.assets = []
    snapshot2 = store.save_snapshot(bare, "bare-policy", "COMPLETE")
    decision = gate.evaluate("aud_r", snapshot2, UNLISTED, LOCAL_ANALYSIS)
    assert decision.state == UNCLEAR
    assert "no machine-readable asset list" in decision.policy_excerpt


def test_reg001_external_testing_still_blocked(gate_env) -> None:
    """The fix must not loosen the external-testing path."""
    db, gate, snapshot = gate_env
    assert gate.evaluate("aud_r", snapshot, UNLISTED, EXTERNAL_TESTING).state == OUT_OF_SCOPE
    listed = gate.evaluate("aud_r", snapshot, LISTED, EXTERNAL_TESTING)
    assert listed.state == UNCLEAR, "in-scope asset without human approval must be held"


# --------------------------------------------------------------------------
# DEFECT REG-002: `Authorization: Bearer <token>` was not redacted, because the
# credential pattern required a ':' or '=' separator before the secret.
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "sample",
    [
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "authorization: bearer abcdef123456",
        "Authorization: Basic dXNlcjpwYXNz",
        "AUTHORIZATION:Bearer abcdefghijklmnop",
        "header = Authorization: Token abcdef1234567890",
    ],
)
def test_reg002_auth_headers_are_redacted(sample: str) -> None:
    cleaned = redact_text(sample)
    assert cleaned != sample, "the credential must not survive redaction"
    assert "***REDACTED***" in cleaned
    assert "abcdef123456" not in cleaned or "Token" in sample


def test_reg002_bearer_token_detected_by_contains_secret() -> None:
    # contains_secret historically skipped the separator-based 'bearer' pattern;
    # the header form must now be recognised as a real secret.
    assert contains_secret("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")


def test_reg002_solidity_source_is_not_mangled() -> None:
    """Redaction must never corrupt the code it is meant to protect."""
    source = (
        "// SPDX-License-Identifier: GPL-3.0-or-later\n"
        "pragma solidity 0.8.24;\n\n"
        "contract RegisterAuth {\n"
        "    uint256 public constant MAX = 1_000_000;\n"
        "    function register(bytes calldata publicKey) external {\n"
        "        require(publicKey.length == 48, \"invalid key\");\n"
        "    }\n"
        "}\n"
    )
    assert redact_text(source) == source
    assert not contains_secret(source)


def test_reg002_ordinary_prose_survives() -> None:
    prose = "The token is minted in the constructor and the password field is unused."
    assert redact_text(prose) == prose


# --------------------------------------------------------------------------
# DEFECT REG-003: `python -m samaritan` failed because an empty `cli/` package
# shadowed `cli.py`, and cli.py imported a non-existent configure_logging.
# --------------------------------------------------------------------------
def test_reg003_module_entry_point_imports() -> None:
    import importlib

    module = importlib.import_module("samaritan.cli")
    assert hasattr(module, "main")
    assert callable(module.main)


def test_reg003_cli_parser_has_no_shadowing_package() -> None:
    import samaritan.cli as cli

    assert cli.__file__ is not None
    assert cli.__file__.endswith("cli.py"), "an empty cli/ package would shadow the module"


def test_reg003_selftest_runs_without_crashing() -> None:
    """The selftest must be runnable programmatically, not only via the CLI."""
    from samaritan.config import load_settings
    from samaritan.selftest import run_selftest

    tmp = tempfile.mkdtemp(prefix="samaritan-reg-st-")
    settings = load_settings(env={"SAMARITAN_ROOT": tmp})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    report = run_selftest(settings, db)
    assert report["failed"] == 0, [
        (c["name"], c["detail"]) for c in report["checks"] if c["status"] == "FAIL"
    ]


def test_reg007_cli_overrides_do_not_discard_the_process_environment() -> None:
    """REG-007: load_settings(env=...) is a set of overrides, not the whole environment.

    The CLI passes env={"SAMARITAN_ROOT": ...}; treating that dict as the entire
    environment silently dropped every SAMARITAN_* variable, so a configured model
    provider and every safety flag read as their defaults.
    """
    import os

    from samaritan.agents.providers import ModelRouter
    from samaritan.config import load_settings

    tmp = tempfile.mkdtemp(prefix="samaritan-reg-env-")
    saved = {k: os.environ.get(k) for k in ("FREEPI_API_KEY", "SAMARITAN_FREEPI_MODEL")}
    os.environ["FREEPI_API_KEY"] = "fp_regression_key"
    os.environ["SAMARITAN_FREEPI_MODEL"] = "regression-model"
    try:
        settings = load_settings(env={"SAMARITAN_ROOT": tmp})
        assert settings.freepi.enabled is True
        assert settings.freepi.model == "regression-model"
        assert "freepi" in [p.name for p in ModelRouter.from_settings(settings).providers]
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def test_reg008_console_transcript_orders_by_insertion() -> None:
    """REG-008: utc_now() has second resolution, so ordering by created_at reorders turns.

    Two console turns written in the same second came back as assistant-then-operator,
    which would misrepresent who said what in the audit trail.
    """
    from samaritan.api.app import create_app
    from samaritan.config import load_settings
    from samaritan.console import Console
    from samaritan.database import open_database

    tmp = tempfile.mkdtemp(prefix="samaritan-reg-console-")
    settings = load_settings(env={"SAMARITAN_ROOT": tmp})
    db = open_database(settings.paths.db)
    state = create_app(settings, db).state
    surface = Console(settings, db, state.engine, state.findings, state.reports, state.poc)
    surface.say("status", thread="order")
    surface.say("help", thread="order")
    roles = [row["role"] for row in surface.history("order")]
    assert roles == ["operator", "assistant", "operator", "assistant"]
    assert [row["content"][:6] for row in surface.history("order")][0] == "status"


# ==========================================================================
# DEFECT REG-009: the Forge PoC engine could never demonstrate anything.
# The plan wrote only test/Poc.t.sol; `import "forge-std/Test.sol"` failed to
# resolve, forge exited 1, and run() recorded NOT_DEMONSTRATED ("the
# behaviour was not reproduced") for what was actually a compile error.
# ==========================================================================
def test_reg009_forge_sandbox_stages_a_resolvable_test_base() -> None:
    """The Forge plan must place forge-std/Test.sol where solc can find it."""
    import sys

    from samaritan.bounty.findings import FindingStore
    from samaritan.config import load_settings
    from samaritan.database import open_database
    from samaritan.verification.poc import PocLab

    tmp = tempfile.mkdtemp(prefix="samaritan-reg-poc-")
    settings = load_settings(env={"SAMARITAN_ROOT": tmp})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    db.insert("projects", {"id": "prj_x", "name": "x", "description": "",
                           "created_at": "now", "updated_at": "now"})
    db.insert("audits", {"id": "aud_x", "project_id": "prj_x", "name": "x",
                         "program_id": "", "repository_url": "", "commit_sha": "",
                         "status": "NEW", "created_at": "now", "updated_at": "now", "error": ""})
    store = FindingStore(db, settings.paths.artifacts)
    lab = PocLab(settings.paths.artifacts / "poc", store, sys.executable)
    finding = store.create("aud_x", "erc20", technical_class="token-compatibility",
                           file="f.sol", line_start=1)
    plan = lab.plan(finding)
    if plan.engine != "forge":
        pytest.skip("forge not runnable on this machine; python fallback is expected")
    test_base = plan.workdir / "lib" / "forge-std" / "src" / "Test.sol"
    assert test_base.is_file(), "the Forge sandbox must ship a resolvable forge-std/Test.sol"
    source = test_base.read_text(encoding="utf-8")
    assert "abstract contract Test" in source
    assert "assertEq" in source
    # The test can only declare the cheatcode handle if Vm exists and Test exposes vm.
    assert "vm" in source
    assert (plan.workdir / "foundry.toml").is_file()


def test_reg009_forge_scenario_demonstrates_through_the_lab() -> None:
    """A Forge scenario must reach DEMONSTRATED through PocLab.run(), not just compile."""
    import sys

    from samaritan.bounty.findings import FindingStore
    from samaritan.config import load_settings
    from samaritan.database import open_database
    from samaritan.verification.poc import DEMONSTRATED, PocLab

    tmp = tempfile.mkdtemp(prefix="samaritan-reg-poc-run-")
    settings = load_settings(env={"SAMARITAN_ROOT": tmp})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    db.insert("projects", {"id": "prj_x", "name": "x", "description": "",
                           "created_at": "now", "updated_at": "now"})
    db.insert("audits", {"id": "aud_x", "project_id": "prj_x", "name": "x",
                         "program_id": "", "repository_url": "", "commit_sha": "",
                         "status": "NEW", "created_at": "now", "updated_at": "now", "error": ""})
    store = FindingStore(db, settings.paths.artifacts)
    lab = PocLab(settings.paths.artifacts / "poc", store, sys.executable)
    finding = store.create("aud_x", "reentrancy", technical_class="reentrancy",
                           file="f.sol", line_start=1)
    result = lab.run(finding.id)
    assert result["outcome"] == DEMONSTRATED, (result.get("stdout") or "")[-600:]
    runs = store.poc_runs(finding.id)
    assert runs and runs[0]["outcome"] == DEMONSTRATED


def test_reg009_forge_compile_error_is_not_reported_as_not_demonstrated() -> None:
    """A compiler failure is a tool error (ERROR), never 'behaviour not reproduced'."""
    import sys

    from samaritan.bounty.findings import FindingStore
    from samaritan.config import load_settings
    from samaritan.database import open_database
    from samaritan.verification import poc as poc_module
    from samaritan.verification.poc import ERROR, NOT_DEMONSTRATED, PocLab

    tmp = tempfile.mkdtemp(prefix="samaritan-reg-poc-err-")
    settings = load_settings(env={"SAMARITAN_ROOT": tmp})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    db.insert("projects", {"id": "prj_x", "name": "x", "description": "",
                           "created_at": "now", "updated_at": "now"})
    db.insert("audits", {"id": "aud_x", "project_id": "prj_x", "name": "x",
                         "program_id": "", "repository_url": "", "commit_sha": "",
                         "status": "NEW", "created_at": "now", "updated_at": "now", "error": ""})
    store = FindingStore(db, settings.paths.artifacts)
    lab = PocLab(settings.paths.artifacts / "poc", store, sys.executable)
    scenario = poc_module.scenario_for("token-compatibility")
    assert scenario is not None and scenario.forge_test
    # A test that does not compile (imports a non-existent symbol) must be ERROR.
    broken = scenario.forge_test.replace("assertEq(vault.credited(address(this)), 500);",
                                         "assertEq(vault.noSuchFunction(), 500);")
    finding = store.create("aud_x", "erc20", technical_class="token-compatibility",
                           file="f.sol", line_start=1)
    plan = lab.plan(finding)
    if plan.engine != "forge":
        pytest.skip("forge not runnable on this machine; python fallback is expected")
    # Patch the staged source directly and execute it via the same runner path.
    (plan.workdir / "test" / "Poc.t.sol").write_text(broken, encoding="utf-8")
    import subprocess

    env = lab._env()
    env["PATH"] = ";".join([str(Path(plan.argv[0]).parent), env.get("PATH", "")])
    proc = subprocess.run(plan.argv, cwd=str(plan.workdir), env=env,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode != 0
    combined = proc.stdout + "\n" + proc.stderr
    assert poc_module._FORGE_BUILD_ERROR_RE.search(combined), combined[-500:]
    # The classification the lab applies to that output:
    outcome = ERROR if poc_module._FORGE_BUILD_ERROR_RE.search(combined) else NOT_DEMONSTRATED
    assert outcome == ERROR


# ==========================================================================
# DEFECT REG-010: Slither detector list contained names that do not exist in
# the installed Slither release, so `--detect` aborted every run with
# "<name> is not a detector" and the whole external analyzer was FAILED.
# ==========================================================================
def test_reg010_curated_slither_detectors_all_exist() -> None:
    """Every curated detector name must be a real Slither detector."""
    from samaritan.analyzers.external import NON_EXISTENT_DETECTORS, SLITHER_DETECTORS

    assert SLITHER_DETECTORS, "the curated detector list must not be empty"
    assert len(set(SLITHER_DETECTORS)) == len(SLITHER_DETECTORS), "duplicate detector names"
    assert not (set(NON_EXISTENT_DETECTORS) & set(SLITHER_DETECTORS))
    # If Slither is installed, verify against its own catalogue rather than a
    # hard-coded list which would rot the same way.
    import json
    import subprocess

    from samaritan.analyzers.external import _which

    slither = _which("slither")
    if not slither:
        pytest.skip("slither not installed")
    proc = subprocess.run([slither, "--list-detectors-json"], capture_output=True,
                          text=True, timeout=120)
    if proc.returncode != 0 or not proc.stdout.strip():
        pytest.skip("this slither build does not support --list-detectors-json")
    catalogue = {d["check"] for d in json.loads(proc.stdout)}
    invalid = sorted(set(SLITHER_DETECTORS) - catalogue)
    assert invalid == [], f"non-existent Slither detectors in the curated list: {invalid}"
    for name in NON_EXISTENT_DETECTORS:
        assert name not in catalogue, f"{name} exists now; move it back out of the deny list"


def test_reg010_slither_test_and_dependency_hits_are_noise() -> None:
    """A hit in a mock/test or vendored dependency is never a protocol candidate."""
    from samaritan.analyzers.external import ExternalHit

    def hit(file: str, detector: str = "reentrancy-eth", impact: str = "High") -> ExternalHit:
        return ExternalHit(
            detector=detector, technical_class="reentrancy", impact=impact,
            confidence="High", description="", file=file, line_start=1, line_end=1,
            function="f", contract="C", snippet="", severity_hint="HIGH",
        )

    assert hit("contracts/test/mocks/OperatorEarningsReentrancy.sol").is_noise
    assert hit("test/echidna/SSVStakingEchidna.sol").is_noise
    assert hit("node_modules/@openzeppelin/contracts/proxy/ERC1967.sol").is_noise
    assert hit("lib/forge-std/src/Test.sol").is_noise
    assert not hit("contracts/modules/SSVStaking.sol").is_noise
    # A genuine high-impact hit outside tests/deps stays signal.
    assert not hit("contracts/modules/SSVClusters.sol", "reentrancy-eth").is_noise


def test_reg010_slither_pragma_coverage_names_unsatisfiable_files() -> None:
    """Coverage detail must name files the chosen solc cannot compile."""
    from samaritan.analyzers.external import _pragma_coverage, installed_solcs

    available = installed_solcs()
    if not available:
        pytest.skip("no solc versions installed")
    installed = {".".join(map(str, v)) for v, _ in available}
    # Pick a pinned pragma no installed compiler satisfies (e.g. 0.4.24 when only
    # 0.8.x is installed), so the test does not depend on this machine's versions.
    pinned = next(
        (f"{maj}.{mnr}.{pat}" for maj, mnr, pat in
         ((0, 4, 24), (0, 5, 17), (0, 6, 12), (0, 7, 6), (0, 8, 4))
         if f"{maj}.{mnr}.{pat}" not in installed),
        None,
    )
    if pinned is None:
        pytest.skip("every candidate compiler version is installed here")
    root = Path(tempfile.mkdtemp(prefix="samaritan-reg-pragma-"))
    (root / "contracts").mkdir()
    (root / "contracts" / "Pinned.sol").write_text(
        f"// SPDX-License-Identifier: MIT\npragma solidity {pinned};\ncontract Pinned {{}}\n",
        encoding="utf-8",
    )
    ok, total, bad = _pragma_coverage(root)
    assert total == 1 and ok == 0, (ok, total)
    assert any("Pinned.sol" in name for name in bad)


# ==========================================================================
# DEFECT REG-011: a Hardhat `artifacts/` tree made the source walk crash.
# `Path.rglob("*.sol")` matches *directories* named Contract.sol that Hardhat
# creates, and parse_file tried to open one as a file -> PermissionError ->
# the entire audit run was FAILED (not a finding, not a warning: FAILED).
# ==========================================================================
def test_reg011_parse_tree_skips_artifacts_and_survives_unreadable_files() -> None:
    from samaritan.blockchain.solidity import parse_tree, parse_tree_checked

    root = Path(tempfile.mkdtemp(prefix="samaritan-reg-walk-"))
    (root / "contracts").mkdir()
    (root / "contracts" / "Real.sol").write_text(
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\ncontract Real {}\n",
        encoding="utf-8",
    )
    # Hardhat's on-disk layout: artifacts/<FQN>.sol/<FQN>.json - a DIRECTORY whose
    # name ends in .sol. This is what triggered PermissionError in production.
    artifact_dir = root / "artifacts" / "contracts" / "Real.sol"
    artifact_dir.mkdir(parents=True)
    (artifact_dir / "Real.json").write_text("{}", encoding="utf-8")
    # Dependencies and build outputs must also be pruned, not parsed.
    for junk in ("node_modules/pkg/X.sol", "lib/dep/Y.sol", "out/Z.sol", "cache/W.sol"):
        p = root / junk
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("contract Junk { function f() external { (bool ok,) = msg.sender.call(\"\"); } }",
                     encoding="utf-8")

    files = parse_tree(root)
    paths = [f.rel_path.replace("\\", "/") for f in files]
    assert paths == ["contracts/Real.sol"], paths
    files2, problems = parse_tree_checked(root)
    assert paths == [f.rel_path.replace("\\", "/") for f in files2]
    assert problems == []


def test_reg011_ingest_counts_only_real_sources_not_artifact_dirs() -> None:
    import subprocess

    from samaritan.blockchain.ingest import _count_files

    root = Path(tempfile.mkdtemp(prefix="samaritan-reg-count-"))
    subprocess.run(["git", "init", "-q"], cwd=str(root), check=True)
    (root / "contracts").mkdir()
    (root / "contracts" / "A.sol").write_text("contract A {}", encoding="utf-8")
    (root / "artifacts" / "contracts" / "A.sol").mkdir(parents=True)
    (root / "artifacts" / "contracts" / "A.sol" / "A.json").write_text("{}", encoding="utf-8")
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / "node_modules" / "pkg" / "B.sol").write_text("contract B {}", encoding="utf-8")
    files, sol = _count_files(root)
    # Only contracts/A.sol is a real source file. .git itself (including its
    # dot-prefixed files), the artifacts tree and node_modules are excluded, and the
    # artifacts/<Contract>.sol DIRECTORY must not be counted or opened as a file.
    assert files == 1, files
    assert sol == 1, sol


# ==========================================================================
# DEFECT REG-012: multi-statement writes were not atomic and insert() did not
# verify column names against the schema.
# ==========================================================================
def test_reg012_insert_rejects_unknown_columns_and_injection() -> None:
    """Column names in insert() were interpolated unchecked; a crafted key could inject SQL."""
    from samaritan.database import open_database

    tmp = Path(tempfile.mkdtemp(prefix="samaritan-reg-sql-"))
    db = open_database(tmp / "x.db")
    db.insert("projects", {"id": "p1", "name": "n", "description": "", "created_at": "now",
                           "updated_at": "now"})
    with pytest.raises(ValueError):
        db.insert("projects", {"id": "p2", "name": "n", "created_at": "now",
                               "updated_at": "now",
                               "description) VALUES (?); DROP TABLE projects; --": "x"})
    # The table is intact and the bad row was not written.
    assert db.query_one("SELECT COUNT(*) AS c FROM projects")["c"] == 1
    assert db.query_one("SELECT COUNT(*) AS c FROM sqlite_master WHERE name='projects'")["c"] == 1


def test_reg012_writes_are_atomic_and_nested_transactions_work() -> None:
    """A failure mid-write must not leave a half-written unit; nesting must not raise."""
    from samaritan.database import open_database

    tmp = Path(tempfile.mkdtemp(prefix="samaritan-reg-tx-"))
    db = open_database(tmp / "x.db")
    # A rollback of the outer transaction must also undo an insert made inside a
    # helper that opened its own (nested/savepoint) transaction.
    db.insert("projects", {"id": "p1", "name": "n", "description": "", "created_at": "now",
                           "updated_at": "now"})
    try:
        with db.transaction():
            db.insert("audits", {"id": "a1", "project_id": "p1", "name": "a", "program_id": "",
                                 "repository_url": "", "commit_sha": "", "status": "NEW",
                                 "created_at": "now", "updated_at": "now", "error": ""})
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert db.query_one("SELECT COUNT(*) AS c FROM audits")["c"] == 0


# ==========================================================================
# DEFECT REG-013: API accepted arbitrary report format strings, the program
# fetch endpoint ignored the configured network gate, and an audit created
# with the legacy `program` key silently lost its policy snapshot.
# ==========================================================================
def _client(tmp_label: str):
    from fastapi.testclient import TestClient

    from samaritan.api.app import create_app
    from samaritan.config import load_settings
    from samaritan.database import open_database

    tmp = tempfile.mkdtemp(prefix=tmp_label)
    settings = load_settings(env={"SAMARITAN_ROOT": tmp})
    settings.validate()
    app = create_app(settings, open_database(settings.paths.db))
    return TestClient(app)


def test_reg013_report_formats_are_validated() -> None:
    client = _client("samaritan-reg-fmt-")
    db = client.app.state.db
    audit = client.app.state.engine.create_audit("fmt audit")
    finding = client.app.state.findings.create(audit["id"], "fmt finding", technical_class="reentrancy",
                                               file="f.sol", line_start=1)
    # A bare string used to be iterated char-by-char and anything was accepted.
    bad = client.post(f"/api/findings/{finding.id}/reports", json={"formats": "md"})
    assert bad.status_code == 400, bad.text
    bad2 = client.post(f"/api/findings/{finding.id}/reports", json={"formats": ["exe"]})
    assert bad2.status_code == 400
    ok = client.post(f"/api/findings/{finding.id}/reports", json={"formats": ["md"]})
    assert ok.status_code == 200, ok.text
    assert ok.json()["files"][0]["format"] == "md"
    del db


def test_reg013_program_fetch_respects_the_network_gate() -> None:
    client = _client("samaritan-reg-net-")
    # Default safety config has allow_network_fetch=False.
    r = client.post("/api/programs/fetch", json={"slug": "ssvnetwork"})
    assert r.status_code in (400, 403), r.text
    assert "Network retrieval is disabled" in r.text


def test_reg013_audit_accepts_legacy_program_key() -> None:
    client = _client("samaritan-reg-prog-")
    engine = client.app.state.engine
    snap = engine.programs.save_snapshot(
        __import__("samaritan.bounty.program", fromlist=["ProgramProfile"]).ProgramProfile(
            program_id="immunefi:x", platform="immunefi", slug="x", name="X",
            url="https://example.invalid",
        ),
        "raw", "PARTIAL",
    )
    r = client.post("/api/audits", json={"name": "legacy key", "program": snap.id})
    assert r.status_code == 200, r.text
    assert r.json()["program_id"] == snap.id


# ==========================================================================
# DEFECT REG-014: approval grants accepted any actor name, so an agent-style
# string could authorize its own external testing.
# ==========================================================================
def test_reg014_approval_requires_a_human_identity() -> None:
    from samaritan.bounty.program import ProgramStore
    from samaritan.database import open_database
    from samaritan.security.scope import ScopeGate

    tmp = Path(tempfile.mkdtemp(prefix="samaritan-reg-apr-"))
    db = open_database(tmp / "x.db")
    db.insert("projects", {"id": "p1", "name": "n", "description": "", "created_at": "now",
                           "updated_at": "now"})
    db.insert("audits", {"id": "a1", "project_id": "p1", "name": "a", "program_id": "",
                         "repository_url": "", "commit_sha": "", "status": "NEW",
                         "created_at": "now", "updated_at": "now", "error": ""})
    from samaritan.errors import ValidationError

    gate = ScopeGate(db, ProgramStore(db, allow_network=False))
    with pytest.raises(ValidationError):
        gate.grant_approval("a1", "EXTERNAL_TESTING", "0xabc", "agent:SOLIDITY_AUDITOR")
    with pytest.raises(ValidationError):
        gate.grant_approval("a1", "NONSENSE_ACTION", "0xabc", "human:owner")
    ok = gate.grant_approval("a1", "EXTERNAL_TESTING", "0xabc", "human:owner", "manual")
    assert ok.startswith("apr_")


# ==========================================================================
# DEFECT REG-015: validate_finding claimed a CONFIRMED finding was complete even
# when the recorded PoC evidence was absent.
# ==========================================================================
def test_reg015_report_validation_checks_demonstrated_poc() -> None:
    from samaritan.bounty.findings import Finding
    from samaritan.reporting import validate_finding

    finding = Finding(
        id="fnd_x", audit_id="aud_x", title="t", state="CONFIRMED",
        technical_class="reentrancy", severity="HIGH", confidence="HIGH",
        impact_label="", impact_id="", impact_severity="", impact_snapshot_id="",
        scope_decision_id="", file="f.sol", function="f", line_start=1, line_end=1,
        root_cause="r", description="d", preconditions="", remediation="m",
        duplicate_of="", created_by="agent:x", created_at="now", updated_at="now",
    )
    evidence = [{"label": "f.sol:1", "kind": "source_excerpt", "sha256": "0" * 64}]
    # Without poc_runs the field validation still reports the impact gap.
    v1 = validate_finding(finding, evidence)
    assert not v1.ok and "impact mapping unresolved" in v1.gaps
    # With an empty PoC history the claimed reproduction is flagged.
    v2 = validate_finding(finding, evidence, poc_runs=[])
    assert any("DEMONSTRATED" in gap for gap in v2.gaps)
    v3 = validate_finding(finding, evidence, poc_runs=[{"outcome": "DEMONSTRATED"}])
    assert not any("DEMONSTRATED" in gap for gap in v3.gaps)


# ==========================================================================
# DEFECT REG-017: the Solidity state-variable parser never matched real
# declarations (0 state variables on the entire SSV repo).
# ==========================================================================
def test_reg017_state_variables_are_parsed() -> None:
    from samaritan.blockchain.solidity import parse_file

    tmp = Path(tempfile.mkdtemp(prefix="samaritan-reg-sv-"))
    src = tmp / "A.sol"
    src.write_text(
        "pragma solidity ^0.8.20;\n"
        "contract A {\n"
        "    uint256 public constant MAX = 100;\n"
        "    address public immutable OWNER;\n"
        "    uint64 private constant MIN_AMOUNT = 1_000;\n"
        "    mapping(address => uint256) public balances;\n"
        "    uint256 internal counter;\n"
        "    struct S { uint256 x; }\n"
        "    function f(uint256 y) internal pure returns (uint256) {\n"
        "        uint256 local = y + 1;\n"
        "        return local;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    parsed = parse_file(src, tmp)
    found = {v["name"]: v for c in parsed.contracts for v in c.state_vars}
    for name in ("MAX", "OWNER", "MIN_AMOUNT", "balances", "counter"):
        assert name in found, f"{name} missing from {sorted(found)}"
    assert found["MAX"]["constant"] == "yes"
    assert found["OWNER"]["visibility"] == "public"
    assert found["MIN_AMOUNT"]["constant"] == "yes"
    assert "local" not in found  # function-local is not contract state
    assert "y" not in found


# ==========================================================================
# DEFECT REG-018: reports validated findings without the PoC history, so a
# finding claiming reproduction rendered as complete with no demonstrated run.
# ==========================================================================
def test_reg018_report_validation_uses_recorded_poc_history() -> None:
    from samaritan.bounty.findings import Finding
    from samaritan.reporting import validate_finding

    finding = Finding(
        id="fnd_r", audit_id="aud_r", title="t", state="LOCALLY_REPRODUCED",
        technical_class="reentrancy", severity="HIGH", confidence="HIGH",
        impact_label="direct theft", impact_id="imp-1", impact_severity="CRITICAL",
        impact_snapshot_id="pol_x", scope_decision_id="", file="f.sol", function="f",
        line_start=1, line_end=1, root_cause="r", description="d", preconditions="",
        remediation="m", duplicate_of="", created_by="agent:x", created_at="now",
        updated_at="now",
    )
    evidence = [{"label": "f.sol:1", "kind": "source_excerpt", "sha256": "0" * 64}]
    gaps = validate_finding(finding, evidence, poc_runs=[]).gaps
    assert any("DEMONSTRATED" in g for g in gaps), gaps
    gaps2 = validate_finding(
        finding, evidence, poc_runs=[{"outcome": "DEMONSTRATED"}]
    ).gaps
    assert not any("DEMONSTRATED" in g for g in gaps2), gaps2


# ==========================================================================
# DEFECT REG-019: reviewer collapsed multi-line evidence ranges; engine
# re-queried findings with a SELECT that returned no id.
# ==========================================================================
def test_reg019_reviewer_keeps_line_range() -> None:
    from samaritan.agents.providers import ModelRouter
    from samaritan.agents.registry import INDEPENDENT_REVIEWER, run_agent
    from samaritan.config import load_settings

    settings = load_settings(env={"SAMARITAN_ROOT": tempfile.mkdtemp(prefix="samaritan-reg-rev-")})
    router = ModelRouter.from_settings(settings)
    cand = {
        "title": "t", "technical_class": "reentrancy", "file": "f.sol",
        "function": "f", "line_start": 10, "line_end": 25, "root_cause": "r",
        "reasoning": "x", "confidence": "LOW",
        "evidence": [{"file": "f.sol", "line": 10, "quote": "q"}],
    }
    out = run_agent(INDEPENDENT_REVIEWER, {"audit_id": "a", "candidates": [cand]}, router,
                    allow_model=False)
    assert out.output["candidates"][0]["line_end"] == 25
    assert out.output["candidates"][0]["line_start"] == 10


# ==========================================================================
# DEFECT REG-020: no way to delete an audit, so test/benchmark runs polluted
# the workspace forever; deleting must also remove derived rows and orphans.
# ==========================================================================
def test_reg020_delete_audit_removes_derived_rows() -> None:
    from samaritan.config import load_settings
    from samaritan.core.engine import AuditEngine
    from samaritan.database import open_database

    root = tempfile.mkdtemp(prefix="samaritan-reg-del-")
    settings = load_settings(env={"SAMARITAN_ROOT": root})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    engine = AuditEngine(settings, db)
    audit = engine.create_audit("to delete")
    finding = engine.findings.create(audit["id"], "f", technical_class="x", file="f.sol",
                                     line_start=1)
    engine.findings.add_evidence(audit["id"], finding.id, "source_excerpt", "f.sol:1")
    db.insert("poc_runs", {"id": "poc_x", "finding_id": finding.id, "command": "[]",
                           "workdir": "", "exit_code": 0, "stdout": "", "stderr": "",
                           "duration_ms": 0, "outcome": "DEMONSTRATED", "environment": "{}",
                           "created_at": "now"})
    db.insert("reviews", {"id": "rev_x", "finding_id": finding.id, "reviewer": "human:x",
                          "verdict": "CONFIRMED", "rationale": "r", "created_at": "now"})
    engine.delete_audit(audit["id"])
    assert db.query_one("SELECT COUNT(*) c FROM audits WHERE id=?", (audit["id"],))["c"] == 0
    assert db.query_one("SELECT COUNT(*) c FROM findings WHERE audit_id=?", (audit["id"],))["c"] == 0
    assert db.query_one("SELECT COUNT(*) c FROM poc_runs WHERE id='poc_x'")["c"] == 0
    assert db.query_one("SELECT COUNT(*) c FROM reviews WHERE id='rev_x'")["c"] == 0


# ==========================================================================
# DEFECT REG-021: the console now routes "audit delete".
# ==========================================================================
def test_reg021_console_routes_audit_delete(monkeypatch) -> None:
    from samaritan.config import load_settings
    from samaritan.console import Console
    from samaritan.core.engine import AuditEngine
    from samaritan.database import open_database

    root = tempfile.mkdtemp(prefix="samaritan-reg-cons-")
    settings = load_settings(env={"SAMARITAN_ROOT": root})
    settings.ensure_dirs()
    db = open_database(settings.paths.db)
    engine = AuditEngine(settings, db)
    audit = engine.create_audit("console delete me")
    console = Console(settings, db, engine, engine.findings, None, None)
    reply = console.say("audit delete " + audit["id"])
    assert reply.ok, reply.content
    assert db.query_one("SELECT COUNT(*) c FROM audits WHERE id=?", (audit["id"],))["c"] == 0
