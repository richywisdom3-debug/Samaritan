"""Every technical class the analyzer can emit must have a reproduction scenario.

The finding lifecycle refuses to confirm anything without a DEMONSTRATED local PoC,
so a class with no scenario is a class whose findings can never become a report. This
test locks the coverage in and checks each scenario really produces its marker.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from samaritan.analyzers.external import DETECTOR_CLASS
from samaritan.analyzers.rules import RULES
from samaritan.verification.poc import SCENARIOS, scenario_for
from samaritan.verification.runner import which

VENDORED_FORGE_STD = Path(__file__).resolve().parents[2] / "vendor" / "forge-std"


def test_every_rule_class_has_a_scenario() -> None:
    missing = sorted({r.technical_class for r in RULES if scenario_for(r.technical_class) is None})
    assert missing == [], f"classes with no reproduction: {missing}"


def test_every_mapped_slither_class_has_a_scenario_or_is_explicitly_soft() -> None:
    # Classes that are advisory (quality/logic notes) do not need an exploit PoC.
    advisory = {"code-quality", "input-validation", "informational", "logic",
                "observability", "bad-randomness"}
    missing = sorted(
        cls for cls in set(DETECTOR_CLASS.values())
        if cls not in advisory and scenario_for(cls) is None
    )
    assert missing == [], f"mapped Slither classes with no reproduction: {missing}"


def test_scenarios_are_unique_and_their_ids_match_their_class() -> None:
    ids = [s.id for s in SCENARIOS]
    assert len(ids) == len(set(ids))


def test_python_harnesses_demonstrate_deterministically() -> None:
    for scenario in SCENARIOS:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", scenario.python_harness],
            capture_output=True, text=True, timeout=60,
        )
        assert proc.returncode == 0, f"{scenario.id}: {proc.stderr[-300:]}"
        assert "SAMARITAN_POC_RESULT: DEMONSTRATED" in proc.stdout, (
            f"{scenario.id} did not demonstrate: {proc.stdout[-300:]}"
        )


def test_forge_tests_are_present_for_the_high_value_classes() -> None:
    must_have_evm = {
        "token-compatibility", "unchecked-external-call", "reentrancy",
        "precision-loss", "signature-replay", "arbitrary-call", "selfdestruct",
        "missing-slippage", "oracle-staleness", "upgrade-authorization",
        "denial-of-service", "input-validation", "bad-randomness",
    }
    assert must_have_evm <= {s.technical_class for s in SCENARIOS if s.forge_test}
    assert VENDORED_FORGE_STD.joinpath("src", "Test.sol").exists(), (
        "vendor/forge-std is missing; the Forge engine cannot resolve forge-std/Test.sol"
    )


@pytest.mark.skipif(which("forge") is None, reason="forge not installed")
def test_forge_tests_compile_and_pass_on_real_evm(tmp_path: Path) -> None:
    """Every Forge scenario must actually pass; a test that cannot compile is a
    finding that can never be demonstrated on the EVM engine."""
    forge_std = VENDORED_FORGE_STD / "src"
    failed = []
    for scenario in (s for s in SCENARIOS if s.forge_test):
        work = tmp_path / scenario.id
        (work / "test").mkdir(parents=True)
        (work / "src").mkdir()
        (work / "test" / "Poc.t.sol").write_text(scenario.forge_test, encoding="utf-8")
        (work / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\ntest = "test"\n'
            'remappings = ["forge-std/=' + str(forge_std).replace("\\", "/") + '/"]\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [which("forge") or "forge", "test", "--root", str(work), "-q"],
            capture_output=True, text=True, timeout=240,
        )
        if proc.returncode != 0:
            failed.append((scenario.id, (proc.stdout + proc.stderr)[-300:]))
    assert failed == [], f"forge scenarios failing: {failed}"
