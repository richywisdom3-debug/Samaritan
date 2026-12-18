"""Tests for the Slither bridge.

These run without Slither installed: every test exercises the pure mapping,
deduplication and compiler-selection logic that the live integration depends on.
The live toolchain path is covered separately by ``tools/bench_smartbugs.py``.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from samaritan.analyzers.external import (
    DETECTOR_CLASS,
    ExternalHit,
    _discover_targets,
    _failure_reason,
    _satisfies,
    merge_with_rules,
    normalise,
    select_solc,
)
from samaritan.analyzers.rules import external_to_rule_hit


def _hit(detector: str, file: str, line: int, impact: str = "High") -> ExternalHit:
    return ExternalHit(
        detector=detector,
        technical_class=DETECTOR_CLASS.get(detector, detector),
        impact=impact,
        confidence="High",
        description=f"{detector} fired",
        file=file,
        line_start=line,
        line_end=line,
        function="f",
        contract="C",
        snippet="code",
        severity_hint="HIGH",
    )


def _payload(check: str = "tx-origin", *, lines=(4, 6)) -> dict:
    return {
        "success": True,
        "results": {
            "detectors": [
                {
                    "check": check,
                    "impact": "Medium",
                    "confidence": "High",
                    "description": "uses tx.origin for authorization",
                    "elements": [
                        {
                            "type": "function",
                            "name": "transferOwnership",
                            "source_mapping": {
                                "lines": list(lines),
                                "filename_relative": "contracts/V.sol",
                            },
                            "type_specific_fields": {"parent": {"name": "Owned"}},
                        }
                    ],
                }
            ]
        },
    }


def test_normalise_maps_detector_to_technical_class(tmp_path: Path) -> None:
    source = tmp_path / "contracts" / "V.sol"
    source.parent.mkdir(parents=True)
    source.write_text("\n".join(f"// line {i}" for i in range(1, 11)), encoding="utf-8")

    hits = normalise(_payload(), tmp_path)

    assert len(hits) == 1
    hit = hits[0]
    assert hit.detector == "tx-origin"
    assert hit.technical_class == "tx-origin-authorization"
    assert hit.file == "contracts/V.sol"
    assert (hit.line_start, hit.line_end) == (4, 6)
    assert hit.function == "transferOwnership"
    assert hit.contract == "Owned"
    assert hit.severity_hint == "MEDIUM"
    assert hit.snippet  # snippet is read from the real source
    assert not hit.is_noise


def test_normalise_skips_malformed_entries(tmp_path: Path) -> None:
    payload = {
        "results": {
            "detectors": [
                None,
                {"check": ""},
                {"check": "tx-origin", "elements": "not-a-list"},
            ]
        }
    }
    hits = normalise(payload, tmp_path)
    assert [h.detector for h in hits] == ["tx-origin"]
    assert hits[0].file == ""
    assert hits[0].line_start == 0


def test_noise_detectors_are_marked_not_hidden() -> None:
    assert _hit("naming-convention", "a.sol", 1).is_noise
    assert _hit("solc-version", "a.sol", 1, impact="Informational").is_noise
    assert not _hit("tx-origin", "a.sol", 1, impact="Medium").is_noise


def test_merge_normalises_windows_and_posix_paths() -> None:
    external = [
        _hit("tx-origin", "contracts/V.sol", 10),
        _hit("unchecked-send", "contracts/V.sol", 50),
        _hit("tx-origin", "contracts/V.sol", 10),  # duplicate detector+site
    ]
    rules = [
        SimpleNamespace(file="contracts\\V.sol", line_start=9, line_end=11, evidence_line=10),
        SimpleNamespace(file="contracts\\V.sol", line_start=79, line_end=81, evidence_line=80),
    ]

    independent, overlaps, unique_rules = merge_with_rules(external, rules)

    assert [h.detector for h in overlaps] == ["tx-origin"]
    assert [h.detector for h in independent] == ["unchecked-send"]
    assert [r.evidence_line for r in unique_rules] == [80]


def test_external_to_rule_hit_keeps_provenance_and_corroboration() -> None:
    hit = _hit("controlled-delegatecall", "contracts/V.sol", 34)
    converted = external_to_rule_hit(hit, corroborated=True)

    assert converted.rule.id == "slither:controlled-delegatecall"
    assert converted.rule.technical_class == "delegatecall"
    assert converted.rule.severity_hint == "HIGH"
    assert converted.confidence == "HIGH"
    assert "slither detector 'controlled-delegatecall'" in converted.notes
    assert "corroborated" in converted.notes
    assert converted.tags == ["external", "slither", "controlled-delegatecall"]


@pytest.mark.parametrize(
    ("version", "spec", "expected"),
    [
        ((0, 4, 26), "^0.4.22", True),
        ((0, 9, 0), "^0.4.22", False),  # pre-1.0 caret locks the minor
        ((0, 4, 9), "0.4.9", True),
        ((0, 4, 26), "0.4.9", False),  # exact pragma is not a range
        ((0, 8, 24), ">=0.8.0 <0.9.0", True),
        ((0, 9, 0), ">=0.8.0 <0.9.0", False),
        ((0, 8, 24), "~0.8.20", True),
        ((0, 9, 0), "~0.8.20", False),
        ((0, 8, 24), "banana", False),
    ],
)
def test_pragma_satisfaction(version: tuple[int, int, int], spec: str, expected: bool) -> None:
    assert _satisfies(version, spec) is expected


def test_select_solc_uses_exact_pin_and_reports_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifacts = tmp_path / "select" / "artifacts"
    binary = artifacts / "solc-0.4.9" / "solc-0.4.9"
    binary.parent.mkdir(parents=True)
    binary.write_text("", encoding="utf-8")
    monkeypatch.setenv("SOLC_SELECT_DIR", str(tmp_path / "select"))

    matching = tmp_path / "matching"
    matching.mkdir()
    (matching / "A.sol").write_text("pragma solidity 0.4.9;\ncontract A {}\n", encoding="utf-8")
    selected, reason = select_solc(matching)
    assert selected == binary
    assert "0.4.9" in reason

    missing = tmp_path / "missing"
    missing.mkdir()
    (missing / "B.sol").write_text("pragma solidity ^0.5.0;\ncontract B {}\n", encoding="utf-8")
    selected, reason = select_solc(missing)
    assert selected is None
    assert reason.startswith("no installed solc satisfies")


def test_failure_reason_extracts_compiler_error_not_caret() -> None:
    raw = (
        "parity.sol:417:14: Error: Unbalanced stack at the end of a block: 1 surplus item(s).\n"
        "    assembly {\n"
        "             ^"
    )
    assert _failure_reason(raw) == (
        "Error: Unbalanced stack at the end of a block: 1 surplus item(s)."
    )


def test_failure_reason_extracts_traceback_cause() -> None:
    raw = (
        'Traceback (most recent call last):\n  File "x.py", line 1, in <module>\n'
        "    foo()\nAssertionError"
    )
    assert _failure_reason(raw) == "AssertionError"

    raw = (
        '  File "c.py", line 215\n    raise NotConstant\n'
        "slither.visitors.expression.constants_folding.NotConstant"
    )
    assert _failure_reason(raw) == "slither.visitors.expression.constants_folding.NotConstant"


def test_failure_reason_empty_output() -> None:
    assert _failure_reason("") == "slither produced no output"


def test_discover_targets_skips_imported_files(tmp_path: Path) -> None:
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "A.sol").write_text(
        'import "./B.sol";\ncontract A {}\n', encoding="utf-8"
    )
    (contracts / "B.sol").write_text("contract B {}\n", encoding="utf-8")

    targets = [Path(t).name for t in _discover_targets(tmp_path, None)]
    assert targets == ["A.sol"]
    assert _discover_targets(tmp_path, "contracts/B.sol") == ["contracts/B.sol"]


# ---------------------------------------------------------------------------
# DEFECT: the dependency guard refused self-contained checkouts.
# Uniswap v2-core has package.json but every import is relative (./libraries/...),
# so it needs no node_modules. Refusing it threw away compiled coverage on a
# project that compiles fine and reported it as a failure.
# ---------------------------------------------------------------------------
def test_relative_imports_do_not_require_node_modules(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Pair.sol").write_text(
        'import "./libraries/SafeMath.sol";\ncontract Pair {}\n', encoding="utf-8"
    )
    from samaritan.analyzers.external import _missing_dependencies

    assert _missing_dependencies(tmp_path, ["contracts/Pair.sol"]) == []


def test_unresolved_package_import_fails_fast(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Token.sol").write_text(
        'import "@openzeppelin/contracts/token/ERC20/ERC20.sol";\ncontract T {}\n',
        encoding="utf-8",
    )
    from samaritan.analyzers.external import _missing_dependencies

    problems = _missing_dependencies(tmp_path, ["contracts/Token.sol"])
    assert problems and "openzeppelin" in problems[0]


def test_package_import_resolves_when_node_modules_present(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    pkg = tmp_path / "node_modules" / "@openzeppelin" / "contracts" / "token"
    pkg.mkdir(parents=True)
    (pkg / "ERC20.sol").write_text("contract E {}\n", encoding="utf-8")
    contracts = tmp_path / "contracts"
    contracts.mkdir()
    (contracts / "Token.sol").write_text(
        'import "@openzeppelin/contracts/token/ERC20.sol";\ncontract T {}\n',
        encoding="utf-8",
    )
    from samaritan.analyzers.external import _missing_dependencies

    assert _missing_dependencies(tmp_path, ["contracts/Token.sol"]) == []


# ---------------------------------------------------------------------------
# DEFECT: low-signal Slither detectors flooded the candidate list.
# On Uniswap v2-core (known-safe) the scan produced 9 "reentrancy" findings and
# zero others, because noise was counted but never filtered out.
# ---------------------------------------------------------------------------
def test_low_signal_reentrancy_variants_are_noise() -> None:
    for detector in ("reentrancy-no-eth", "reentrancy-benign", "reentrancy-events"):
        assert _hit(detector, "contracts/P.sol", 10).is_noise is True
    assert _hit("reentrancy-eth", "contracts/P.sol", 10).is_noise is False


def test_informational_and_test_path_hits_are_noise() -> None:
    assert _hit("timestamp", "contracts/P.sol", 5, impact="Informational").is_noise
    assert _hit("reentrancy-eth", "test/Mock.sol", 5).is_noise
    assert not _hit("arbitrary-send-eth", "contracts/P.sol", 5).is_noise


# ---------------------------------------------------------------------------
# DEFECT: compiled-analyzer classes never reached the findings store.
# The specialist agents filtered rule hits against two hard-coded class sets that
# did not include Slither's classes (bad-randomness, input-validation, ...), so
# the analysis ran, found things, and then discarded them all.
# ---------------------------------------------------------------------------
def test_agent_class_sets_cover_every_slither_class() -> None:
    from samaritan.agents.registry import DEFI_CLASSES, SOLIDITY_CLASSES
    from samaritan.analyzers.external import DETECTOR_CLASS

    emitted = set(DETECTOR_CLASS.values()) - {
        "code-quality", "informational", "observability", "logic",
    }
    missing = emitted - (SOLIDITY_CLASSES | DEFI_CLASSES)
    assert missing == set(), f"classes dropped before becoming findings: {missing}"
