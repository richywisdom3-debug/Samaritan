"""Deterministic, offline Solidity inspection rules.

Rules are intentionally conservative: each produces an *evidence-backed candidate*
that still requires human/agent review. A rule hit is never a confirmed
vulnerability — the finding lifecycle enforces that separation, and every hit
carries the exact file, function and line range that produced it.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..blockchain.solidity import ContractDef, FunctionDef, ParsedFile

RuleFn = Callable[[ParsedFile, ContractDef, FunctionDef], "RuleHit | None"]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    technical_class: str
    severity_hint: str
    max_confidence: str
    rationale: str
    remediation: str
    evaluate: RuleFn


@dataclass
class RuleHit:
    rule: Rule
    file: str
    contract: str
    function: str
    line_start: int
    line_end: int
    evidence_line: int
    snippet: str
    confidence: str
    notes: str = ""
    tags: list[str] = field(default_factory=list)


LOW_CALL_RE = re.compile(r"\.(call|delegatecall|staticcall)\s*[\{(]")
LOW_CALL_ASSIGNED_RE = re.compile(
    r"(?:\((?P<multi>[^)]*)\)|(?P<single>[A-Za-z_]\w*))\s*=\s*[^;]{0,200}?\.(call|delegatecall|staticcall)\s*[\{(]"
)
TRANSFER_RE = re.compile(r"\.transfer\s*\(|\.send\s*\(")
TX_ORIGIN_RE = re.compile(r"\btx\.origin\b")
SELFDESTRUCT_RE = re.compile(r"\bselfdestruct\s*\(")
ECRECOVER_RE = re.compile(r"\becrecover\s*\(")
CHAINID_RE = re.compile(r"\bblock\.chainid\b|\bchainid\b")
NONCE_RE = re.compile(r"\bnonces?\b", re.I)
LATEST_ROUND_RE = re.compile(r"\blatestRoundData\s*\(|\blatestAnswer\s*\(")
UPDATED_AT_RE = re.compile(r"\bupdatedAt\b|\bansweredInRound\b")
# `/ a) * b`, `/(a) * b` and `/ a * b` are all division-before-multiplication.
DIV_BEFORE_MUL_RE = re.compile(r"/\s*\(?[\w\.\[\]]+?\s*\)*\s*\*")
INIT_GUARD_RE = re.compile(
    r"require\s*\(\s*!\s*_?initiali[sz]ed"
    r"|require\s*\(\s*_?initiali[sz]ed\s*==\s*false"
    r"|if\s*\(\s*_?initiali[sz]ed\s*\)\s*(?:revert|\{\s*revert)",
    re.I,
)
STATE_WRITE_RE = re.compile(
    r"^\s*(?:[A-Za-z_]\w*(?:\[[^\]]*\])?(?:\.[A-Za-z_]\w*(?:\[[^\]]*\])?)*)\s*"
    r"(?:\+\+|--|[+\-*/|&]?=(?!=))",
)
UPGRADE_AUTH_RE = re.compile(r"function\s+_authorizeUpgrade\s*\(")
INITIALIZE_RE = re.compile(r"\binitializer\b|\breinitializer\b|\bonlyOwner\b")
BALANCE_OF_RE = re.compile(r"\bbalanceOf\s*\(")
SLIPPAGE_RE = re.compile(r"\bminAmountOut\b|\bminOut\b|\bslippage\b|amountOutMin", re.I)
BLOCK_TIMESTAMP_RE = re.compile(r"\bblock\.timestamp\b")
ARBITRARY_TARGET_RE = re.compile(r"\.(call|delegatecall)\s*[\{(]\s*(abi\.encode|\"\"|bytes\()", re.S)
ACCESS_MODIFIER_RE = re.compile(r"\b(onlyOwner|onlyAdmin|onlyRole|onlyGuardian|auth|onlyProxy|nonReentrant)\b")


def _snippet(fn: FunctionDef, line: int) -> str:
    lines = fn.body.split("\n")
    index = line - fn.line_start
    if 0 <= index < len(lines):
        return lines[index].strip()[:400]
    return ""


def _hit(
    rule: Rule,
    pf: ParsedFile,
    contract: ContractDef,
    fn: FunctionDef,
    line: int,
    confidence: str,
    notes: str = "",
    tags: Iterable[str] = (),
) -> RuleHit:
    return RuleHit(
        rule=rule,
        file=pf.rel_path,
        contract=contract.name,
        function=fn.name,
        line_start=fn.line_start,
        line_end=fn.line_end,
        evidence_line=line,
        snippet=_snippet(fn, line),
        confidence=confidence,
        notes=notes,
        tags=list(tags),
    )


def _first_line(fn: FunctionDef, pattern: re.Pattern[str]) -> int | None:
    for offset, text in enumerate(fn.body.split("\n")):
        if pattern.search(text):
            return fn.line_start + offset
    return None


def _rule_unchecked_low_level_call(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body:
        return None
    if not LOW_CALL_RE.search(fn.body):
        return None
    if LOW_CALL_ASSIGNED_RE.search(fn.body):
        return None
    line = _first_line(fn, LOW_CALL_RE)
    if line is None:
        return None
    return _hit(
        RULE_UNCHECKED_CALL, pf, c, fn, line, "medium",
        notes="Low-level call result is not captured. Verify that failure cannot silently "
              "be treated as success on a state-changing path.",
        tags=["external-call"],
    )


def _rule_arbitrary_call_target(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body:
        return None
    if not ARBITRARY_TARGET_RE.search(fn.body):
        return None
    line = _first_line(fn, re.compile(r"\.(call|delegatecall)\s*[\{(]"))
    if line is None:
        return None
    return _hit(
        RULE_ARBITRARY_CALL, pf, c, fn, line, "low",
        notes="Low-level call with inline-encoded payload. Confirm the target address is "
              "not attacker-controlled in practice.",
        tags=["external-call", "access-control"],
    )


def _rule_delegatecall_exposed(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body or ".delegatecall" not in fn.body:
        return None
    line = _first_line(fn, re.compile(r"\.delegatecall"))
    if line is None:
        return None
    visibility = fn.visibility
    enforced = [m for m in fn.modifiers if ACCESS_MODIFIER_RE.search(m)]
    confidence = "low" if enforced or not fn.is_external_entry else "medium"
    return _hit(
        RULE_DELEGATECALL,
        pf, c, fn, line, confidence,
        notes=f"delegatecall in a {visibility} function; "
              f"guards found: {enforced or 'none'}. Confirm the callee is trusted and the "
              "storage layout cannot be corrupted.",
        tags=["delegatecall", "upgradeability"],
    )


def _rule_tx_origin(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body or not TX_ORIGIN_RE.search(fn.body):
        return None
    line = _first_line(fn, TX_ORIGIN_RE)
    if line is None:
        return None
    return _hit(
        RULE_TX_ORIGIN, pf, c, fn, line, "medium",
        notes="tx.origin is phishing-sensitive when used for authorization.",
        tags=["access-control"],
    )


def _rule_selfdestruct(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body or not SELFDESTRUCT_RE.search(fn.body):
        return None
    line = _first_line(fn, SELFDESTRUCT_RE)
    if line is None:
        return None
    return _hit(
        RULE_SELFDESTRUCT, pf, c, fn, line, "low",
        notes="selfdestruct changes code presence; confirm authorization and impact.",
        tags=["lifecycle"],
    )


def _rule_unchecked_send(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body:
        return None
    for offset, text in enumerate(fn.body.split("\n")):
        if not TRANSFER_RE.search(text):
            continue
        assigned = re.search(r"=\s*[^;]*\.(send|transfer)\s*\(", text)
        if text.strip().startswith(("require", "assert", "if")) or assigned:
            continue
        return _hit(
            RULE_UNCHECKED_SEND, pf, c, fn, fn.line_start + offset, "medium",
            notes="Return value of send/transfer is ignored on this line.",
            tags=["external-call", "dos"],
        )
    return None


def _rule_initialize_unprotected(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if fn.name not in {"initialize", "init", "__init"}:
        return None
    guards = [m for m in fn.modifiers if INITIALIZE_RE.search(m)]
    if guards:
        return None
    if INIT_GUARD_RE.search(fn.body or ""):
        return None
    return _hit(
        RULE_UNPROTECTED_INITIALIZER, pf, c, fn, fn.line_start, "high",
        notes="Initializer has no initializer/reinitializer or ownership guard. "
              "Confirm whether the contract is a proxy implementation and whether "
              "the function is reachable after deployment.",
        tags=["initialization", "access-control"],
    )


def _rule_uups_upgrade_auth(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not UPGRADE_AUTH_RE.search(fn.body or ""):
        return None
    guards = ACCESS_MODIFIER_RE.search(fn.body or "")
    if guards:
        return None
    return _hit(
        RULE_UPGRADE_AUTH, pf, c, fn, fn.line_start, "medium",
        notes="_authorizeUpgrade restricts who may upgrade; verify an explicit "
              "authorization check exists in the body or a modifier.",
        tags=["upgradeability", "access-control"],
    )


def _rule_erc20_fee_on_transfer(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body or "transferFrom" not in fn.body:
        return None
    # Measuring either the received balance or a balance delta removes the risk.
    if BALANCE_OF_RE.search(fn.body) and re.search(r"(before|after|delta|received|actual)", fn.body, re.I):
        return None
    if re.search(r"\breceived\b|\bdelta\b", fn.body, re.I):
        return None
    line = _first_line(fn, re.compile(r"transferFrom"))
    if line is None:
        return None
    return _hit(
        RULE_FEE_ON_TRANSFER, pf, c, fn, line, "low",
        notes="ERC20 amounts are trusted without measuring the received balance; "
              "fee-on-transfer or rebasing tokens would break accounting.",
        tags=["token-compat", "accounting"],
    )


def _rule_oracle_staleness(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body or not LATEST_ROUND_RE.search(fn.body):
        return None
    if UPDATED_AT_RE.search(fn.body):
        return None
    line = _first_line(fn, LATEST_ROUND_RE)
    if line is None:
        return None
    return _hit(
        RULE_ORACLE_STALENESS, pf, c, fn, line, "low",
        notes="Chainlink round data is read without validating updatedAt/answeredInRound.",
        tags=["oracle"],
    )


def _rule_signature_replay(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body or not ECRECOVER_RE.search(fn.body):
        return None
    if NONCE_RE.search(fn.body) and CHAINID_RE.search(fn.body):
        return None
    line = _first_line(fn, ECRECOVER_RE)
    if line is None:
        return None
    return _hit(
        RULE_SIGNATURE_REPLAY, pf, c, fn, line, "low",
        notes="ecrecover without an obvious nonce and chain/domain separation; "
              "replay protection must be verified in the caller and signed payload.",
        tags=["signature"],
    )


def _rule_precision_loss(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body:
        return None
    line = _first_line(fn, DIV_BEFORE_MUL_RE)
    if line is None:
        return None
    return _hit(
        RULE_PRECISION_LOSS, pf, c, fn, line, "low",
        notes="Division before multiplication truncates; quantify the error before "
              "claiming an accounting impact.",
        tags=["arithmetic"],
    )


def _rule_reentrancy_candidate(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    """Flag a write-after-call ordering in an unguarded external entry point.

    Requires an actual state write *after* the low-level call, which is the
    ordering that can be exploited. A function that only calls out, or that
    writes before calling, is not flagged.
    """
    if not fn.body or not fn.is_external_entry or not LOW_CALL_RE.search(fn.body):
        return None
    if any("nonReentrant" in m for m in fn.modifiers):
        return None
    if re.search(r"ReentrancyGuard", c.body):
        return None
    call_line = _first_line(fn, LOW_CALL_RE)
    if call_line is None:
        return None
    write_line = None
    for offset, text in enumerate(fn.body.split("\n")):
        absolute = fn.line_start + offset
        if absolute < call_line:
            continue
        if STATE_WRITE_RE.match(text) and not re.search(r"^\s*(return|emit|require|revert)\b", text):
            write_line = absolute
            break
    if write_line is None:
        return None
    return _hit(
        RULE_REENTRANCY, pf, c, fn, write_line, "low",
        notes="State is written after a low-level call without a visible reentrancy "
              "guard; confirm the callee cannot re-enter before state settles.",
        tags=["reentrancy"],
    )


def _rule_missing_slippage(pf: ParsedFile, c: ContractDef, fn: FunctionDef):
    if not fn.body or "swap" not in fn.name.lower():
        return None
    if SLIPPAGE_RE.search(fn.body):
        return None
    return _hit(
        RULE_SLIPPAGE, pf, c, fn, fn.line_start, "low",
        notes="Swap path without an explicit slippage bound parameter.",
        tags=["defi"],
    )


RULE_UNCHECKED_CALL = Rule(
    id="SOL-001",
    title="Low-level call result not checked or captured",
    technical_class="unchecked-external-call",
    severity_hint="MEDIUM",
    max_confidence="medium",
    rationale="Ignoring the success flag of call/send can let execution continue after a "
              "failed transfer or external interaction.",
    remediation="Capture and require the boolean result, or revert explicitly on failure.",
    evaluate=_rule_unchecked_low_level_call,
)
RULE_ARBITRARY_CALL = Rule(
    id="SOL-002",
    title="Low-level call with inline-encoded payload",
    technical_class="arbitrary-call",
    severity_hint="LOW",
    max_confidence="low",
    rationale="Inline-encoded low-level calls are where target control and calldata "
              "injection typically appear.",
    remediation="Restrict callee addresses to an allowlist and validate calldata.",
    evaluate=_rule_arbitrary_call_target,
)
RULE_DELEGATECALL = Rule(
    id="SOL-003",
    title="delegatecall present in executable code",
    technical_class="delegatecall",
    severity_hint="MEDIUM",
    max_confidence="medium",
    rationale="delegatecall executes foreign code in this contract's storage context.",
    remediation="Use a trusted, immutable implementation and enforce storage-layout "
                "compatibility.",
    evaluate=_rule_delegatecall_exposed,
)
RULE_TX_ORIGIN = Rule(
    id="SOL-004",
    title="tx.origin used",
    technical_class="tx-origin-authorization",
    severity_hint="MEDIUM",
    max_confidence="medium",
    rationale="tx.origin-based authorization is bypassable through phishing contracts.",
    remediation="Authorize on msg.sender or an access-control role.",
    evaluate=_rule_tx_origin,
)
RULE_SELFDESTRUCT = Rule(
    id="SOL-005",
    title="selfdestruct present",
    technical_class="selfdestruct",
    severity_hint="LOW",
    max_confidence="low",
    rationale="Destructing code changes trust assumptions for dependants.",
    remediation="Remove selfdestruct or gate it behind a timelocked admin action.",
    evaluate=_rule_selfdestruct,
)
RULE_UNCHECKED_SEND = Rule(
    id="SOL-006",
    title="send/transfer return value ignored",
    technical_class="unchecked-send",
    severity_hint="MEDIUM",
    max_confidence="medium",
    rationale="A failed native transfer that is not checked can leave accounting "
              "inconsistent with actual balances.",
    remediation="Check the returned boolean and revert on failure.",
    evaluate=_rule_unchecked_send,
)
RULE_UNPROTECTED_INITIALIZER = Rule(
    id="SOL-007",
    title="Initializer without initialization guard",
    technical_class="unprotected-initializer",
    severity_hint="HIGH",
    max_confidence="medium",
    rationale="An unguarded initializer on a proxy implementation can be front-run to "
              "seize ownership or roles.",
    remediation="Apply the initializer modifier (and disable initializers in the "
                "constructor) plus explicit authorization where appropriate.",
    evaluate=_rule_initialize_unprotected,
)
RULE_UPGRADE_AUTH = Rule(
    id="SOL-008",
    title="_authorizeUpgrade without visible authorization",
    technical_class="upgrade-authorization",
    severity_hint="HIGH",
    max_confidence="medium",
    rationale="Whoever passes _authorizeUpgrade can replace contract logic.",
    remediation="Enforce onlyOwner/onlyRole or equivalent.",
    evaluate=_rule_uups_upgrade_auth,
)
RULE_FEE_ON_TRANSFER = Rule(
    id="SOL-009",
    title="ERC20 accounting without received-balance measurement",
    technical_class="token-compatibility",
    severity_hint="MEDIUM",
    max_confidence="low",
    rationale="Assuming transferFrom delivers the requested amount breaks for "
              "fee-on-transfer or rebasing tokens.",
    remediation="Measure the balance delta and use it as the credited amount.",
    evaluate=_rule_erc20_fee_on_transfer,
)
RULE_ORACLE_STALENESS = Rule(
    id="SOL-010",
    title="Oracle round data read without freshness validation",
    technical_class="oracle-staleness",
    severity_hint="MEDIUM",
    max_confidence="low",
    rationale="Stale or invalid oracle rounds can price state changes incorrectly.",
    remediation="Validate updatedAt and answeredInRound against a heartbeat bound.",
    evaluate=_rule_oracle_staleness,
)
RULE_SIGNATURE_REPLAY = Rule(
    id="SOL-011",
    title="ecrecover without obvious nonce and domain separation",
    technical_class="signature-replay",
    severity_hint="MEDIUM",
    max_confidence="low",
    rationale="Signatures without nonce or chain/domain binding can be replayed.",
    remediation="Include a per-signer nonce and EIP-712 domain separator.",
    evaluate=_rule_signature_replay,
)
RULE_PRECISION_LOSS = Rule(
    id="SOL-012",
    title="Division before multiplication",
    technical_class="precision-loss",
    severity_hint="LOW",
    max_confidence="low",
    rationale="Integer truncation before scaling can understate or overstate amounts.",
    remediation="Multiply before dividing and round in the protocol's favour.",
    evaluate=_rule_precision_loss,
)
RULE_REENTRANCY = Rule(
    id="SOL-013",
    title="Externally reachable low-level call without visible reentrancy guard",
    technical_class="reentrancy",
    severity_hint="MEDIUM",
    max_confidence="low",
    rationale="External calls into untrusted code can re-enter before state settles.",
    remediation="Apply checks-effects-interactions and a reentrancy guard.",
    evaluate=_rule_reentrancy_candidate,
)
RULE_SLIPPAGE = Rule(
    id="SOL-014",
    title="Swap without explicit slippage bound",
    technical_class="missing-slippage",
    severity_hint="LOW",
    max_confidence="low",
    rationale="Unbounded swaps are sandwich-attackable.",
    remediation="Accept and enforce a minimum-output parameter.",
    evaluate=_rule_missing_slippage,
)

RULES: tuple[Rule, ...] = (
    RULE_UNCHECKED_CALL,
    RULE_ARBITRARY_CALL,
    RULE_DELEGATECALL,
    RULE_TX_ORIGIN,
    RULE_SELFDESTRUCT,
    RULE_UNCHECKED_SEND,
    RULE_UNPROTECTED_INITIALIZER,
    RULE_UPGRADE_AUTH,
    RULE_FEE_ON_TRANSFER,
    RULE_ORACLE_STALENESS,
    RULE_SIGNATURE_REPLAY,
    RULE_PRECISION_LOSS,
    RULE_REENTRANCY,
    RULE_SLIPPAGE,
)

RULES_BY_ID = {rule.id: rule for rule in RULES}


def _skip_test_source(rel_path: str) -> bool:
    """Test/mock/fixture files are not protocol code and must not yield bounty hits.

    ``SAMARITAN_ANALYZE_TESTS=1`` disables this for audits that target test harnesses.
    """
    if os.environ.get("SAMARITAN_ANALYZE_TESTS", "").strip() == "1":
        return False
    path = rel_path.replace("\\", "/").lower()
    parts = path.split("/")
    if any(part in {"test", "tests", "mock", "mocks", "fixture", "fixtures", "echidna", "halmos"} for part in parts):
        return True
    stem = parts[-1]
    return bool(re.search(r"(mock|harness|echidna|invariant)[^/]*\.sol$", stem))


def run_rules(files: Iterable[ParsedFile], ignore_interfaces: bool = True) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for pf in files:
        if _skip_test_source(getattr(pf, "rel_path", "") or ""):
            continue
        for contract in pf.contracts:
            if ignore_interfaces and (contract.is_interface or contract.is_library):
                continue
            for fn in contract.functions:
                for rule in RULES:
                    hit = rule.evaluate(pf, contract, fn)
                    if hit is not None:
                        hits.append(hit)
    return hits


def external_to_rule_hit(hit: Any, corroborated: bool = False) -> RuleHit:
    """Adapt an external (Slither) finding to the in-tree :class:`RuleHit` shape.

    Downstream stages - the specialist agents, the reviewer, ``_persist_candidates`` and
    the finding lifecycle - all speak ``RuleHit``. Converting here keeps a single
    internal contract instead of teaching every consumer about a second source.

    The synthesised :class:`Rule` carries the tool's own detector id and text so a
    reader can always tell where a claim came from. It is never dressed up as one of
    SAMARITAN's own rules.
    """
    tool = getattr(hit, "tool", "slither") or "slither"
    reference = getattr(hit, "reference", "") or ""
    rule = Rule(
        id=f"{tool}:{hit.detector}",
        title=hit.detector.replace("-", " ").capitalize(),
        technical_class=hit.technical_class,
        severity_hint=hit.severity_hint or "LOW",
        max_confidence=hit.confidence or "MEDIUM",
        rationale=hit.description or f"{tool} detector {hit.detector!r} fired.",
        remediation="Review the flagged location and confirm the consequence locally.",
        evaluate=lambda *a, **k: None,  # analysis already ran; this is a result, not a rule
    )
    notes = f"{tool} detector {hit.detector!r} (impact={hit.impact}, confidence={hit.confidence})."
    if reference:
        notes += f" Reference: {reference}"
    if corroborated:
        notes += " Independently corroborated by a SAMARITAN source rule at the same site."
    return RuleHit(
        rule=rule,
        file=hit.file,
        contract=hit.contract or "",
        function=hit.function or "",
        line_start=int(hit.line_start or 0),
        line_end=int(hit.line_end or hit.line_start or 0),
        evidence_line=int(hit.line_start or 0),
        snippet=hit.snippet or "",
        confidence=(hit.confidence or "MEDIUM").upper(),
        notes=notes,
        tags=["external", tool, hit.detector],
    )
