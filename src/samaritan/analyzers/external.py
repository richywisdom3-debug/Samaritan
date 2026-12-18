"""Bridge SAMARITAN to the real Solidity toolchain (Slither / solc).

The in-tree regex rules in :mod:`samaritan.analyzers.rules` are cheap and always
available, but they only match surface syntax. Slither compiles the source and reasons
about the AST, data-flow and storage layout, which catches whole classes the regexes
cannot see (``controlled-delegatecall``, ``divide-before-multiply``, ``uninitialized-state``,
``reentrancy-eth``, ...).

This module is deliberately conservative about *truth*:

* If the toolchain is missing, the result is ``UNAVAILABLE`` -- never a silent pass.
* If the compiler fails, the result is ``FAILED`` with the compiler's own stderr.
* Hints are mapped onto the existing ``technical_class`` vocabulary so downstream
  agents, the finding lifecycle and the evidence gate are untouched.

Nothing here confirms a vulnerability. A Slither hit is still a *candidate*; the
finding lifecycle continues to demand a demonstrated local PoC before CONFIRMED.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..observability import get_logger
from ..utils import single_line
from ..verification.runner import tool_search_dirs

log = get_logger("analyzers.external")

# Result of an external analysis run.
COMPLETE = "COMPLETE"
UNAVAILABLE = "UNAVAILABLE"
FAILED = "FAILED"
TIMEOUT = "TIMEOUT"

# Slither's `impact`/`confidence` are its own vocabulary; keep the strings but do not
# re-rank them into our severities. Severity is a policy question answered later.
_IMPACT_ORDER = {"High": 3, "Medium": 2, "Low": 1, "Informational": 0, "Optimization": 0}

# Map Slither detector ids onto SAMARITAN technical classes. Detectors not listed here
# keep the id itself as the class so nothing is silently dropped or mislabelled as
# something it is not.
DETECTOR_CLASS: dict[str, str] = {
    "controlled-delegatecall": "delegatecall",
    "controlled-delegatecall-array": "delegatecall",
    "unchecked-lowlevel": "unchecked-external-call",
    "unchecked-lowlevel-call": "unchecked-external-call",
    "unchecked-send": "unchecked-send",
    "unchecked-transfer": "token-compatibility",
    "tx-origin": "tx-origin-authorization",
    "suicidal": "selfdestruct",
    "arbitrary-send-erc20": "arbitrary-call",
    "arbitrary-send-eth": "arbitrary-call",
    "arbitrary-send": "arbitrary-call",
    "divide-before-multiply": "precision-loss",
    "reentrancy-eth": "reentrancy",
    "reentrancy-no-eth": "reentrancy",
    "reentrancy-benign": "reentrancy",
    "reentrancy-events": "reentrancy",
    "reentrancy-unlimited-gas": "reentrancy",
    "uninitialized-state": "unprotected-initializer",
    "uninitialized-storage": "unprotected-initializer",
    "uninitialized-local": "unprotected-initializer",
    "missing-zero-check": "input-validation",
    "constable-states": "code-quality",
    "immutable-states": "code-quality",
    "low-level-calls": "informational",
    "delegatecall-loop": "delegatecall",
    "delegatecall-return-ignored": "delegatecall",
    "encode-packed-collision": "signature-replay",
    "weak-prng": "bad-randomness",
    "timestamp": "bad-randomness",
    "locked-ether": "denial-of-service",
    "calls-loop": "denial-of-service",
    "msg-value-loop": "denial-of-service",
    "shadowing-state": "code-quality",
    "unused-return": "unchecked-external-call",
    "unchecked-return": "unchecked-external-call",
    "incorrect-equality": "logic",
    "tautology": "logic",
    "boolean-equal": "logic",
    "events-access": "observability",
    "events-maths": "observability",
}

# Detectors that are style/quality noise for a bounty report. They are still recorded
# (so nothing is hidden) but marked low-confidence so the reviewer can drop them.
_NOISE_PREFIXES = ("naming-", "pragma", "solc-version", "assembly", "dead-code")
# Compiler hints and gas nudges: recorded but never promoted as a candidate. They are
# not vulnerabilities, and treating them as such drowns the real signal.
_NOISE_DETECTORS = {
    "solc-version", "pragma", "naming-convention", "assembly", "dead-code",
    "unused-state", "constable-states", "immutable-states", "external-function",
    "cache-array-length", "costly-loop", "too-many-digits", "var-read-using-this",
    "low-level-calls", "cyclomatic-complexity", "redundant-statements",
    "missing-inheritance", "unimplemented-functions", "incorrect-using-for",
    "unindexed-event-address", "unused-return", "function-init-state",
    "deprecated-standards", "erc20-indexed",
    # Low-signal reentrancy variants: they fire on any external call or state write
    # around a call, including the safe checks-effects-interactions pattern (they
    # flagged 9 "findings" on Uniswap v2-core, which is known-safe, and buried every
    # other class). ``reentrancy-eth`` is the one that describes a real drain and
    # stays. These are recorded but never presented as bounty candidates.
    "reentrancy-no-eth", "reentrancy-benign", "reentrancy-events",
}
# Third-party / mock / fixture paths. A detector hit inside a repository's test
# contract is not a vulnerability of the protocol and must never become a bounty
# candidate. ``SAMARITAN_SLITHER_INCLUDE_TESTS=1`` disables the filter for audits
# that legitimately cover test harnesses.
_TEST_PATH_RE = re.compile(
    r"(^|/)(?:test|tests|mock|mocks|fixture|fixtures|script|scripts|echidna|halmos)/|"
    r"(?:^|/)(?:[^/]*(?:Mock|Mocks|Harness|Echidna|Invariant)\.sol)$",
    re.IGNORECASE,
)

# The curated high-signal set handed to ``slither --detect``. Each entry is a detector
# name that exists in the installed Slither release (verified against
# ``slither --list-detectors-json`` on 0.11.6; a name that does not exist makes
# ``--detect`` abort the whole run with "X is not a detector"). They map to
# bounty-relevant failure modes (fund loss, access control, arbitrary call, reentrancy,
# signature replay, unsafe arithmetic). Everything else - naming, optimisations,
# informational notes - is simply not run, and the coverage line says so.
SLITHER_DETECTORS: tuple[str, ...] = (
    "controlled-delegatecall",
    "delegatecall-loop",
    "unchecked-lowlevel",
    "unchecked-send",
    "unchecked-transfer",
    "unused-return",
    "tx-origin",
    "suicidal",
    "arbitrary-send-eth",
    "arbitrary-send-erc20",
    "divide-before-multiply",
    "reentrancy-eth",
    "reentrancy-unlimited-gas",
    "uninitialized-state",
    "uninitialized-storage",
    "uninitialized-local",
    "missing-zero-check",
    "encode-packed-collision",
    "weak-prng",
    "timestamp",
    "locked-ether",
    "calls-loop",
    "msg-value-loop",
    "incorrect-equality",
    "tautology",
    "boolean-equal",
    "tautological-compare",
    "incorrect-exp",
    "incorrect-shift",
    "incorrect-return",
    "arbitrary-send-erc20-permit",
    "controlled-array-length",
    "array-by-reference",
    "write-after-write",
    "reentrancy-balance",
    "return-leave",
    "storage-array",
    "abiencoderv2-array",
    "public-mappings-nested",
    "name-reused",
    "multiple-constructors",
    "shadowing-state",
    "protected-vars",
    "rtlo",
    "unprotected-upgrade",)
# Names that were in an earlier list but do not exist in Slither 0.11.6: requesting
# them makes Slither exit with "Error: <name> is not a detector" and the entire scan
# is recorded as FAILED, i.e. a single typo turned the whole external analyzer into
# a guaranteed failure. Kept here so the regression test can assert they never come
# back. (DETECTOR_CLASS still maps them because older Slither releases used them.)
NON_EXISTENT_DETECTORS: tuple[str, ...] = (
    "unchecked-return",
    "arbitrary-send",
    "unchecked-lowlevel-call",
    "controlled-delegatecall-array",
    "delegatecall-return-ignored",
)

# Severity hint for the finding record, derived from Slither impact only. This is a
# technical hint, never a policy severity - impact mapping remains a separate step.
_IMPACT_HINT = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW"}


@dataclass
class ExternalHit:
    """One Slither detector finding, normalised to SAMARITAN's evidence shape."""

    detector: str
    technical_class: str
    impact: str
    confidence: str
    description: str
    file: str
    line_start: int
    line_end: int
    function: str
    contract: str
    snippet: str
    severity_hint: str
    reference: str = ""
    elements: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)

    @property
    def is_noise(self) -> bool:
        if os.environ.get("SAMARITAN_SLITHER_INCLUDE_TESTS", "").strip() == "1":
            in_tests = False
        else:
            in_tests = bool(_TEST_PATH_RE.search(str(self.file).replace("\\", "/")))
        return (
            in_tests
            or _is_dependency_path(self.file)
            or self.detector in _NOISE_DETECTORS
            or any(self.detector.startswith(p) for p in _NOISE_PREFIXES)
            or self.impact in ("Optimization", "Informational")
        )


def _is_dependency_path(file: str) -> bool:
    """True for vendored / third-party library paths (node_modules, lib, vendor...)."""
    parts = str(file).replace("\\", "/").lower().split("/")
    return any(p in {"node_modules", "lib", "vendor", "third_party", "third-party", "dependencies"} for p in parts)


def is_test_path(file: str) -> bool:
    """True when ``file`` (relative, any separator) is a test/mock/fixture source."""
    return bool(_TEST_PATH_RE.search(str(file).replace("\\", "/")))


@dataclass
class ExternalResult:
    status: str
    hits: list[ExternalHit] = field(default_factory=list)
    detail: str = ""
    duration_ms: int = 0
    tool: str = "slither"
    version: str = ""
    command: list[str] = field(default_factory=list)
    raw_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "tool": self.tool,
            "version": self.version,
            "detail": self.detail,
            "duration_ms": self.duration_ms,
            "hit_count": len(self.hits),
            "command": list(self.command),
            "raw_path": self.raw_path,
            "hits": [h.to_dict() for h in self.hits],
        }


# ------------------------------------------------------------------ tool discovery
def _which(name: str) -> str:
    """Locate a tool, preferring the interpreter's own Scripts/bin directory.

    Slither is usually installed into the same virtualenv as SAMARITAN, which is not
    necessarily on PATH when the GUI or a service launches us.
    """
    import sys

    exe = f"{name}.exe" if os.name == "nt" else name
    candidate = Path(sys.executable).parent / exe
    if candidate.exists():
        return str(candidate)
    found = shutil.which(name)
    return found or ""


def toolchain_status() -> dict[str, Any]:
    """Report what is actually available. Never claims a tool that is absent."""
    solc = _which("solc")
    slither = _which("slither")
    version = ""
    if slither:
        try:
            proc = subprocess.run(  # noqa: S603 - local toolchain version probe
                [slither, "--version"], capture_output=True, text=True, timeout=60
            )
            version = single_line((proc.stdout or proc.stderr or "").strip())
        except (OSError, subprocess.SubprocessError):
            version = ""
    solc_version = ""
    if solc:
        try:
            proc = subprocess.run(  # noqa: S603 - local toolchain version probe
                [solc, "--version"], capture_output=True, text=True, timeout=30
            )
            solc_version = single_line((proc.stdout or "").strip().splitlines()[-1] if proc.stdout else "")
        except (OSError, subprocess.SubprocessError):
            solc_version = ""
    return {
        "slither": {"present": bool(slither), "path": slither, "version": version},
        "solc": {"present": bool(solc), "path": solc, "version": solc_version},
        "ready": bool(slither and solc),
    }


# ------------------------------------------------------------------------ mapping
def _element_line_range(element: dict[str, Any]) -> tuple[int, int, str]:
    mapping = element.get("source_mapping") or {}
    lines = mapping.get("lines") or []
    if lines:
        return int(lines[0]), int(lines[-1]), mapping.get("filename_relative") or mapping.get(
            "filename_short", ""
        )
    return 0, 0, mapping.get("filename_relative") or mapping.get("filename_short", "")


def _primary_element(elements: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Pick the element that best localises the finding.

    Slither lists the most specific element first (a node/expression), falling back to
    the enclosing function. Preferring the first *function* element gives a stable
    file/line/function triple even when the first element is an expression node.
    """
    items = list(elements)
    for element in items:
        if element.get("type") in ("function", "modifier"):
            return element
    return items[0] if items else {}


def _source_snippet(root: Path, rel: str, start: int, end: int, limit: int = 12) -> str:
    path = (root / rel).resolve()
    try:
        if not str(path).startswith(str(root.resolve())):
            return ""
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not start:
        return ""
    chunk = lines[max(0, start - 1) : min(len(lines), max(start, end) + limit)]
    return "\n".join(chunk).strip()


def normalise(payload: dict[str, Any], root: Path) -> list[ExternalHit]:
    """Convert Slither's JSON into :class:`ExternalHit` records.

    Slither's schema varies across versions, so every field is read defensively and a
    malformed detector entry is skipped rather than aborting the whole run.
    """
    results = (payload or {}).get("results") or {}
    detectors = results.get("detectors") or []
    hits: list[ExternalHit] = []
    for item in detectors:
        if not isinstance(item, dict):
            continue
        detector = str(item.get("check") or "").strip()
        if not detector:
            continue
        elements = [e for e in (item.get("elements") or []) if isinstance(e, dict)]
        primary = _primary_element(elements)
        start, end, rel = _element_line_range(primary)
        specific = primary.get("type_specific_fields") or {}
        parent = (specific.get("parent") or {}).get("name") or ""
        function_name = primary.get("name") or ""
        # For a node/expression element the useful function name lives on a nested
        # function element; fall back to the contract name so the field is never empty.
        if primary.get("type") not in ("function", "modifier"):
            for element in elements:
                if element.get("type") in ("function", "modifier"):
                    function_name = element.get("name") or function_name
                    parent = parent or (element.get("type_specific_fields") or {}).get(
                        "parent", {}
                    ).get("name", "")
                    break
        impact = str(item.get("impact") or "Informational")
        hits.append(
            ExternalHit(
                detector=detector,
                technical_class=DETECTOR_CLASS.get(detector, detector),
                impact=impact,
                confidence=str(item.get("confidence") or ""),
                description=single_line(str(item.get("description") or "")),
                file=rel or "",
                line_start=start,
                line_end=end,
                function=function_name,
                contract=parent,
                snippet=_source_snippet(root, rel, start, end) if rel else "",
                severity_hint=_IMPACT_HINT.get(impact, ""),
                reference=str(item.get("first_markdown_element") or ""),
                elements=[
                    {"type": e.get("type"), "name": e.get("name"),
                     "lines": (e.get("source_mapping") or {}).get("lines") or []}
                    for e in elements[:5]
                ],
            )
        )
    # Strongest first so a truncated report keeps the important findings.
    hits.sort(key=lambda h: (_IMPACT_ORDER.get(h.impact, 0), h.detector), reverse=True)
    return hits


# ------------------------------------------------------------------------- running
# ``pragma solidity`` specifiers, e.g. ``^0.4.22``, ``>=0.6.0 <0.9.0``, ``0.8.24``.
_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _solc_artifacts_dir() -> Path:
    override = os.environ.get("SOLC_SELECT_DIR")
    if override:
        return Path(override) / "artifacts"
    return Path.home() / ".solc-select" / "artifacts"


def installed_solcs() -> list[tuple[tuple[int, int, int], Path]]:
    """Every solc solc-select has downloaded, newest first."""
    found: list[tuple[tuple[int, int, int], Path]] = []
    base = _solc_artifacts_dir()
    if not base.is_dir():
        return found
    for entry in base.iterdir():
        binary = entry / entry.name
        if not binary.exists():
            # Windows artifact is sometimes ``solc-<ver>.exe``
            alt = list(entry.glob("solc*"))
            if not alt:
                continue
            binary = alt[0]
        match = _VERSION_RE.search(entry.name)
        if match:
            parts = tuple(int(x) for x in match.groups())
            found.append(((parts[0], parts[1], parts[2]), binary))
    found.sort(key=lambda pair: pair[0], reverse=True)
    return found


def _satisfies(version: tuple[int, int, int], spec: str) -> bool:
    """Minimal but honest ``pragma solidity`` matcher.

    Handles ``^``, ``~``, ``>=``, ``>``, ``<=``, ``<``, ``=`` and bare versions, which
    is everything the corpus uses. An unparseable specifier returns False so the caller
    falls back to the default compiler rather than guessing.
    """
    for clause in re.split(r"\s*\|\|\s*", spec.strip()):
        parts = [p for p in re.split(r"\s+", clause.strip()) if p]
        ok = True
        parsed = False
        for part in parts:
            match = _VERSION_RE.search(part)
            if not match:
                # An unparseable clause must fail closed: accepting it would let any
                # compiler claim to satisfy a specifier nobody understood.
                ok = False
                break
            parsed = True
            want = tuple(int(x) for x in match.groups())
            if part.startswith("^"):
                # Solidity caret semantics: ^0.4.22 means >=0.4.22 <0.5.0. A pre-1.0
                # caret locks the minor version, so only the major comparison is wrong
                # -- it let 0.9.0 claim to satisfy ^0.4.22.
                ceiling = (want[0], want[1] + 1, 0) if want[0] == 0 else (want[0] + 1, 0, 0)
                ok = ok and want <= version < ceiling
            elif part.startswith("~"):
                ok = ok and version >= want and version[:2] == want[:2]
            elif part.startswith(">="):
                ok = ok and version >= want
            elif part.startswith("<="):
                ok = ok and version <= want
            elif part.startswith(">"):
                ok = ok and version > want
            elif part.startswith("<"):
                ok = ok and version < want
            else:
                ok = ok and version == want
        if ok and parsed:
            return True
    return False


def _solidity_sources(root: Path) -> list[Path]:
    """Real .sol files under root, pruning dependency and build-output directories.

    Hardhat writes ``artifacts/<Contract>.sol/<Contract>.json`` directories, solc
    JSON, node_modules, lib, out and cache, so a bare ``rglob("*.sol")`` both
    re-reads generated copies and tries to open directories as files.
    """
    from ..blockchain.solidity import BUILD_OUTPUT_DIRS

    found: list[Path] = []
    if not root.is_dir():
        return found
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in BUILD_OUTPUT_DIRS and not d.startswith(".")
        )
        for name in sorted(filenames):
            if name.endswith(".sol"):
                found.append(Path(dirpath) / name)
    return found


def select_solc(root: Path) -> tuple[Path | None, str]:
    """Pick the installed compiler that satisfies the sources' pragmas.

    Returns ``(binary, rationale)``. ``(None, ...)`` means no installed version matches
    and the caller should report that rather than letting the compiler fail opaquely -
    a version mismatch would otherwise look identical to "no findings".
    """
    pragmas: list[str] = []
    sources = _solidity_sources(root)
    include_tests = os.environ.get("SAMARITAN_SLITHER_INCLUDE_TESTS", "").strip() == "1"
    for path in sources:
        if not include_tests and is_test_path(str(path.relative_to(root))):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        pragmas.extend(_PRAGMA_RE.findall(text))
    available = installed_solcs()
    if not available:
        return None, "no solc versions installed via solc-select"
    if not pragmas:
        return available[0][1], f"no pragma found; using newest solc {available[0][0]}"
    for version, binary in available:
        if all(_satisfies(version, spec) for spec in pragmas):
            return binary, f"solc {'.'.join(map(str, version))} satisfies all pragmas"
    # No single version covers every file (mixed-version repo). Prefer the newest that
    # satisfies the majority and say so plainly instead of silently failing.
    best: tuple[int, Path, tuple[int, int, int]] | None = None
    for version, binary in available:
        score = sum(1 for spec in pragmas if _satisfies(version, spec))
        if best is None or score > best[0]:
            best = (score, binary, version)
    if best and best[0]:
        return best[1], (
            f"mixed pragmas; solc {'.'.join(map(str, best[2]))} satisfies "
            f"{best[0]}/{len(pragmas)} specifiers"
        )
    return None, (
        "no installed solc satisfies the pragmas "
        f"({', '.join(sorted(set(pragmas))[:4])}). Install one with "
        "`solc-select install <version>`."
    )


def _pragma_coverage(root: Path) -> tuple[int, int, list[str]]:
    """(satisfied, total, unsatisfied) pragma specifiers for the newest installed solc.

    ``select_solc`` already reports "satisfies N/M"; this helper exists so the scan
    detail can name the files whose pragma the compiler cannot satisfy (for example
    ``SSVToken.sol`` pinned to 0.8.4 when only 0.8.24 is installed). Those files are
    not skipped; a compile failure for them is reported as partial coverage with the
    file named, never as "no findings".
    """
    available = installed_solcs()
    if not available:
        return 0, 0, []
    # Same choice select_solc() makes (the version whose coverage is the best
    # available), so the detail does not quote a different compiler than the one
    # actually run.
    source_files = _solidity_sources(root)
    include_tests = os.environ.get("SAMARITAN_SLITHER_INCLUDE_TESTS", "").strip() == "1"
    specs: list[tuple[Path, str]] = []
    for path in source_files:
        if not include_tests and is_test_path(str(path.relative_to(root))):
            continue
        for spec in _PRAGMA_RE.findall(_read_text_quiet(path)):
            specs.append((path, spec))
    if not specs:
        return 0, 0, []
    scored = [
        (sum(1 for _, spec in specs if _satisfies(version, spec)), version)
        for version, _ in available
    ]
    best_version = max(scored, key=lambda item: item[0])[1]
    bad = sorted({
        str(p.relative_to(root)) for p, spec in specs if not _satisfies(best_version, spec)
    })
    ok = sum(1 for _, spec in specs if _satisfies(best_version, spec))
    return ok, len(specs), bad


def _discover_targets(root: Path, target: str | None) -> list[str]:
    """Enumerate Solidity entry files to hand to Slither explicitly.

    Files that are imported by another file are skipped so the same contract is not
    compiled (and reported) twice; if every file appears to be imported the full list
    is used so nothing is dropped.
    """
    if target:
        return [target]
    sol = sorted(_solidity_sources(root))
    if not sol:
        return []
    imported: set[Path] = set()
    for path in sol:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped.startswith(("import ", "pragma")):
                continue
            if not stripped.startswith("import "):
                continue
            quoted = stripped.split("\"")[-2] if '"' in stripped else (
                stripped.split("'")[-2] if "'" in stripped else ""
            )
            if not quoted:
                continue
            candidate = (path.parent / quoted).resolve()
            if candidate.exists():
                imported.add(candidate)
    entries = [p for p in sol if p.resolve() not in imported] or sol
    if os.environ.get("SAMARITAN_SLITHER_INCLUDE_TESTS", "").strip() != "1":
        # Test contracts, mocks and fixtures are not part of the protocol under
        # audit. Leaving them to the scanner spends Slither's per-file budget on
        # them and produced "findings" in OperatorEarningsReentrancy.sol mocks.
        entries = [p for p in entries if not is_test_path(str(p.relative_to(root)))]
    rel = [str(p.relative_to(root)) for p in entries]
    # The whole entry-point set is passed: no fixed cap which would silently leave
    # files unscanned. If the list is too long for one argv, it is split into batches
    # by the caller - truncating coverage is never acceptable, and a huge repo is
    # exactly where a hidden file could hold the bug.
    return rel


def _failure_reason(raw: str, limit: int = 300) -> str:
    """Extract the *cause* from a Slither/compiler failure dump.

    Slither prints a full Python traceback on internal errors. The last line is the
    actual exception and is what an operator needs; the stack frames are noise that
    previously pushed the real cause out of the recorded message.
    """
    text = (raw or "").strip()
    if not text:
        return "slither produced no output"
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]

    # solc diagnostics put the useful sentence on an ``Error:`` line, followed by a
    # source excerpt and a caret. Taking the last line captured the caret instead.
    for line in lines:
        marker = line.find("Error:")
        if marker != -1:
            return single_line(line[marker:])[:limit]

    # Slither internal failures are Python tracebacks. The final exception line is the
    # cause; stack frames and the unterminated source echo above it are noise.
    for line in reversed(lines):
        if re.match(r"^[A-Za-z_][\w.]*(Error|Exception|NotConstant)\b", line):
            return single_line(line)[:limit]

    tail = [ln for ln in lines if not ln.startswith(("File \"", "~", "^", "|", "*"))]
    return single_line(tail[-1] if tail else lines[-1])[:limit]


def _missing_dependencies(root: Path, targets: list[str]) -> list[str]:
    """Dependency state that makes a Slither compile impossible before it starts.

    The check is based on what the sources actually import, not on whether a
    ``node_modules/`` directory happens to exist. A checkout whose imports are all
    relative (``./libraries/SafeMath.sol``) or whose libraries are vendored under
    ``lib/`` needs no package install at all; refusing it would throw away compiled
    coverage on a fully self-contained project.

    Only a real unresolvable import fails fast. Without this a missing dependency
    costs a multi-minute scan that ends in per-file compile failures.
    """
    imports: set[str] = set()
    for rel in targets:
        path = root / rel
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in _IMPORT_RE.finditer(text):
            spec = match.group(1)
            if _is_local_import(spec):
                continue
            imports.add(spec)
    if not imports:
        return []

    # Anything resolvable on disk is fine: vendored libraries, remappings, or
    # installed packages.
    installed = (root / "node_modules").is_dir() or (root / "lib").is_dir()
    unresolved = sorted(
        spec for spec in imports if not installed and not _resolves_locally(root, spec)
    )
    if unresolved:
        return [
            "unresolved import(s): " + ", ".join(unresolved[:4])
            + f" ({len(unresolved)} total)"
        ]
    return []


_IMPORT_RE = re.compile(r"""import\s+(?:[^;]*?\s+from\s+)?['"]([^'"]+)['"]\s*;""")


def _is_local_import(spec: str) -> bool:
    """True when the import is a relative or project-root path, not a package."""
    return spec.startswith(("./", "../", "/"))


def _resolves_locally(root: Path, spec: str) -> bool:
    """True when ``spec`` resolves to a file under root or a vendored lib dir."""
    candidates = [root / spec, root / "node_modules" / spec, root / "lib" / spec]
    for base in (root / "lib", root / "node_modules"):
        if not base.is_dir():
            continue
        for pkg in base.iterdir():
            if not pkg.is_dir():
                continue
            for sub in ("src", "contracts", ""):
                candidate = pkg / sub / spec
                if candidate.is_file():
                    return True
    return any(candidate.is_file() for candidate in candidates)


def _read_text_quiet(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def run_slither(
    root: Path,
    target: str | None = None,
    timeout_s: int = 300,
    extra_args: list[str] | None = None,
) -> ExternalResult:
    """Run Slither against ``root`` (or a single ``target``) and normalise the JSON.

    Returns a :class:`ExternalResult` whose ``status`` is always truthful:
    ``UNAVAILABLE`` when the toolchain is missing, ``FAILED`` when compilation or the
    tool itself errored, ``TIMEOUT`` when it exceeded ``timeout_s``.
    """
    root = Path(root).resolve()
    slither = _which("slither")
    solc = _which("solc")
    pragma_solc, solc_reason = select_solc(root)
    if pragma_solc is not None:
        solc = str(pragma_solc)
    elif solc_reason.startswith("no installed solc satisfies"):
        # Running a mismatched compiler produces a version error that hides the real
        # problem: the required compiler is simply not installed. Say that instead.
        return ExternalResult(status=FAILED, detail=solc_reason)
    if not slither or not solc:
        missing = [n for n, v in (("slither", slither), ("solc", solc)) if not v]
        return ExternalResult(
            status=UNAVAILABLE,
            detail=(
                f"{', '.join(missing)} not found. Install with "
                "`pip install slither-analyzer solc-select` and "
                "`solc-select install 0.8.24 && solc-select use 0.8.24`."
            ),
        )

    # Slither only auto-discovers contracts inside a recognisable build framework
    # (Foundry/Hardhat/Truffle). A bare repository with plain .sol files analyses as
    # "0 contracts" and silently reports no findings, so the targets are enumerated
    # here and passed explicitly. This is the difference between a green run that
    # found nothing and one that actually compiled the code.
    targets = _discover_targets(root, target)
    if not targets:
        return ExternalResult(
            status=UNAVAILABLE,
            detail=f"no Solidity sources found under {root}",
        )
    missing_deps = _missing_dependencies(root, targets)
    if missing_deps:
        # Without node_modules Slither still starts, spends ~80 s on the files that
        # resolved, and reports the rest as "failed". Failing fast with the real
        # cause ("save the dependencies first") is both faster and more honest.
        return ExternalResult(
            status=FAILED,
            detail=single_line(
                "dependency imports not resolvable: " + ", ".join(missing_deps[:6])
                + f" ({len(missing_deps)} unresolved). Install the project's dependencies "
                "for this checkout (e.g. `npm ci --ignore-scripts --no-audit --no-fund` "
                "or `yarn install --ignore-scripts`) and re-run."
            ),
            duration_ms=0,
        )

    # Slither occasionally crashes inside SlithIR generation on old (0.4.x) sources.
    # That is a tool defect, not a clean result: without a workaround the contract would
    # be silently reported as having no findings. The retry drops the detectors that
    # require IR so the AST-based detections still run.
    IR_DEPENDENT = [
        "reentrancy-eth",
        "reentrancy-no-eth",
        "reentrancy-benign",
        "reentrancy-events",
        "reentrancy-unlimited-gas",
        "divide-before-multiply",
        "uninitialized-state",
    ]
    # Detection set. Slither's default run enables all ~100 detectors. Earlier this
    # module passed ``--detect <curated list>``; the list contained names that do not
    # exist in the installed release, so every file failed with "X is not a detector"
    # and the whole scan was recorded FAILED. After pruning the list the curated run
    # *succeeded* but reported far fewer hits than the default set on the same
    # contracts (SSVNetworkViews: 5 vs 16), i.e. it silently narrowed coverage.
    # So the default set is used, dependencies are excluded at the Slither level, and
    # the noise classifier keeps trivial detectors out of the findings. Setting
    # SAMARITAN_SLITHER_DETECT to a comma list restores a curated run for comparison;
    # the effective mode is always in the result detail.
    detect = os.environ.get("SAMARITAN_SLITHER_DETECT", "").strip()
    if detect and detect != "all":
        base = ["--detect", detect, "--exclude-dependencies"]
        detector_note = f"curated detector list ({len(detect.split(','))} detectors)"
    else:
        base = ["--exclude-dependencies"]
        detector_note = "default detector set (~95 detectors, informational/optimization filtered as noise)"
    attempts: list[tuple[list[str], str]] = [(base, "")]
    # A Foundry checkout makes Slither shell out to `forge build` for every file,
    # which costs seconds of startup per file for identical results. Forcing solc
    # with the selected compiler as the FIRST attempt is only enabled when the
    # caller opts in: the retry path below still covers a framework failure, and
    # an unconditional first attempt was measured to slow the whole scan (it ran
    # twice when the forced attempt failed). ``SAMARITAN_SLITHER_FORCE_SOLC=1``
    # turns it on for a fast pass.
    if os.environ.get("SAMARITAN_SLITHER_FORCE_SOLC", "").strip() == "1":
        attempts.insert(0, (
            [*base, "--compile-force-framework", "solc"],
            "forced solc compilation (fast path)",
        ))
    attempts.append(
        (
            [*base, "--exclude", ",".join(IR_DEPENDENT)],
            "IR-dependent detectors excluded after a SlithIR failure",
        )
    )

    # Slither's compile detection probes sibling frameworks first. On a box that also
    # has Foundry installed it finds a foundry.toml, shells out to `forge config --json`,
    # and that probe raises FileNotFoundError whenever forge is not on THIS process's
    # PATH (it never is: Foundry installs to ~/.foundry/bin and we launch it by absolute
    # path). The whole run then aborts with a misleading traceback. PATH is extended
    # for the child, and solc is the framework we want anyway, since the pragma-selected
    # compiler is what makes old and new contracts compile.
    child_env = dict(os.environ)
    child_env["PATH"] = os.pathsep.join(
        [*(str(p) for p in tool_search_dirs()), child_env.get("PATH", "")]
    )
    child_env["FOUNDRY_DISABLE_NIGHTLY_WARNING"] = "1"
    # Foundry checkouts: with foundry.toml present the autodetector runs
    # `forge config` / `forge build`. Putting the tool-search dirs (~/.foundry/bin)
    # on PATH above is what makes that probe work on this machine; forcing solc
    # instead compiled a smaller graph and lost real hits.

    # Slither's CLI takes exactly ONE target per invocation ("usage: slither target
    # [flag]"). Passing several made it analyse the first and drop the rest, so a
    # repo was silently scanned one file deep. Every file is now its own job, run
    # concurrently, and the whole scan is bounded by ``timeout_s``: a 900-file repo
    # that would take an hour is cut off and the files that were NOT analysed are
    # reported by name, never quietly skipped.
    jobs = [[t] for t in targets] if target is None else [[target]]
    # Slither's cost per invocation is dominated by startup + solc compile, not by
    # file count (one 8s file vs one 3s file). Workers therefore default to the CPU
    # count rather than a fixed 6, so a multi-core box finishes the same scan in
    # fewer waves. The budget, per-file failure reporting and PARTIAL labelling are
    # unchanged: only wall time moves.
    cpu = os.cpu_count() or 1
    configured = int(os.environ.get("SAMARITAN_ANALYZER_WORKERS", str(min(32, max(2, cpu)))))
    workers = max(1, min(configured, len(jobs)))
    started_all = time.perf_counter()
    deadline = started_all + timeout_s
    outcomes: list[dict[str, Any]] = []
    unanalysed: list[str] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            (
                job[0],
                pool.submit(
                    _run_batch,
                    slither, job, solc, root, attempts, extra_args or [],
                    timeout_s, child_env,
                ),
            )
            for job in jobs
        ]
        # Workers still busy when the budget runs out are cancelled (cancel() stops
        # queued jobs; running ones finish their own bounded subprocess timeout), so
        # the scan returns on time and names exactly which files were not analysed.
        pending = list(futures)
        for name, future in futures:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                future.cancel()
                unanalysed.append(name)
                continue
            try:
                outcomes.append(future.result(timeout=remaining))
            except FuturesTimeoutError:
                unanalysed.append(name)
            except Exception as exc:  # noqa: BLE001 - one bad file must not kill the scan
                outcomes.append({
                    "status": FAILED, "detail": f"{type(exc).__name__}: {exc}",
                    "duration_ms": 0, "command": [], "hits": [], "note": "",
                })
            pending.remove((name, future))
        for name, future in pending:
            future.cancel()
            if name not in unanalysed:
                unanalysed.append(name)
    total_ms = int((time.perf_counter() - started_all) * 1000)
    all_hits: list[ExternalHit] = []
    batch_failures: list[str] = []
    command: list[str] = []
    outcomes_ok = sum(1 for o in outcomes if o["status"] == COMPLETE)
    for outcome in outcomes:
        command = outcome["command"] or command
        if outcome["note"]:
            solc_reason = f"{solc_reason}; {outcome['note']}"
        if outcome["status"] == TIMEOUT:
            continue
        if outcome["status"] == FAILED:
            batch_failures.append(outcome["detail"])
            continue
        all_hits.extend(outcome["hits"])
    batches = jobs

    unique: list[ExternalHit] = []
    seen: set[tuple[str, str, int]] = set()
    for hit in all_hits:
        key = (hit.detector, hit.file, hit.line_start)
        if key not in seen:
            seen.add(key)
            unique.append(hit)
    unique.sort(key=lambda h: (_IMPACT_ORDER.get(h.impact, 0), h.detector), reverse=True)

    if not unique and batch_failures and not outcomes_ok:
        # Every batch failed: this is not "no findings", it is a failed scan.
        return ExternalResult(
            status=FAILED,
            detail=single_line(batch_failures[0]),
            duration_ms=total_ms,
            command=command,
        )
    if not unique and not outcomes_ok:
        return ExternalResult(
            status=FAILED,
            detail=single_line(batch_failures[0]) if batch_failures else "slither produced no output",
            duration_ms=total_ms,
            command=command,
        )
    status_info = toolchain_status()
    detail = f"slither {status_info['slither']['version']} ({solc_reason}; {detector_note})".strip()
    ok_specs, total_specs, bad_files = _pragma_coverage(root)
    if bad_files:
        sample = ", ".join(bad_files[:4])
        detail += (
            f"; pragma coverage: {ok_specs}/{total_specs} specifiers satisfied by the "
            f"selected solc; files needing another compiler version fail to compile: "
            f"{sample}{', ...' if len(bad_files) > 4 else ''}"
        )
    if batch_failures:
        # Partial truth must be reported as partial: some files were not analysed.
        detail += f"; {len(batch_failures)}/{len(batches)} files failed: {batch_failures[0]}"
        log.warning("slither %s: %d/%d files failed", root, len(batch_failures), len(batches))
    if unanalysed:
        sample = ", ".join(sorted(unanalysed)[:8])
        detail += (
            f"; coverage PARTIAL: {len(unanalysed)}/{len(jobs)} files not analysed within "
            f"the {timeout_s}s budget ({sample}{', ...' if len(unanalysed) > 8 else ''})"
        )
        log.warning("slither %s: %d files unanalysed (budget)", root, len(unanalysed))
    log.info("slither %s: %d hits in %d ms (%d batches)", target or root,
             len(unique), total_ms, len(batches))
    return ExternalResult(
        status=COMPLETE,
        hits=unique,
        detail=detail,
        duration_ms=total_ms,
        version=status_info["slither"]["version"],
        command=command,
    )


def _run_batch(
    slither: str,
    batch: list[str],
    solc: str,
    root: Path,
    attempts: list[tuple[list[str], str]],
    extra_args: list[str],
    timeout_s: int,
    child_env: dict[str, str],
) -> dict[str, Any]:
    """Run one argv-sized batch, retrying with the IR-dependent detectors dropped."""
    command: list[str] = []
    failure = ""
    for extra, attempt_note in attempts:
        started = time.perf_counter()
        work = Path(tempfile.mkdtemp(prefix="sam-slither-"))
        out_json = work / "slither.json"
        # `--compile-force-framework solc` resolves `solc` from PATH. The selected
        # compiler is passed explicitly, but crytic-compile still probes `solc
        # --version`, so its directory must be visible to the child.
        batch_env = dict(child_env)
        solc_bin = Path(solc)
        if solc_bin.is_file():
            batch_env["PATH"] = os.pathsep.join(
                [str(solc_bin.parent), batch_env.get("PATH", "")]
            )
        command = [
            slither,
            *batch,
            "--solc", solc,
            "--json", str(out_json),
            "--disable-color",
            "--no-fail-pedantic",
            *extra_args,
            *extra,
        ]
        try:
            proc = subprocess.run(  # noqa: S603 - absolute path to a local analyzer binary
                command,
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=timeout_s,
                env=batch_env,
            )
        except subprocess.TimeoutExpired:
            shutil.rmtree(work, ignore_errors=True)
            return {"status": TIMEOUT, "detail": f"slither exceeded {timeout_s}s on {root}",
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                    "command": command, "hits": [], "note": ""}
        except OSError as exc:
            shutil.rmtree(work, ignore_errors=True)
            return {"status": FAILED, "detail": f"could not start slither: {exc}",
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                    "command": command, "hits": [], "note": ""}

        duration = int((time.perf_counter() - started) * 1000)
        stderr = (proc.stderr or "").strip()
        stdout = (proc.stdout or "").strip()
        payload: dict[str, Any] = {}
        if out_json.exists():
            try:
                payload = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError) as exc:
                stderr = (stderr + f"\nunreadable slither json: {exc}").strip()
        shutil.rmtree(work, ignore_errors=True)

        if not payload:
            failure = failure or _failure_reason(stderr or stdout)
            continue
        if payload.get("success") is False:
            failure = failure or single_line(str(payload.get("error") or "slither failed"))
            continue
        hits = normalise(payload, root)
        if not hits and payload.get("success") is True:
            compiled = ((payload.get("results") or {}).get("printers") or {})
            # Slither reports success with an empty detector list when it compiled
            # nothing; that is a false negative, so it is treated as a failure.
            if "No contract was analyzed" in (stderr or stdout) or not compiled:
                failure = failure or (
                    "slither compiled no contracts; findings would be a false negative. "
                    + single_line(stderr)[:200]
                ).strip()
                continue
        return {"status": COMPLETE, "detail": "", "duration_ms": duration,
                "command": command, "hits": hits, "note": attempt_note}
    return {"status": FAILED, "detail": failure, "duration_ms": duration,
            "command": command, "hits": [], "note": ""}


def merge_with_rules(
    external: list[ExternalHit], rule_hits: list[Any]
) -> tuple[list[ExternalHit], list[ExternalHit], list[Any]]:
    """Deduplicate external hits against the regex rules and each other.

    Returns ``(independent, overlaps, unique_rule_hits)``:

    * ``independent`` - Slither findings no regex rule produced (the extra value).
    * ``overlaps``    - Slither findings that corroborate a regex hit on the same
      file+line. Corroboration is worth keeping: it raises confidence.
    * ``unique_rule_hits`` - regex hits Slither did not reproduce. Kept, because a
      regex can still be right about something the compiler-level tool skips.
    """
    def norm(path: Any) -> str:
        # Slither reports POSIX-style relative paths while the regex rules inherit the
        # host separator (backslashes on Windows). Comparing them raw produced zero
        # overlaps on every run, so corroboration was silently never detected.
        return str(path).replace("\\", "/").lstrip("./").lower()

    # The regex sees a call site and Slither often reports the enclosing statement or
    # the line above it, so corroboration uses a small tolerance window rather than
    # demanding an exact line match.
    TOLERANCE = 2
    rule_spans = [
        (norm(h.file), int(h.line_start), int(h.line_end), int(h.evidence_line))
        for h in rule_hits
    ]
    independent: list[ExternalHit] = []
    overlaps: list[ExternalHit] = []
    matched_rules: set[int] = set()
    seen: set[tuple[str, str, int]] = set()
    for hit in external:
        key = (hit.detector, norm(hit.file), hit.line_start)
        if key in seen:
            continue
        seen.add(key)
        target = norm(hit.file)
        corroborating = [
            idx
            for idx, (f, s, e, ev) in enumerate(rule_spans)
            if f == target
            and not (hit.line_end + TOLERANCE < s or hit.line_start - TOLERANCE > e)
            and abs(hit.line_start - ev) <= max(TOLERANCE * 3, e - s + TOLERANCE)
        ]
        if corroborating:
            overlaps.append(hit)
            matched_rules.update(corroborating)
        else:
            independent.append(hit)
    unique_rules = [h for idx, h in enumerate(rule_hits) if idx not in matched_rules]
    return independent, overlaps, unique_rules
