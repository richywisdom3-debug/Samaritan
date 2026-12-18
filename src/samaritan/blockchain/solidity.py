"""A dependency-free Solidity source parser.

This is deliberately not a full compiler front-end. It extracts exactly the
structure SAMARITAN needs for deterministic, offline analysis and evidence
linking: pragma, imports, contracts, inheritance, functions with modifiers and
bodies, state variables, and precise line ranges. Anything it cannot parse is
reported as a diagnostic rather than guessed.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from ..utils import sha256_text

LINE_COMMENT = re.compile(r"//[^\n]*")
BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)

PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
IMPORT_RE = re.compile(
    r'import\s+(?:[^"\';\n]*?\bfrom\s+)?["\'](?P<path>[^"\']+)["\']\s*;'
)
CONTRACT_RE = re.compile(
    r"\b(?P<kind>abstract\s+contract|contract|interface|library)\s+(?P<name>[A-Za-z_]\w*)"
)
INHERIT_RE = re.compile(r"\b(?:contract|interface|library)\s+[A-Za-z_]\w*\s+is\s+([^{;]+)\{", re.S)
# `function transferFrom(from, to) returns (bool)` has no visibility keyword;
# in Solidity 0.5+ such a declaration is external. Declarations without a body
# and without an explicit visibility are therefore treated as external.
DECLARATION_TAIL = re.compile(r"^\s*(?:virtual|override)\b")
FUNCTION_RE = re.compile(
    r"\bfunction\s+(?P<name>[A-Za-z_]\w*|fallback|receive)\s*\((?P<params>[^)]*)\)"
    r"(?P<tail>[^{;]*)"
)
MODIFIER_DEF_RE = re.compile(r"\bmodifier\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)")
EVENT_RE = re.compile(r"\bevent\s+(?P<name>[A-Za-z_]\w*)\s*\(")
# State variables are collected with a deterministic line scan (see
# _state_vars_in) because a greedy multi-token regex backtracks catastrophically
# on long Solidity files.
STATE_VAR_LINE = re.compile(
    r"^\s*"
    r"(?:(?P<pre>(?:(?:immutable|constant|public|private|internal)\s+)*))"
    r"(?P<type>[A-Za-z_][A-Za-z0-9_]*(?:\s*\([^)]*\))?(?:\[[^\]]*\])*)\s+"
    r"(?:(?P<post>(?:(?:immutable|constant|public|private|internal)\s+)*))"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]*;|;)"
)
KEYWORDS = frozenset(
    {
        "return", "returns", "if", "else", "for", "while", "do", "emit", "require",
        "revert", "assembly", "function", "event", "modifier", "using", "new", "delete",
        "break", "continue", "unchecked", "try", "catch", "is", "import", "pragma",
        "contract", "interface", "library", "struct", "enum", "mapping", "type",
    }
)
CALL_RE = re.compile(r"\b(?P<target>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*(?P<fn>[A-Za-z_]\w*)\s*\(")

VISIBILITIES = ("public", "external", "internal", "private")


@dataclass
class FunctionDef:
    name: str
    contract: str
    visibility: str
    mutability: str
    modifiers: list[str]
    params: list[str]
    line_start: int
    line_end: int
    body: str = ""
    returns: str = ""

    @property
    def is_external_entry(self) -> bool:
        return self.visibility in {"public", "external"}

    @property
    def is_state_changing(self) -> bool:
        return self.mutability not in {"view", "pure"}

    def body_calls(self) -> list[tuple[str, str]]:
        return [(m.group("target"), m.group("fn")) for m in CALL_RE.finditer(self.body)]


@dataclass
class ContractDef:
    name: str
    kind: str
    file: str
    line_start: int
    line_end: int
    bases: list[str] = field(default_factory=list)
    functions: list[FunctionDef] = field(default_factory=list)
    state_vars: list[dict[str, str]] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    modifiers: list[str] = field(default_factory=list)
    body: str = ""

    @property
    def is_interface(self) -> bool:
        return self.kind == "interface"

    @property
    def is_library(self) -> bool:
        return self.kind == "library"


@dataclass
class ParsedFile:
    path: str
    rel_path: str
    pragma: str
    imports: list[str]
    contracts: list[ContractDef]
    source: str
    lines: list[str]
    sha256: str
    diagnostics: list[str] = field(default_factory=list)

    def function_at(self, line: int) -> FunctionDef | None:
        for contract in self.contracts:
            for fn in contract.functions:
                if fn.line_start <= line <= fn.line_end:
                    return fn
        return None

    def slice_lines(self, start: int, end: int) -> str:
        lo = max(1, start)
        hi = min(len(self.lines), end)
        if lo > hi:
            return ""
        return "\n".join(self.lines[lo - 1 : hi])


def strip_comments(source: str) -> str:
    """Replace comments with same-length whitespace so line numbers are stable."""
    def blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    return BLOCK_COMMENT.sub(blank, LINE_COMMENT.sub(blank, source))


def _brace_span(lines: list[str], start_line: int) -> tuple[int, int]:
    """Return (start, end) line numbers of the brace-balanced block opening at start_line."""
    depth = 0
    opened = False
    for index in range(start_line - 1, len(lines)):
        line = lines[index]
        for char in line:
            if char == "{":
                depth += 1
                opened = True
            elif char == "}":
                depth -= 1
                if opened and depth == 0:
                    return start_line, index + 1
            elif char == ";" and not opened:
                # A declaration (interface function, `using ... for ...;`) with
                # no body: the span is the declaration line itself.
                return start_line, index + 1
    return start_line, len(lines)


def _parse_params(raw: str) -> list[str]:
    params = []
    for part in _split_top_level(raw):
        cleaned = part.strip()
        if not cleaned:
            continue
        cleaned = re.sub(r"\s+", " ", cleaned)
        params.append(cleaned)
    return params


def _split_top_level(raw: str) -> list[str]:
    out: list[str] = []
    current: list[str] = []
    depth = 0
    for char in raw:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        if char == "," and depth == 0:
            out.append("".join(current))
            current = []
        else:
            current.append(char)
    if current:
        out.append("".join(current))
    return out


def _parse_function_tail(tail: str) -> tuple[str, str, list[str], str]:
    visibility = "internal"
    for vis in VISIBILITIES:
        if re.search(rf"\b{vis}\b", tail):
            visibility = vis
            break
    mutability = ""
    for candidate in ("pure", "view", "payable"):
        if re.search(rf"\b{candidate}\b", tail):
            mutability = candidate
            break
    returns = ""
    ret = re.search(r"\breturns\s*\(([^)]*)\)", tail)
    if ret:
        returns = ret.group(1).strip()
    cleaned = re.sub(r"\breturns\s*\([^)]*\)", " ", tail)
    # Strip every visibility/mutability keyword, including ones inside an
    # `override(A, B)` list, before treating the rest as modifiers.
    cleaned = re.sub(r"\b(?:public|external|internal|private|pure|view|payable|virtual|override)\b", " ", cleaned)
    cleaned = re.sub(r"override\s*\([^)]*\)", " ", cleaned)
    modifiers = [m.strip() for m in re.findall(r"[A-Za-z_]\w*(?:\s*\([^)]*\))?", cleaned) if m.strip()]
    return visibility, mutability, modifiers, returns


def _state_vars_in(body: str, offset: int) -> list[dict[str, str]]:
    """Collect top-level state variable declarations from a contract body.

    Only declarations at brace depth <= 1 (contract body level) are considered,
    so locals inside function bodies are never reported as state.
    """
    found: list[dict[str, str]] = []
    depth = 0
    for index, line in enumerate(body.split("\n")):
        stripped = line.strip()
        at_body_level = depth <= 1
        # `Alias storage s = X.load();` is a local handle, not contract state.
        local_handle = at_body_level and " storage " in f" {stripped} " and stripped.endswith(";")
        if at_body_level and stripped and not local_handle and not stripped.startswith(("//", "*", "/*")):
            match = STATE_VAR_LINE.match(line)
            if match:
                name = match.group("name")
                type_raw = (match.group("type") or "").strip()
                # `foo.bar(1);` / `x = y;` also match the shape; a real declaration
                # ends at the semicolon (or has a trailing comment).
                tail = line[match.end():]
                looks_like_call = bool(re.match(r"\s*[.\[{(=+\-*/%&|^]", tail)) or tail.strip() != ""
                if (
                    name not in KEYWORDS
                    and type_raw not in KEYWORDS
                    and " returns " not in line
                    and not looks_like_call
                ):
                    # Visibility and constant/immutable may appear before OR after
                    # the type (``uint64 private constant X`` vs ``public uint64 X``);
                    # both sides are captured and merged.
                    prefixes = (match.group("pre") + " " + match.group("post")).split()
                    found.append(
                        {
                            "name": name,
                            "type": type_raw,
                            "visibility": next(
                                (p for p in prefixes if p in {"public", "private", "internal"}),
                                "internal",
                            ),
                            "constant": "yes" if {"constant", "immutable"} & set(prefixes) else "no",
                            "line": str(offset + index),
                        }
                    )
        depth += line.count("{") - line.count("}")
    return found


def parse_file(path: Path, root: Path | None = None) -> ParsedFile:
    raw = path.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_comments(raw)
    lines = cleaned.split("\n")
    raw_lines = raw.split("\n")
    rel = str(path.relative_to(root)) if root else path.name
    diagnostics: list[str] = []

    pragma_match = PRAGMA_RE.search(cleaned)
    pragma = pragma_match.group(1).strip() if pragma_match else ""
    if not pragma:
        diagnostics.append("no solidity pragma found")

    imports = [m.group("path") for m in IMPORT_RE.finditer(cleaned)]

    contracts: list[ContractDef] = []
    for match in CONTRACT_RE.finditer(cleaned):
        start_line = cleaned.count("\n", 0, match.start()) + 1
        end_line = _brace_span(lines, start_line)[1]
        body = "\n".join(lines[start_line - 1 : end_line])
        kind = match.group("kind").replace("abstract ", "").strip()
        name = match.group("name")
        bases: list[str] = []
        inherit = INHERIT_RE.search(body)
        if inherit:
            for part in inherit.group(1).split(","):
                base = part.split("(")[0].strip()
                if base:
                    bases.append(base)
        contract = ContractDef(
            name=name,
            kind=kind,
            file=rel,
            line_start=start_line,
            line_end=end_line,
            bases=bases,
            body=body,
        )
        # functions
        for fn_match in FUNCTION_RE.finditer(body):
            fn_line = start_line + body.count("\n", 0, fn_match.start())
            after = body[fn_match.end():]
            semi = after.find(";")
            brace = after.find("{")
            if semi != -1 and (brace == -1 or semi < brace):
                fn_end = fn_line
                fn_body = ""
            else:
                fn_end = _brace_span(lines, fn_line)[1]
                fn_body = "\n".join(lines[fn_line - 1 : fn_end])
            visibility, mutability, modifiers, returns = _parse_function_tail(fn_match.group("tail"))
            tail = fn_match.group("tail")
            if (
                not fn_body
                and not re.search(r"\b(public|external|internal|private)\b", tail)
                and not DECLARATION_TAIL.match(tail)
            ):
                visibility = "external"
            if fn_body and not re.search(r"\b(public|external|internal|private)\b", tail) and "{" not in tail:
                visibility = "internal"
            contract.functions.append(
                FunctionDef(
                    name=fn_match.group("name"),
                    contract=name,
                    visibility=visibility,
                    mutability=mutability,
                    modifiers=modifiers,
                    params=_parse_params(fn_match.group("params")),
                    line_start=fn_line,
                    line_end=fn_end,
                    body=fn_body,
                    returns=returns,
                )
            )
        for mod_match in MODIFIER_DEF_RE.finditer(body):
            contract.modifiers.append(mod_match.group("name"))
        for ev_match in EVENT_RE.finditer(body):
            contract.events.append(ev_match.group("name"))
        contract.state_vars = _state_vars_in(body, start_line)
        contracts.append(contract)

    if not contracts:
        diagnostics.append("no contracts, interfaces or libraries found")

    return ParsedFile(
        path=str(path),
        rel_path=rel,
        pragma=pragma,
        imports=imports,
        contracts=contracts,
        source=raw,
        lines=raw_lines,
        sha256=sha256_text(raw),
        diagnostics=diagnostics,
    )


BUILD_OUTPUT_DIRS = ("node_modules", "lib", "out", "cache", "artifacts", "types", "build", ".git")
BUILD_OUTPUT_DIRS_NOTE = (
    "Compile outputs (artifacts/, out/, cache/, types/) and dependency trees (node_modules/, "
    "lib/) are not source: Hardhat copies sources under artifacts/ and solc JSON under out/ "
    "with configurable extensions, so a broad `*.sol` walk would re-ingest generated copies "
    "and text files. Files that actually failed to read are reported in parse_tree_checked()."
)


def _iter_solidity(root: Path, excluded: set[str]) -> list[Path]:
    """Yield real .sol files under root, pruning excluded directories.

    ``Path.rglob("*.sol")`` descends into node_modules/lib/out/cache and matches
    *directories* named ``x.sol`` (Hardhat writes exactly that layout under
    artifacts/). Pruning is done on the directory walk so large dependency trees are
    never traversed at all.
    """
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in excluded and not d.startswith(".")
        )
        for name in sorted(filenames):
            if name.endswith(".sol"):
                found.append(Path(dirpath) / name)
    return found


def parse_tree_checked(
    root: Path, exclude: Iterable[str] = BUILD_OUTPUT_DIRS
) -> tuple[list[ParsedFile], list[str]]:
    """Parse the source tree; return (files, problems).

    A file that cannot be read or parsed is reported as a problem instead of
    aborting the whole inventory, so one unreadable file cannot take down an audit.
    """
    excluded = set(exclude)
    files: list[ParsedFile] = []
    problems: list[str] = []
    for path in _iter_solidity(root, excluded):
        try:
            files.append(parse_file(path, root))
        except OSError as exc:
            problems.append(f"{path.relative_to(root)}: {exc}")
    return files, problems


def parse_tree(root: Path, exclude: Iterable[str] = BUILD_OUTPUT_DIRS) -> list[ParsedFile]:
    files, _ = parse_tree_checked(root, exclude)
    return files
