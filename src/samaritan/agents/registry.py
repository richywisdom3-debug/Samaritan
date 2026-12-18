"""Agent registry: distinct responsibilities, schemas, tools and failure modes.

Every agent declares the tools it may call, validates its own inputs and
outputs, and produces *candidates* rather than verdicts. Agents cannot confirm a
finding, bypass the scope gate, or reach the network beyond configured retrieval.

Each agent also has a deterministic (no-model) path so the platform remains fully
usable without any AI provider configured.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from ..agents.providers import ModelRouter
from ..analyzers.rules import RULES_BY_ID, RuleHit
from ..errors import ValidationError
from ..utils import sha256_text, single_line, truncate

COORDINATOR = "SAMARITAN_COORDINATOR"
SOLIDITY_AUDITOR = "SOLIDITY_AUDITOR"
EVM_ANALYST = "EVM_ANALYST"
DEFI_AUDITOR = "DEFI_AUDITOR"
SOLANA_AUDITOR = "SOLANA_AUDITOR"
PROTOCOL_ANALYST = "PROTOCOL_ANALYST"
POC_ENGINEER = "POC_ENGINEER"
IMPACT_ASSESSOR = "IMPACT_ASSESSOR"
INDEPENDENT_REVIEWER = "INDEPENDENT_REVIEWER"
REPORT_ENGINEER = "REPORT_ENGINEER"

TOOL_SCHEMA = "workspace_only"
NO_NETWORK = "no_network"


@dataclass
class AgentSpec:
    name: str
    purpose: str
    allowed_tools: tuple[str, ...]
    input_schema: dict[str, str]
    output_schema: dict[str, str]
    max_seconds: int
    refusal_conditions: tuple[str, ...]
    experimental: bool = False
    system_prompt: str = ""
    deterministic: Callable[[dict[str, Any]], dict[str, Any]] | None = None

    def validate_input(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        missing = [key for key in self.input_schema if key not in payload]
        if missing:
            raise ValidationError(f"{self.name} input is missing required keys: {missing}")
        extra = set(payload) - set(self.input_schema)
        if extra:
            raise ValidationError(f"{self.name} received unexpected input keys: {sorted(extra)}")
        return dict(payload)

    def validate_output(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        missing = [key for key in self.output_schema if key not in payload]
        if missing:
            raise ValidationError(f"{self.name} output is missing required keys: {missing}")
        return dict(payload)


CANDIDATE_SCHEMA = {
    "candidates": "list of candidate objects",
    "notes": "list of strings",
    "refusals": "list of strings",
}
CANDIDATE_ITEM = {
    "title": "str",
    "technical_class": "str",
    "file": "str",
    "function": "str",
    "line_start": "int",
    "line_end": "int",
    "root_cause": "str",
    "reasoning": "str",
    "confidence": "LOW|MEDIUM|HIGH",
    "evidence": "list of {file,line,quote}",
}


def _deterministic_candidates(hits: list[RuleHit], agent_classes: set[str]) -> dict[str, Any]:
    candidates = []
    for hit in hits:
        if hit.rule.technical_class not in agent_classes:
            continue
        candidates.append(
            {
                "title": f"{hit.rule.title} in {hit.contract}.{hit.function}",
                "technical_class": hit.rule.technical_class,
                "file": hit.file,
                "function": f"{hit.contract}.{hit.function}",
                "line_start": hit.evidence_line,
                "line_end": hit.evidence_line,
                "root_cause": hit.rule.rationale,
                "reasoning": hit.notes or hit.rule.rationale,
                "confidence": hit.confidence.upper(),
                "evidence": [
                    {"file": hit.file, "line": hit.evidence_line, "quote": hit.snippet}
                ],
                "rule_id": hit.rule.id,
                "remediation": hit.rule.remediation,
                # The analyzer's own impact hint (Slither impact / rule
                # severity_hint). It is a technical hint for ordering triage, never
                # a policy severity - the impact assessor maps that later.
                "severity_hint": str(hit.rule.severity_hint or "UNRATED").upper(),
            }
        )
    return {"candidates": candidates, "notes": [], "refusals": []}


SOLIDITY_CLASSES = {
    "unchecked-external-call", "delegatecall", "tx-origin-authorization", "selfdestruct",
    "unchecked-send", "unprotected-initializer", "upgrade-authorization", "reentrancy",
    "arbitrary-call", "bad-randomness", "denial-of-service", "input-validation",
    "logic", "observability",
}
DEFI_CLASSES = {
    "token-compatibility", "oracle-staleness", "precision-loss", "missing-slippage",
    "signature-replay",
}


def _solidity_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    return _deterministic_candidates(payload["rule_hits"], SOLIDITY_CLASSES)


def _defi_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    return _deterministic_candidates(payload["rule_hits"], DEFI_CLASSES)


def _evm_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    contracts: list[dict[str, Any]] = payload["contracts"]
    notes = []
    for contract in contracts:
        externals = [f for f in contract["functions"] if f["external"]]
        notes.append(
            f"{contract['name']}: {len(contract['functions'])} functions, "
            f"{len(externals)} externally reachable"
        )
    return {"candidates": [], "notes": notes, "refusals": []}


def _protocol_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    inventory = payload["inventory"]
    notes = [
        f"{inventory['contract_count']} contracts across {inventory['file_count']} files",
        f"{inventory['function_count']} functions, {inventory['external_function_count']} external",
        f"inheritance roots: {', '.join(inventory['inheritance_roots']) or 'none'}",
    ]
    privileged = inventory.get("privileged_functions", [])
    if privileged:
        notes.append(f"{len(privileged)} access-controlled entry points identified")
    return {"candidates": [], "notes": notes, "refusals": []}


def _coordinator_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    inventory = payload.get("inventory") or {}
    stages = ["policy", "scope", "source", "inventory", "analysis", "verification",
              "review", "impact", "report"]
    notes = [f"plan stages: {', '.join(stages)}"]
    if inventory.get("contract_count"):
        notes.append(f"target has {inventory['contract_count']} contracts to triage")
    return {"candidates": [], "notes": notes, "refusals": []}


def _poc_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    hits: list[RuleHit] = payload["rule_hits"]
    candidates = []
    for hit in hits:
        if hit.rule.id not in {"SOL-001", "SOL-004", "SOL-006", "SOL-007", "SOL-012"}:
            continue
        candidates.append(
            {
                "title": f"Reproduce {hit.rule.id} in {hit.contract}.{hit.function}",
                "technical_class": hit.rule.technical_class,
                "file": hit.file,
                "function": f"{hit.contract}.{hit.function}",
                "line_start": hit.evidence_line,
                "line_end": hit.evidence_line,
                "root_cause": hit.rule.rationale,
                "reasoning": (
                    "Design a minimal local test that triggers this path and asserts the "
                    "specific consequence; a compile-only result is not evidence."
                ),
                "confidence": "MEDIUM",
                "evidence": [{"file": hit.file, "line": hit.evidence_line, "quote": hit.snippet}],
                "rule_id": hit.rule.id,
            }
        )
    return {"candidates": candidates, "notes": [], "refusals": []}


def _impact_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    impacts = payload.get("impacts", [])
    notes = [
        "Impact mapping requires a demonstrated consequence; technical class alone is never "
        "mapped to a bounty impact.",
        f"{len(impacts)} official impact options available in the policy snapshot.",
    ]
    return {"candidates": [], "notes": notes, "refusals": [
        "No impact is asserted without demonstrated, reproducible evidence."
    ]}


def _reviewer_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    candidates = payload.get("candidates", [])
    out = []
    for candidate in candidates:
        evidence = candidate.get("evidence") or []
        verified = all(e.get("file") and e.get("line") for e in evidence)
        # Keep the candidate's own source span. The previous version collapsed
        # line_end to line_start, silently shrinking multi-line evidence ranges.
        line_end = candidate.get("line_end") or candidate.get("line_start")
        out.append(
            {
                "title": candidate["title"],
                "technical_class": candidate["technical_class"],
                "file": candidate["file"],
                "function": candidate["function"],
                "line_start": candidate["line_start"],
                "line_end": line_end,
                "root_cause": candidate["root_cause"],
                "reasoning": (
                    "Evidence references resolved to real source lines; the claim is still "
                    "unconfirmed until a local PoC demonstrates the consequence."
                    if verified
                    else "Evidence references could not be resolved; treat as unsupported."
                ),
                "confidence": "LOW",
                "evidence": evidence,
                "verdict": "NEEDS_MORE_EVIDENCE",
            }
        )
    return {"candidates": out, "notes": [], "refusals": []}


def _report_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    finding = payload["finding"]
    gaps = []
    for field_name in ("root_cause", "description", "preconditions", "remediation"):
        if not (finding.get(field_name) or "").strip():
            gaps.append(field_name)
    return {
        "candidates": [],
        "notes": [f"report gaps to resolve: {', '.join(gaps) or 'none'}"],
        "refusals": [] if not gaps else [f"Report is incomplete: missing {', '.join(gaps)}"],
    }


def _solana_deterministic(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "candidates": [],
        "notes": [
            "Solana support is experimental and this workspace contains no Rust/Anchor sources."
        ],
        "refusals": ["Solana analysis is not validated against a real fixture suite yet."],
    }


SPECS: tuple[AgentSpec, ...] = (
    AgentSpec(
        name=COORDINATOR,
        purpose="Plan an audit, assign specialist work, track checkpoints and consolidate "
                "evidence without upgrading unverified claims.",
        allowed_tools=("db.read", "db.write", "workspace.read", TOOL_SCHEMA),
        input_schema={"audit_id": "str", "inventory": "dict|None"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=60,
        refusal_conditions=("cannot approve scope", "cannot submit reports"),
        system_prompt=(
            "You are the SAMARITAN coordinator. Produce a dependency-ordered audit plan. "
            "Never assert a vulnerability. Distinguish completed, failed, incomplete and "
            "unverified work explicitly."
        ),
        deterministic=_coordinator_deterministic,
    ),
    AgentSpec(
        name=SOLIDITY_AUDITOR,
        purpose="Review Solidity access control, initialization, external calls, arithmetic "
                "and state transitions.",
        allowed_tools=("workspace.read", "rules.run", TOOL_SCHEMA),
        input_schema={"audit_id": "str", "rule_hits": "list[RuleHit]", "inventory": "dict"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=180,
        refusal_conditions=("no source available", "cannot confirm without PoC"),
        system_prompt=(
            "You are the SAMARITAN Solidity auditor. Report only candidate defects with an "
            "exact file, function and line range taken from the supplied hits. Never invent a "
            "line number or a vulnerability class."
        ),
        deterministic=_solidity_deterministic,
    ),
    AgentSpec(
        name=EVM_ANALYST,
        purpose="Review ABI surface, selectors, call graphs, storage layout and execution "
                "semantics.",
        allowed_tools=("workspace.read", "solc.ast", TOOL_SCHEMA),
        input_schema={"audit_id": "str", "contracts": "list[dict]"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=120,
        refusal_conditions=("no compiled artifacts",),
        system_prompt=(
            "You are the SAMARITAN EVM analyst. Describe execution semantics and reachability "
            "from the supplied contract inventory only."
        ),
        deterministic=_evm_deterministic,
    ),
    AgentSpec(
        name=DEFI_AUDITOR,
        purpose="Review accounting, token compatibility, oracle use, slippage and economic "
                "invariants.",
        allowed_tools=("workspace.read", "rules.run", TOOL_SCHEMA),
        input_schema={"audit_id": "str", "rule_hits": "list[RuleHit]", "inventory": "dict"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=180,
        refusal_conditions=("no demonstrated economic consequence",),
        system_prompt=(
            "You are the SAMARITAN DeFi auditor. Quantify any accounting impact with the actual "
            "code path. Do not claim fund loss without a reproducible consequence."
        ),
        deterministic=_defi_deterministic,
    ),
    AgentSpec(
        name=SOLANA_AUDITOR,
        purpose="Review Rust/Anchor account validation, signer checks, PDAs and CPI boundaries.",
        allowed_tools=("workspace.read",),
        input_schema={"audit_id": "str", "sources": "list[str]"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=120,
        refusal_conditions=("experimental until a Solana fixture suite passes",),
        experimental=True,
        system_prompt="You are the experimental SAMARITAN Solana auditor.",
        deterministic=_solana_deterministic,
    ),
    AgentSpec(
        name=PROTOCOL_ANALYST,
        purpose="Map architecture, roles, trust boundaries, state transitions and invariants.",
        allowed_tools=("workspace.read", "inventory.read", TOOL_SCHEMA),
        input_schema={"audit_id": "str", "inventory": "dict"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=120,
        refusal_conditions=("no inventory",),
        system_prompt=(
            "You are the SAMARITAN protocol analyst. Map structure and trust boundaries using "
            "only the supplied inventory."
        ),
        deterministic=_protocol_deterministic,
    ),
    AgentSpec(
        name=POC_ENGINEER,
        purpose="Design the smallest local reproduction and capture real execution evidence.",
        allowed_tools=("workspace.write", "forge.test", "anvil.local", "process.run"),
        input_schema={"audit_id": "str", "rule_hits": "list[RuleHit]"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=300,
        refusal_conditions=("no local toolchain", "would require a live target"),
        system_prompt=(
            "You are the SAMARITAN PoC engineer. Propose a minimal local test. A test that only "
            "compiles is not evidence. Never propose testing a live deployment."
        ),
        deterministic=_poc_deterministic,
    ),
    AgentSpec(
        name=IMPACT_ASSESSOR,
        purpose="Map a demonstrated consequence to an exact official program impact.",
        allowed_tools=("policy.read",),
        input_schema={"audit_id": "str", "impacts": "list[dict]", "finding": "dict"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=60,
        refusal_conditions=("no policy snapshot", "no demonstrated consequence"),
        system_prompt=(
            "You are the SAMARITAN impact assessor. Only map to an impact whose official wording "
            "matches the demonstrated consequence. Otherwise answer NO_VALID_PROGRAM_IMPACT_MAPPING."
        ),
        deterministic=_impact_deterministic,
    ),
    AgentSpec(
        name=INDEPENDENT_REVIEWER,
        purpose="Attempt to falsify candidates, detect false positives and reject unsupported "
                "claims.",
        allowed_tools=("workspace.read", "evidence.read"),
        input_schema={"audit_id": "str", "candidates": "list[dict]"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=180,
        refusal_conditions=("cannot confirm a finding without PoC evidence",),
        system_prompt=(
            "You are the SAMARITAN independent reviewer. Actively try to disprove each candidate. "
            "State plainly when evidence is missing or a claim is unsupported."
        ),
        deterministic=_reviewer_deterministic,
    ),
    AgentSpec(
        name=REPORT_ENGINEER,
        purpose="Produce individual finding reports and the consolidated audit report.",
        allowed_tools=("report.render", "evidence.read"),
        input_schema={"audit_id": "str", "finding": "dict"},
        output_schema=CANDIDATE_SCHEMA,
        max_seconds=120,
        refusal_conditions=("cannot fabricate missing evidence",),
        system_prompt=(
            "You are the SAMARITAN report engineer. Write for a professional triager. Every "
            "technical claim must reference recorded evidence. Never invent output."
        ),
        deterministic=_report_deterministic,
    ),
)

REGISTRY: dict[str, AgentSpec] = {spec.name: spec for spec in SPECS}


def get_spec(name: str) -> AgentSpec:
    if name not in REGISTRY:
        raise ValidationError(f"Unknown agent: {name}")
    return REGISTRY[name]


def validate_registry() -> list[str]:
    """Structural validation used by selftest."""
    problems: list[str] = []
    for spec in SPECS:
        if not spec.input_schema or not spec.output_schema:
            problems.append(f"{spec.name}: missing schema")
        if not spec.allowed_tools:
            problems.append(f"{spec.name}: declares no tools")
        if not spec.refusal_conditions:
            problems.append(f"{spec.name}: declares no refusal condition")
        if spec.deterministic is None:
            problems.append(f"{spec.name}: no deterministic fallback")
        try:
            spec.validate_input(dict.fromkeys(spec.input_schema))
        except ValidationError:
            problems.append(f"{spec.name}: input schema self-check failed")
    return problems


@dataclass
class AgentContext:
    audit_id: str
    router: ModelRouter
    rule_hits: list[RuleHit] = field(default_factory=list)
    inventory: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentOutcome:
    agent: str
    status: str
    output: dict[str, Any]
    model: str
    provider: str
    duration_ms: int
    error: str = ""
    used_model: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "status": self.status,
            "model": self.model,
            "provider": self.provider,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "used_model": self.used_model,
            "candidate_count": len(self.output.get("candidates", [])),
            "notes": self.output.get("notes", []),
            "refusals": self.output.get("refusals", []),
        }


def _sanitise_candidates(raw: Any) -> list[dict[str, Any]]:
    """Validate model-produced candidates against the evidence contract."""
    if not isinstance(raw, list):
        return []
    valid: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        try:
            candidate = {
                "title": single_line(str(item["title"]), 200),
                "technical_class": str(item.get("technical_class", ""))[:80],
                "file": str(item["file"]),
                "function": str(item.get("function", ""))[:160],
                "line_start": int(item.get("line_start", 0)),
                "line_end": int(item.get("line_end", item.get("line_start", 0))),
                "root_cause": truncate(str(item.get("root_cause", "")), 2000),
                "reasoning": truncate(str(item.get("reasoning", "")), 4000),
                "confidence": str(item.get("confidence", "LOW")).upper(),
                "evidence": [
                    {
                        "file": str(e.get("file", "")),
                        "line": int(e.get("line", 0)),
                        "quote": truncate(str(e.get("quote", "")), 500),
                    }
                    for e in item.get("evidence", [])
                    if isinstance(e, Mapping)
                ],
            }
        except (KeyError, TypeError, ValueError):
            continue
        if int(str(candidate["line_start"] or 0)) <= 0 or not candidate["file"]:
            continue
        if candidate["confidence"] not in {"LOW", "MEDIUM", "HIGH"}:
            candidate["confidence"] = "LOW"
        valid.append(candidate)
    return valid


def run_agent(
    name: str,
    payload: dict[str, Any],
    router: ModelRouter,
    allow_model: bool = True,
) -> AgentOutcome:
    spec = get_spec(name)
    validated = spec.validate_input(payload)
    deterministic = spec.deterministic(validated) if spec.deterministic else {"candidates": [], "notes": [], "refusals": []}
    deterministic_output = spec.validate_output(deterministic)

    if not allow_model or not router.select().available():
        return AgentOutcome(
            agent=name,
            status="OK_DETERMINISTIC",
            output=deterministic_output,
            model="",
            provider="none",
            duration_ms=0,
            used_model=False,
        )

    user_payload = _render_payload(validated)
    parsed, response = router.complete_json(spec.system_prompt, user_payload, max_tokens=1500)
    if parsed is None:
        return AgentOutcome(
            agent=name,
            status="MODEL_UNAVAILABLE",
            output=deterministic_output,
            model=response.model,
            provider=response.provider,
            duration_ms=response.duration_ms,
            error=response.error or "model output was not usable",
            used_model=False,
        )
    model_candidates = _sanitise_candidates(parsed.get("candidates", []))
    merged = _merge_candidates(spec, deterministic_output["candidates"], model_candidates)
    output = spec.validate_output(
        {
            "candidates": merged,
            "notes": deterministic_output["notes"] + [str(n) for n in parsed.get("notes", []) if n],
            "refusals": deterministic_output["refusals"] + [str(r) for r in parsed.get("refusals", []) if r],
        }
    )
    return AgentOutcome(
        agent=name,
        status="OK_MODEL_ASSISTED",
        output=output,
        model=response.model,
        provider=response.provider,
        duration_ms=response.duration_ms,
        used_model=True,
    )


def _merge_candidates(
    spec: AgentSpec, deterministic: list[dict[str, Any]], model: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Deduplicate on (file, function, class); model-only extras stay LOW confidence."""
    seen: set[tuple[str, str, str]] = set()
    merged: list[dict[str, Any]] = []
    for candidate in deterministic:
        key = (candidate["file"], candidate["function"], candidate["technical_class"])
        if key in seen:
            continue
        seen.add(key)
        merged.append(candidate)
    for candidate in model:
        key = (candidate["file"], candidate["function"], candidate["technical_class"])
        if key in seen:
            continue
        seen.add(key)
        candidate["confidence"] = "LOW"
        merged.append(candidate)
    return merged


def _render_payload(payload: Mapping[str, Any]) -> str:
    """Render an agent payload as text without leaking whole source trees."""
    parts: list[str] = []
    for key, value in payload.items():
        if key == "rule_hits":
            parts.append("rule_hits:")
            for hit in value[:60]:
                parts.append(
                    f"- {hit.rule.id} {hit.file}:{hit.evidence_line} "
                    f"{hit.contract}.{hit.function} :: {hit.snippet[:160]}"
                )
        elif key == "inventory":
            parts.append(f"inventory: {truncate(str(value), 4000)}")
        else:
            parts.append(f"{key}: {truncate(str(value), 4000)}")
    return "\n".join(parts)


def input_hash(payload: Mapping[str, Any]) -> str:
    return sha256_text(str(sorted(payload.keys())) + str(payload.get("audit_id", "")))


__all__ = [
    "SPECS", "REGISTRY", "get_spec", "validate_registry", "run_agent", "AgentOutcome",
    "AgentSpec", "COORDINATOR", "SOLIDITY_AUDITOR", "EVM_ANALYST", "DEFI_AUDITOR",
    "SOLANA_AUDITOR", "PROTOCOL_ANALYST", "POC_ENGINEER", "IMPACT_ASSESSOR",
    "INDEPENDENT_REVIEWER", "REPORT_ENGINEER", "CANDIDATE_ITEM", "RULES_BY_ID",
]
