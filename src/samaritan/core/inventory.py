"""Protocol inventory: contracts, functions, roles and inheritance from pinned source."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..blockchain.solidity import ParsedFile
from ..utils import new_id, utc_now

ACCESS_MODIFIERS = (
    "onlyOwner", "onlyAdmin", "onlyRole", "onlyGuardian", "onlyDAO", "onlyMultisig",
    "onlyWhitelisted", "onlyProxy",
)


@dataclass
class Inventory:
    audit_id: str
    file_count: int
    contract_count: int
    interface_count: int
    library_count: int
    function_count: int
    external_function_count: int
    state_variable_count: int
    pragmas: dict[str, int] = field(default_factory=dict)
    contracts: list[dict[str, Any]] = field(default_factory=list)
    inheritance_roots: list[str] = field(default_factory=list)
    inheritance_edges: list[tuple[str, str]] = field(default_factory=list)
    privileged_functions: list[dict[str, Any]] = field(default_factory=list)
    payable_functions: list[dict[str, Any]] = field(default_factory=list)
    diagnostics: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "file_count": self.file_count,
            "contract_count": self.contract_count,
            "interface_count": self.interface_count,
            "library_count": self.library_count,
            "function_count": self.function_count,
            "external_function_count": self.external_function_count,
            "state_variable_count": self.state_variable_count,
            "pragmas": self.pragmas,
            "contracts": self.contracts,
            "inheritance_roots": self.inheritance_roots,
            "inheritance_edges": [list(e) for e in self.inheritance_edges],
            "privileged_functions": self.privileged_functions,
            "payable_functions": self.payable_functions,
            "diagnostics": self.diagnostics,
        }


def build_inventory(audit_id: str, files: list[ParsedFile]) -> Inventory:
    contracts: list[dict[str, Any]] = []
    pragmas: dict[str, int] = {}
    edges: list[tuple[str, str]] = []
    names: set[str] = set()
    bases: set[str] = set()
    privileged: list[dict[str, Any]] = []
    payable: list[dict[str, Any]] = []
    fn_total = ext_total = state_vars = 0
    interfaces = libraries = 0

    for pf in files:
        if pf.pragma:
            pragmas[pf.pragma] = pragmas.get(pf.pragma, 0) + 1
        for contract in pf.contracts:
            names.add(contract.name)
            if contract.is_interface:
                interfaces += 1
            if contract.is_library:
                libraries += 1
            funcs = []
            for fn in contract.functions:
                fn_total += 1
                if fn.is_external_entry:
                    ext_total += 1
                guards = [m for m in fn.modifiers if m.split("(")[0].strip() in ACCESS_MODIFIERS]
                entry = {
                    "name": fn.name,
                    "contract": contract.name,
                    "file": pf.rel_path,
                    "visibility": fn.visibility,
                    "mutability": fn.mutability,
                    "line_start": fn.line_start,
                    "line_end": fn.line_end,
                    "guards": guards,
                    "external": fn.is_external_entry,
                }
                funcs.append(entry)
                if guards:
                    privileged.append(entry)
                if fn.mutability == "payable" or "payable" in fn.body[:120]:
                    payable.append(entry)
            state_vars += len(contract.state_vars)
            for base in contract.bases:
                edges.append((contract.name, base))
                bases.add(base)
            contracts.append(
                {
                    "name": contract.name,
                    "kind": contract.kind,
                    "file": pf.rel_path,
                    "line_start": contract.line_start,
                    "line_end": contract.line_end,
                    "bases": contract.bases,
                    "function_count": len(contract.functions),
                    "state_variables": contract.state_vars,
                    "functions": funcs,
                }
            )

    roots = sorted(name for name in names if name not in bases)
    diagnostics = [
        f"{pf.rel_path}: {'; '.join(pf.diagnostics)}" for pf in files if pf.diagnostics
    ]
    return Inventory(
        audit_id=audit_id,
        file_count=len(files),
        contract_count=sum(1 for c in contracts if c["kind"] == "contract"),
        interface_count=interfaces,
        library_count=libraries,
        function_count=fn_total,
        external_function_count=ext_total,
        state_variable_count=state_vars,
        pragmas=pragmas,
        contracts=contracts,
        inheritance_roots=roots,
        inheritance_edges=edges,
        privileged_functions=privileged,
        payable_functions=payable,
        diagnostics=diagnostics,
    )


def persist_inventory(db: Any, inventory: Inventory) -> int:
    """Replace the stored inventory for this audit inside one transaction."""
    import json

    rows = 0
    with db.transaction() as tx:
        tx.execute("DELETE FROM inventory WHERE audit_id = ?", (inventory.audit_id,))
        for contract in inventory.contracts:
            tx.execute(
                "INSERT INTO inventory (id, audit_id, kind, name, file, detail, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    new_id("inv"),
                    inventory.audit_id,
                    contract["kind"],
                    contract["name"],
                    contract["file"],
                    json.dumps(contract, default=str),
                    utc_now(),
                ),
            )
            rows += 1
    db.record_event(
        "inventory", inventory.audit_id, "built",
        {"contracts": len(inventory.contracts), "functions": inventory.function_count},
        audit_id=inventory.audit_id,
    )
    return rows


def load_inventory(db: Any, audit_id: str) -> Inventory | None:
    import json

    rows = db.query("SELECT * FROM inventory WHERE audit_id = ? ORDER BY name", (audit_id,))
    if not rows:
        return None
    contracts = [json.loads(r["detail"]) for r in rows]
    inv = Inventory(
        audit_id=audit_id,
        file_count=len({c["file"] for c in contracts}),
        contract_count=sum(1 for c in contracts if c["kind"] == "contract"),
        interface_count=sum(1 for c in contracts if c["kind"] == "interface"),
        library_count=sum(1 for c in contracts if c["kind"] == "library"),
        function_count=sum(c["function_count"] for c in contracts),
        external_function_count=sum(
            1 for c in contracts for f in c["functions"] if f["external"]
        ),
        state_variable_count=sum(len(c["state_variables"]) for c in contracts),
        contracts=contracts,
        privileged_functions=[f for c in contracts for f in c["functions"] if f["guards"]],
        payable_functions=[f for c in contracts for f in c["functions"] if f["mutability"] == "payable"],
    )
    return inv
