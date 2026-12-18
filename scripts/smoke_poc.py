import json
import pathlib
import sys
import tempfile

sys.path.insert(0, "src")

from samaritan.bounty.findings import FindingStore
from samaritan.config import load_settings
from samaritan.core.engine import AuditEngine
from samaritan.database import open_database
from samaritan.verification.poc import PocLab, SCENARIOS

root = pathlib.Path(tempfile.mkdtemp())
settings = load_settings(env={"SAMARITAN_ROOT": str(root)})
settings.ensure_dirs()
db = open_database(settings.paths.db)
engine = AuditEngine(settings, db)
lab = PocLab(settings.paths.artifacts / "poc", engine.findings, sys.executable)

print("engines", json.dumps(lab.engines()))

audit = engine.create_audit("PoC lab audit")
engine.repos.ingest_local(audit["id"], pathlib.Path("data/repos/ssv-network"))
engine.run(audit["id"])

# Every declared scenario must actually demonstrate its consequence.
for scenario in SCENARIOS:
    finding = engine.findings.create(
        audit["id"], title=scenario.title, technical_class=scenario.technical_class,
        file="synthetic", function="scenario", line_start=1,
    )
    result = lab.run(finding.id)
    print(f"{scenario.id:28s} {result['outcome']:18s} {result['duration_ms']:5d}ms "
          f"engine={result['engine']}")

# A class with no validated scenario must be honestly BLOCKED.
unknown = engine.findings.create(
    audit["id"], title="Unknown class", technical_class="non-existent-class",
    file="synthetic", function="x", line_start=1,
)
blocked = lab.run(unknown.id)
print("unknown class ->", blocked["outcome"], "|", blocked["blocked_reason"][:70])

# Demonstrate the lifecycle gate: PoC unlocks LOCALLY_REPRODUCED only after DEMONSTRATED.
demo = engine.findings.create(
    audit["id"], title="tx.origin", technical_class="tx-origin-authorization",
    file="synthetic", function="scenario", line_start=1,
)
lab.run(demo.id)
state = engine.findings.transition(demo.id, "IN_SCOPE", actor="human:richy", reason="in scope")
state = engine.findings.transition(demo.id, "LOCALLY_REPRODUCED", actor="human:richy",
                                   reason="local PoC demonstrated the drain")
print("after demonstrated PoC ->", state.state)
try:
    engine.findings.transition(unknown.id, "LOCALLY_REPRODUCED", actor="human:richy",
                               reason="no PoC")
except Exception as exc:
    print("blocked without PoC ->", type(exc).__name__, str(exc)[:80])
