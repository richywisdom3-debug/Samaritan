import json
import pathlib
import sys
import tempfile

sys.path.insert(0, "src")

from samaritan.config import load_settings
from samaritan.core.engine import AuditEngine
from samaritan.database import open_database

root = pathlib.Path(tempfile.mkdtemp())
settings = load_settings(env={"SAMARITAN_ROOT": str(root)})
settings.ensure_dirs()
db = open_database(settings.paths.db)
engine = AuditEngine(settings, db)
audit = engine.create_audit("fixture audit")
print("audit", audit["id"], audit["status"])
ingest = engine.repos.ingest_local(audit["id"], pathlib.Path("data/repos/ssv-network"))
print("pinned", ingest.commit_sha[:10], "sol files", ingest.sol_file_count)
result = engine.run(audit["id"])
print("status", result["status"], "ms", result["duration_ms"])
for stage in result["stages"]:
    detail = {k: v for k, v in stage["detail"].items() if k != "agents"}
    print(" ", stage["stage"], stage["status"], stage["duration_ms"], detail)
findings = engine.findings.list(audit["id"])
print("findings", len(findings))
for finding in findings[:5]:
    print("  ", finding.id, finding.state, finding.technical_class, finding.file, finding.line_start)
print("status summary", json.dumps(engine.status(), default=str)[:400])
