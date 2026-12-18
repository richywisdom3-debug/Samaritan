import json
import pathlib
import sys
import tempfile

sys.path.insert(0, "src")

from samaritan.config import load_settings
from samaritan.core.engine import AuditEngine
from samaritan.database import open_database
from samaritan.reporting import ReportStore

root = pathlib.Path(tempfile.mkdtemp())
settings = load_settings(env={"SAMARITAN_ROOT": str(root)})
settings.ensure_dirs()
db = open_database(settings.paths.db)
engine = AuditEngine(settings, db)
reports = ReportStore(db, engine.findings, settings.paths.reports)

audit = engine.create_audit("Report smoke audit")
engine.repos.ingest_local(audit["id"], pathlib.Path("data/repos/ssv-network"))
run = engine.run(audit["id"])
print("audit status", run["status"], "in", run["duration_ms"], "ms")

findings = engine.findings.list(audit["id"])
print("findings", len(findings))
for finding in findings:
    out = reports.generate_finding(audit["id"], finding.id)
    print("finding report", finding.id, "validation", out["validation"]["ok"],
          "gaps", out["validation"]["gaps"])
    for entry in out["files"]:
        path = pathlib.Path(entry["path"])
        print("   ", entry["format"], entry["version"], path.stat().st_size, "bytes",
              path.name)

audit_out = reports.generate_audit(audit["id"])
for entry in audit_out["files"]:
    path = pathlib.Path(entry["path"])
    print("audit report", entry["format"], path.stat().st_size, "bytes")

print("report rows", len(reports.list(audit["id"])))
sample = reports.list(audit["id"])[0]
html_path = [e for e in audit_out["files"] if e["format"] == "html"][0]["path"]
text = pathlib.Path(html_path).read_text(encoding="utf-8")
print("html has table:", "<table>" in text, "| len", len(text))
md_path = [e for e in audit_out["files"] if e["format"] == "md"][0]["path"]
md = pathlib.Path(md_path).read_text(encoding="utf-8")
print("md unmapped notice:", "UNMAPPED — HUMAN REVIEW REQUIRED" in md)
print(json.dumps(reports.set_review_state(sample["id"], "REVIEWED", "looks fine"), default=str)[:200])
