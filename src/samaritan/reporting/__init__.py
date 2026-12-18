"""Professional report generation: Markdown, HTML, JSON and PDF.

Reports are versioned, never silently overwritten, and validate their own
completeness before export. Every claim in a report is rendered from recorded
database state, so nothing can be fabricated by the renderer.
"""

from __future__ import annotations

import html
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..bounty.findings import Finding, FindingStore
from ..database import Database
from ..errors import NotFoundError, ValidationError
from ..security.paths import safe_slug
from ..security.redaction import contains_secret, redact_text
from ..utils import new_id, sha256_text, utc_now

log = logging.getLogger("samaritan.reporting")

REQUIRED_REPORT_FIELDS = (
    "title",
    "file",
    "function",
    "root_cause",
    "description",
    "remediation",
)

STATUS_BANNERS = {
    "NEW": "UNVERIFIED CANDIDATE — not yet triaged",
    "TRIAGED": "CANDIDATE — triaged, not yet verified",
    "NEEDS_INVESTIGATION": "CANDIDATE — investigation required",
    "IN_SCOPE": "CANDIDATE — asset confirmed in scope",
    "OUT_OF_SCOPE": "EXCLUDED — outside the recorded program scope",
    "LOCALLY_REPRODUCED": "DEMONSTRATED LOCALLY — consequence reproduced",
    "CONFIRMED": "CONFIRMED — reproduced and independently reviewed",
    "FALSE_POSITIVE": "FALSE POSITIVE — retained for the record",
    "DUPLICATE_SUSPECTED": "DUPLICATE SUSPECTED — verify before submission",
    "REPORT_DRAFTED": "DRAFT — human review required",
    "HUMAN_REVIEW_REQUIRED": "HUMAN REVIEW REQUIRED — do not submit as-is",
    "APPROVED_FOR_SUBMISSION": "APPROVED FOR MANUAL SUBMISSION — researcher submits",
    "SUBMITTED": "SUBMITTED — recorded by the researcher",
    "CLOSED": "CLOSED",
}

UNMAPPED_IMPACT = "UNMAPPED — HUMAN REVIEW REQUIRED"


@dataclass
class ValidationResult:
    ok: bool
    gaps: list[str]
    secret_hits: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "gaps": self.gaps, "secret_hits": self.secret_hits}


def validate_finding(
    finding: Finding,
    evidence: list[dict[str, Any]],
    poc_runs: list[dict[str, Any]] | None = None,
) -> ValidationResult:
    """Check a finding is complete enough to present as a report.

    ``poc_runs`` is the finding's recorded PoC history. When omitted, the
    reproduction check is skipped (pure field validation); callers that render a
    report pass the store's history so a claimed reproduction must be backed by a
    DEMONSTRATED run.
    """
    gaps: list[str] = []
    for field_name in REQUIRED_REPORT_FIELDS:
        if not str(getattr(finding, field_name, "") or "").strip():
            gaps.append(f"missing {field_name}")
    if finding.line_start is None:
        gaps.append("missing verified line range")
    if not finding.impact_label:
        gaps.append("impact mapping unresolved")
    if finding.state in {"CONFIRMED", "LOCALLY_REPRODUCED"} and not evidence:
        gaps.append("no evidence attached")
    # A report that claims reproduction without a DEMONSTRATED local PoC run is
    # contradicting the evidence gate; make completeness say so instead of passing.
    if (
        finding.state in {"CONFIRMED", "LOCALLY_REPRODUCED"}
        and poc_runs is not None
        and not any(str(run.get("outcome", "")) == "DEMONSTRATED" for run in poc_runs)
    ):
        gaps.append("state claims reproduction but no DEMONSTRATED local PoC run is recorded")
    # An empty impact snapshot reference means the policy mapping cannot be traced.
    if finding.impact_label and not finding.impact_snapshot_id:
        gaps.append("impact mapping has no policy snapshot reference")
    blob = " ".join(
        str(getattr(finding, field_name, "") or "") for field_name in REQUIRED_REPORT_FIELDS
    )
    secret_hits = []
    if contains_secret(blob):
        secret_hits.append("finding text appears to contain a secret")
    for item in evidence:
        if contains_secret(str(item.get("label", ""))):
            secret_hits.append(f"evidence label looks like a secret: {item.get('label')}")
    return ValidationResult(ok=not gaps and not secret_hits, gaps=gaps, secret_hits=secret_hits)


def _line_range(finding: Finding) -> str:
    if finding.line_start and finding.line_end and finding.line_end != finding.line_start:
        return f"L{finding.line_start}–L{finding.line_end}"
    if finding.line_start:
        return f"L{finding.line_start}"
    return "unverified"


def _impact_block(finding: Finding) -> str:
    if not finding.impact_label:
        return UNMAPPED_IMPACT
    severity = f" ({finding.impact_severity})" if finding.impact_severity else ""
    return f"{finding.impact_label}{severity}"


def _lookup_snapshot(db: Database, snapshot_id: str) -> dict[str, Any] | None:
    if not snapshot_id:
        return None
    return db.query_one("SELECT * FROM policy_snapshots WHERE id = ?", (snapshot_id,))


def _program_label(db: Database, audit: dict[str, Any]) -> str:
    """Resolve the program name for the report header.

    `audits.program_id` holds a policy-snapshot id, not a display name; printing it
    raw puts a meaningless `pol_...` in front of a reader. Resolve the recorded
    program name and fall back to the recorded value only when nothing better
    exists.
    """
    snapshot_id = str(audit.get("program_id") or "")
    if not snapshot_id:
        return "not recorded"
    snapshot = _lookup_snapshot(db, snapshot_id)
    if snapshot:
        try:
            payload = json.loads(snapshot.get("payload") or "{}")
        except (json.JSONDecodeError, TypeError):
            payload = {}
        name = str(payload.get("name") or "").strip()
        platform = str(payload.get("platform") or "").strip()
        if name:
            return f"{name} ({platform})" if platform else name
    return f"policy snapshot {snapshot_id}"


def render_finding_markdown(
    db: Database,
    findings_store: FindingStore,
    audit: dict[str, Any],
    finding: Finding,
    include_raw_poc: bool = True,
    images: list[dict[str, Any]] | None = None,
    images_data: list[tuple[dict[str, Any], str]] | None = None,
) -> str:
    images = images or []
    images_data = images_data or []
    evidence = findings_store.evidence_for(finding.id)
    poc = findings_store.poc_runs(finding.id)
    snapshot = _lookup_snapshot(db, finding.impact_snapshot_id)
    reviews = findings_store.reviews(finding.id)
    transitions = findings_store.transitions(finding.id)
    validation = validate_finding(finding, evidence, poc_runs=poc)

    lines: list[str] = []
    lines.append(f"# {finding.title}")
    lines.append("")
    lines.append(f"> **Status:** {STATUS_BANNERS.get(finding.state, finding.state)}")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Finding ID | `{finding.id}` |")
    lines.append(f"| Audit ID | `{finding.audit_id}` |")
    lines.append(f"| Audit | {audit.get('name', '')} |")
    lines.append(f"| Platform / program | {_program_label(db, audit)} |")
    lines.append(f"| Repository | {audit.get('repository_url') or 'not recorded'} |")
    lines.append(f"| Commit | `{audit.get('commit_sha') or 'not recorded'}` |")
    lines.append(f"| Asset scope | {finding.scope_decision_id or 'not evaluated'} |")
    lines.append(f"| File | `{finding.file or 'n/a'}` |")
    lines.append(f"| Function | `{finding.function or 'n/a'}` |")
    lines.append(f"| Lines | {_line_range(finding)} |")
    lines.append(f"| Technical class | {finding.technical_class or 'unclassified'} |")
    lines.append(f"| Severity | {finding.severity} (technical) / {finding.impact_severity or 'unmapped'} (policy) |")
    lines.append(f"| Confidence | {finding.confidence} |")
    lines.append(f"| Program impact | {_impact_block(finding)} |")
    lines.append(f"| Policy snapshot | {finding.impact_snapshot_id or 'n/a'} |")
    lines.append("")
    if snapshot:
        lines.append(
            f"Policy snapshot v{snapshot['version']} retrieved {snapshot['retrieved_at']} "
            f"from {snapshot['source_url']} (status {snapshot['status']})."
        )
        lines.append("")

    lines.append("## Executive summary")
    lines.append("")
    lines.append(finding.description or "_No summary recorded._")
    lines.append("")
    lines.append("## Root cause")
    lines.append("")
    lines.append(finding.root_cause or "_Not established._")
    lines.append("")
    lines.append("## Preconditions and required privileges")
    lines.append("")
    lines.append(finding.preconditions or "_Not documented — treat as unproven._")
    lines.append("")
    lines.append("## Reproduction and evidence")
    lines.append("")
    if poc:
        for run in poc:
            lines.append(
                f"- `{run['command']}` → {run['outcome']} (exit {run['exit_code']}, "
                f"{run['duration_ms']} ms) on {run['created_at']}"
            )
    else:
        lines.append("- No local PoC has been executed for this finding.")
    lines.append("")
    if evidence:
        lines.append("| Evidence | Kind | SHA-256 |")
        lines.append("| --- | --- | --- |")
        for item in evidence:
            lines.append(f"| {item['label']} | {item['kind']} | `{item['sha256'][:16]}…` |")
    else:
        lines.append("_No evidence attached._")
    lines.append("")
    if images:
        lines.append("### Attached pictures")
        lines.append("")
        for image in images:
            lines.append(
                f"- {image['label']} — {image['filename']} "
                f"({image['width']}x{image['height']}, {image['size']} bytes, "
                f"`sha256:{image['sha256'][:16]}…`)"
            )
        lines.append("")
        if images_data:
            for image, encoded in images_data:
                lines.append(f"![{image['label']}]({encoded})")
                lines.append("")
        else:
            lines.append(
                "_Picture files are referenced by digest above but could not be embedded "
                "in this format._"
            )
            lines.append("")
    if include_raw_poc and poc:
        raw = db.query(
            "SELECT stdout, stderr FROM poc_runs WHERE finding_id = ? ORDER BY created_at DESC LIMIT 1",
            (finding.id,),
        )
        if raw:
            lines.append("### Most recent PoC output")
            lines.append("")
            lines.append("```text")
            lines.append((raw[0]["stdout"] or "")[-4000:])
            if raw[0]["stderr"]:
                lines.append("--- stderr ---")
                lines.append((raw[0]["stderr"] or "")[-2000:])
            lines.append("```")
            lines.append("")

    lines.append("## Impact")
    lines.append("")
    if finding.impact_label:
        lines.append(f"Exact program impact wording: **{finding.impact_label}**")
        lines.append("")
        lines.append(
            "The mapping above is taken verbatim from the recorded policy snapshot. Any "
            "demonstrated consequence that exceeds it must be re-mapped before submission."
        )
    else:
        lines.append(
            "No exact program impact has been established. `NO_VALID_PROGRAM_IMPACT_MAPPING` "
            "applies until a reviewer maps a demonstrated consequence to official wording."
        )
    lines.append("")
    lines.append("## Remediation")
    lines.append("")
    lines.append(finding.remediation or "_No remediation proposed._")
    lines.append("")
    lines.append("## Reviewer decisions")
    lines.append("")
    if reviews:
        for review in reviews:
            lines.append(
                f"- {review['created_at']} — {review['reviewer']}: **{review['verdict']}** — "
                f"{review['rationale']}"
            )
    else:
        lines.append("- No independent review recorded.")
    lines.append("")
    lines.append("## State history")
    lines.append("")
    for transition in transitions:
        lines.append(
            f"- {transition['created_at']}: {transition['from_state'] or '∅'} → "
            f"{transition['to_state']} by {transition['actor']} ({transition['reason']})"
        )
    lines.append("")
    lines.append("## Report completeness")
    lines.append("")
    if validation.ok:
        lines.append("All required fields are present and no secret material was detected.")
    else:
        lines.append("This report is **incomplete** and must not be submitted:")
        for gap in validation.gaps:
            lines.append(f"- {gap}")
        for hit in validation.secret_hits:
            lines.append(f"- SECRET RISK: {hit}")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "Generated by SAMARITAN. Bounty reports are never submitted automatically: the "
        "researcher must review and submit personally."
    )
    return "\n".join(lines)


def render_audit_markdown(
    db: Database,
    findings_store: FindingStore,
    audit: dict[str, Any],
    findings: list[Finding],
    inventory: dict[str, Any] | None,
    run_metrics: dict[str, Any] | None = None,
) -> str:
    by_state: dict[str, int] = {}
    for finding in findings:
        by_state[finding.state] = by_state.get(finding.state, 0) + 1
    by_class: dict[str, int] = {}
    for finding in findings:
        by_class[finding.technical_class or "unclassified"] = by_class.get(
            finding.technical_class or "unclassified", 0
        ) + 1

    lines = [
        f"# Audit report — {audit.get('name', audit['id'])}",
        "",
        f"- Audit ID: `{audit['id']}`",
        f"- Status: **{audit['status']}**",
        f"- Repository: {audit.get('repository_url') or 'not recorded'}",
        f"- Pinned commit: `{audit.get('commit_sha') or 'not recorded'}`",
        f"- Created: {audit['created_at']}",
        f"- Findings: {len(findings)}",
        "",
        "## Scope and policy",
        "",
    ]
    snapshot_id = audit.get("program_id") or ""
    snapshot = _lookup_snapshot(db, snapshot_id)
    if snapshot:
        payload = json.loads(snapshot["payload"])
        lines.append(f"- Program: {payload.get('name', 'unknown')}")
        lines.append(f"- Policy snapshot: `{snapshot['id']}` v{snapshot['version']}")
        lines.append(f"- Retrieved: {snapshot['retrieved_at']} from {snapshot['source_url']}")
        lines.append(f"- Snapshot status: {snapshot['status']}")
        if payload.get("assets"):
            lines.append(f"- In-scope assets recorded: {len(payload['assets'])}")
    else:
        lines.append("- No program policy snapshot is attached to this audit.")
    lines.append("")
    lines.append("## Methodology and tooling")
    lines.append("")
    lines.append(
        "- Deterministic Solidity structural parsing (pragma, imports, inheritance, functions, "
        "state, modifiers) with exact line spans."
    )
    lines.append("- Conservative offline rule set; every hit requires independent verification.")
    lines.append("- Local PoC execution only; no live target was contacted and no transaction "
                 "was broadcast.")
    lines.append("- AI assistance is optional and disabled unless a provider is configured.")
    lines.append("")
    if inventory:
        lines.extend(
            [
                "## Analysed components",
                "",
                f"- Files: {inventory.get('file_count', 0)}",
                f"- Contracts: {inventory.get('contract_count', 0)}",
                f"- Interfaces: {inventory.get('interface_count', 0)}",
                f"- Libraries: {inventory.get('library_count', 0)}",
                f"- Functions: {inventory.get('function_count', 0)} "
                f"({inventory.get('external_function_count', 0)} externally reachable)",
                f"- Access-controlled entry points: {len(inventory.get('privileged_functions', []))}",
                f"- State variables: {inventory.get('state_variable_count', 0)}",
                "",
            ]
        )
        pragmas = inventory.get("pragmas") or {}
        if pragmas:
            lines.append("Solidity pragmas:")
            lines.append("")
            for pragma, count in sorted(pragmas.items(), key=lambda kv: -kv[1]):
                lines.append(f"- `{pragma}` × {count}")
            lines.append("")
    lines.append("## Findings by state")
    lines.append("")
    lines.append("| State | Count |")
    lines.append("| --- | --- |")
    for state, count in sorted(by_state.items()):
        lines.append(f"| {state} | {count} |")
    lines.append("")
    lines.append("## Findings by technical class")
    lines.append("")
    lines.append("| Class | Count |")
    lines.append("| --- | --- |")
    for klass, count in sorted(by_class.items()):
        lines.append(f"| {klass} | {count} |")
    lines.append("")
    lines.append("## Finding index")
    lines.append("")
    lines.append("| ID | State | Class | Location | Title |")
    lines.append("| --- | --- | --- | --- | --- |")
    for finding in findings:
        lines.append(
            f"| `{finding.id}` | {finding.state} | {finding.technical_class or '-'} | "
            f"`{finding.file}` {_line_range(finding)} | {finding.title.replace('|', '/')} |"
        )
    lines.append("")
    if run_metrics:
        lines.append("## Measurements")
        lines.append("")
        for key, value in run_metrics.items():
            lines.append(f"- {key}: {value}")
        lines.append("")
    lines.append("## Limitations")
    lines.append("")
    lines.append(
        "- Deterministic rules only identify patterns; a hit is not a vulnerability."
    )
    lines.append(
        "- No live deployment was tested, so source-to-deployment correspondence is unverified."
    )
    lines.append(
        "- Severity and bounty impact remain unresolved until a demonstrated consequence is "
        "mapped to exact program wording by a human reviewer."
    )
    lines.append("")
    return "\n".join(lines)


def markdown_to_html(markdown_text: str, title: str) -> str:
    """A deliberately small Markdown renderer covering the constructs we emit."""

    def inline(text: str) -> str:
        escaped = html.escape(text)
        escaped = _inline_code(escaped)
        escaped = _bold(escaped)
        return escaped

    out: list[str] = []
    in_code = False
    in_table = False
    for raw in markdown_text.split("\n"):
        line = raw.rstrip()
        if line.startswith("```"):
            if in_code:
                out.append("</code></pre>")
                in_code = False
            else:
                out.append('<pre class="code"><code>')
                in_code = True
            continue
        if in_code:
            out.append(html.escape(line))
            continue
        if line.startswith("| ") and "|" in line[1:]:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if set("".join(cells)) <= {"-", " ", ":"}:
                continue
            if not in_table:
                out.append("<table>")
                in_table = True
                out.append(
                    "<tr>" + "".join(f"<th>{inline(c)}</th>" for c in cells) + "</tr>"
                )
            else:
                out.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if line.startswith("### "):
            out.append(f"<h3>{inline(line[4:])}</h3>")
        elif line.startswith("## "):
            out.append(f"<h2>{inline(line[3:])}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{inline(line[2:])}</h1>")
        elif line.startswith("> "):
            out.append(f"<blockquote>{inline(line[2:])}</blockquote>")
        elif line.startswith("- "):
            out.append(f"<li>{inline(line[2:])}</li>")
        elif line in {"---", "***"}:
            out.append("<hr>")
        elif not line:
            out.append("")
        else:
            out.append(f"<p>{inline(line)}</p>")
    if in_table:
        out.append("</table>")
    if in_code:
        out.append("</code></pre>")
    body = "\n".join(out)
    body = body.replace("<li>", "<ul><li>").replace("</li>\n<p>", "</li></ul>\n<p>")
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title>"
        "<style>"
        "body{font:15px/1.6 -apple-system,Segoe UI,Roboto,sans-serif;max-width:920px;"
        "margin:2.5rem auto;padding:0 1.25rem;color:#111;background:#fff}"
        "h1{font-size:1.9rem;border-bottom:2px solid #111;padding-bottom:.4rem}"
        "h2{margin-top:2rem;font-size:1.3rem}blockquote{border-left:4px solid #b00;"
        "background:#fff5f5;margin:1rem 0;padding:.6rem 1rem;font-weight:600}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0;font-size:.92rem}"
        "th,td{border:1px solid #ccc;padding:.45rem .6rem;text-align:left;vertical-align:top}"
        "th{background:#f2f2f2}pre.code{background:#0f172a;color:#e2e8f0;padding:1rem;"
        "overflow:auto;font-size:.85rem;border-radius:6px}"
        "code{background:#f1f5f9;padding:.1rem .3rem;border-radius:3px;font-size:.9em}"
        "pre code{background:none;padding:0}"
        "ul{padding-left:1.4rem}"
        "</style></head><body>" + body + "</body></html>"
    )


def _inline_code(text: str) -> str:
    parts = text.split("`")
    return "".join(
        f"<code>{p}</code>" if index % 2 else p for index, p in enumerate(parts)
    )


def _bold(text: str) -> str:
    parts = text.split("**")
    return "".join(
        f"<strong>{p}</strong>" if index % 2 else p for index, p in enumerate(parts)
    )


class ReportStore:
    def __init__(
        self,
        db: Database,
        findings_store: FindingStore,
        reports_dir: Path,
        images_store: Any | None = None,
    ) -> None:
        self.db = db
        self.findings = findings_store
        self.reports_dir = Path(reports_dir)
        self.images_store = images_store

    def _images_for(self, finding_id: str) -> tuple[list[dict[str, Any]], list[tuple[dict[str, Any], str]]]:
        """Return attachment rows plus (row, data-uri) pairs for embedding.

        A picture that fails its integrity check is reported as a row but is never
        embedded, so a tampered file cannot silently enter a report.
        """
        if self.images_store is None:
            return [], []
        rows = self.images_store.list_for_finding(finding_id)
        result: list[tuple[dict[str, Any], str]] = []
        for row in rows:
            try:
                result.append((row, self.images_store.data_uri(row["id"])))
            except Exception as exc:  # noqa: BLE001 - a broken file must not break the report
                # Keep the row (it is listed) but never embed a file that failed its
                # integrity check; record why so the omission is visible.
                log.warning("attachment %s not embedded: %s", row.get("id"), exc)
                continue
        return rows, result

    def _next_version(self, audit_id: str, finding_id: str | None, kind: str, fmt: str) -> int:
        row = self.db.query_one(
            "SELECT MAX(version) AS v FROM reports WHERE audit_id = ? AND kind = ? AND format = ? "
            "AND COALESCE(finding_id,'') = COALESCE(?,'')",
            (audit_id, kind, fmt, finding_id),
        )
        return ((row or {}).get("v") or 0) + 1

    def _write(self, audit_id: str, finding_id: str | None, kind: str, fmt: str, content: str) -> dict[str, Any]:
        version = self._next_version(audit_id, finding_id, kind, fmt)
        folder = self.reports_dir / safe_slug(audit_id, "audit") / safe_slug(kind, "report")
        folder.mkdir(parents=True, exist_ok=True)
        stem = safe_slug(finding_id or kind, "report")
        path = folder / f"{stem}.v{version}.{fmt}"
        data = content.encode("utf-8") if isinstance(content, str) else content
        path.write_bytes(data)
        digest = sha256_text(content if isinstance(content, str) else data.decode("latin-1"))
        report_id = new_id("rpt")
        self.db.insert(
            "reports",
            {
                "id": report_id,
                "audit_id": audit_id,
                "finding_id": finding_id,
                "kind": kind,
                "version": version,
                "format": fmt,
                "path": str(path),
                "sha256": digest,
                "created_at": utc_now(),
                "review_state": "DRAFT",
                "note": "",
            },
        )
        self.db.record_event(
            "report", report_id, "generated",
            {"kind": kind, "format": fmt, "version": version, "path": str(path)},
            audit_id=audit_id,
        )
        return {
            "id": report_id,
            "kind": kind,
            "format": fmt,
            "version": version,
            "path": str(path),
            "sha256": digest,
        }

    def generate_finding(
        self, audit_id: str, finding_id: str, formats: tuple[str, ...] = ("md", "html", "json", "pdf")
    ) -> dict[str, Any]:
        audit = self.db.require("audits", audit_id)
        finding = self.findings.get(finding_id)
        if finding.audit_id != audit_id:
            raise ValidationError("Finding does not belong to this audit")
        evidence = self.findings.evidence_for(finding_id)
        # The report's completeness check must see the recorded PoC history too,
        # otherwise a finding claiming reproduction renders as "valid" with no
        # demonstrated run.
        poc_history = self.findings.poc_runs(finding_id)
        validation = validate_finding(finding, evidence, poc_runs=poc_history)
        image_rows, image_data = self._images_for(finding_id)
        markdown_text = render_finding_markdown(
            self.db, self.findings, audit, finding,
            images=image_rows, images_data=image_data,
        )
        outputs: dict[str, Any] = {
            "validation": validation.to_dict(),
            "images": len(image_rows),
            "files": [],
        }
        for fmt in formats:
            if fmt == "md":
                outputs["files"].append(
                    self._write(audit_id, finding_id, "finding", "md", markdown_text)
                )
            elif fmt == "html":
                outputs["files"].append(
                    self._write(
                        audit_id, finding_id, "finding", "html",
                        markdown_to_html(markdown_text, finding.title),
                    )
                )
            elif fmt == "json":
                payload = {
                    "finding": finding.to_dict(),
                    "evidence": evidence,
                    "attachments": image_rows,
                    "poc_runs": self.findings.poc_runs(finding_id),
                    "reviews": self.findings.reviews(finding_id),
                    "transitions": self.findings.transitions(finding_id),
                    "validation": validation.to_dict(),
                    "generated_at": utc_now(),
                    "notice": "Generated by SAMARITAN. Human review is required before submission.",
                }
                outputs["files"].append(
                    self._write(
                        audit_id, finding_id, "finding", "json",
                        json.dumps(payload, indent=2, default=str),
                    )
                )
            elif fmt == "pdf":
                pdf_path = self._write_pdf(audit_id, finding_id, finding.title, markdown_text)
                outputs["files"].append(pdf_path)
            else:
                raise ValidationError(f"Unsupported report format: {fmt}")
        return outputs

    def generate_audit(
        self,
        audit_id: str,
        formats: tuple[str, ...] = ("md", "html", "json"),
        run_metrics: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        audit = self.db.require("audits", audit_id)
        findings = self.findings.list(audit_id)
        from ..core.inventory import load_inventory

        inventory = load_inventory(self.db, audit_id)
        markdown_text = render_audit_markdown(
            self.db, self.findings, audit, findings,
            inventory.to_dict() if inventory else None, run_metrics,
        )
        outputs: dict[str, Any] = {"files": []}
        for fmt in formats:
            if fmt == "md":
                outputs["files"].append(self._write(audit_id, None, "audit", "md", markdown_text))
            elif fmt == "html":
                outputs["files"].append(
                    self._write(
                        audit_id, None, "audit", "html",
                        markdown_to_html(markdown_text, f"Audit {audit_id}"),
                    )
                )
            elif fmt == "json":
                payload = {
                    "audit": audit,
                    "findings": [f.to_dict() for f in findings],
                    "inventory": inventory.to_dict() if inventory else None,
                    "metrics": run_metrics or {},
                    "generated_at": utc_now(),
                }
                outputs["files"].append(
                    self._write(
                        audit_id, None, "audit", "json",
                        json.dumps(payload, indent=2, default=str),
                    )
                )
            elif fmt == "pdf":
                outputs["files"].append(
                    self._write_pdf(audit_id, None, f"Audit {audit.get('name', audit_id)}", markdown_text)
                )
            else:
                raise ValidationError(f"Unsupported report format: {fmt}")
        return outputs

    def _write_pdf(self, audit_id: str, finding_id: str | None, title: str, markdown_text: str) -> dict[str, Any]:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

        version = self._next_version(audit_id, finding_id, "finding" if finding_id else "audit", "pdf")
        folder = self.reports_dir / safe_slug(audit_id, "audit") / safe_slug(
            "finding" if finding_id else "audit", "report"
        )
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{safe_slug(finding_id or 'audit', 'report')}.v{version}.pdf"
        styles = getSampleStyleSheet()
        doc = SimpleDocTemplate(
            str(path), pagesize=A4, title=redact_text(title),
            leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
        )
        story: list[Any] = []
        in_code = False
        code_buffer: list[str] = []

        def flush_code() -> None:
            nonlocal code_buffer
            if code_buffer:
                text = "<br/>".join(html.escape(line) for line in code_buffer[-80:])
                story.append(Paragraph(f'<font face="Courier" size="7">{text}</font>', styles["Code"]))
                story.append(Spacer(1, 4))
                code_buffer = []

        for raw in redact_text(markdown_text).split("\n"):
            line = raw.rstrip()
            if line.startswith("```"):
                if in_code:
                    flush_code()
                in_code = not in_code
                continue
            if in_code:
                code_buffer.append(line)
                continue
            if not line:
                story.append(Spacer(1, 3))
                continue
            if line.startswith("| ") and "|" in line[1:]:
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                if set("".join(cells)) <= {"-", " ", ":"}:
                    continue
                story.append(Paragraph(html.escape(" · ".join(cells)), styles["BodyText"]))
                continue
            if line.startswith("### "):
                story.append(Paragraph(html.escape(line[4:]), styles["Heading3"]))
            elif line.startswith("## "):
                story.append(Paragraph(html.escape(line[3:]), styles["Heading2"]))
            elif line.startswith("# "):
                story.append(Paragraph(html.escape(line[2:]), styles["Heading1"]))
            elif line.startswith(("- ", "> ")):
                story.append(Paragraph("• " + html.escape(line[2:]), styles["BodyText"]))
            elif line in {"---", "***"}:
                story.append(Spacer(1, 6))
            else:
                story.append(Paragraph(html.escape(line), styles["BodyText"]))
        flush_code()
        doc.build(story)
        data = path.read_bytes()
        digest = sha256_text(data.decode("latin-1"))
        report_id = new_id("rpt")
        kind = "finding" if finding_id else "audit"
        self.db.insert(
            "reports",
            {
                "id": report_id,
                "audit_id": audit_id,
                "finding_id": finding_id,
                "kind": kind,
                "version": version,
                "format": "pdf",
                "path": str(path),
                "sha256": digest,
                "created_at": utc_now(),
                "review_state": "DRAFT",
                "note": "",
            },
        )
        return {
            "id": report_id, "kind": kind, "format": "pdf", "version": version,
            "path": str(path), "sha256": digest,
        }

    def list(self, audit_id: str | None = None) -> list[dict[str, Any]]:
        if audit_id:
            return self.db.query(
                "SELECT * FROM reports WHERE audit_id = ? ORDER BY created_at DESC", (audit_id,)
            )
        return self.db.query("SELECT * FROM reports ORDER BY created_at DESC")

    def set_review_state(self, report_id: str, state: str, note: str = "") -> dict[str, Any]:
        if state not in {"DRAFT", "REVIEWED", "REJECTED"}:
            raise ValidationError(f"Unknown report review state: {state!r}")
        row = self.db.query_one("SELECT * FROM reports WHERE id = ?", (report_id,))
        if row is None:
            raise NotFoundError(f"Report not found: {report_id}")
        self.db.execute(
            "UPDATE reports SET review_state = ?, note = ? WHERE id = ?",
            (state, redact_text(note), report_id),
        )
        return self.db.require("reports", report_id)
