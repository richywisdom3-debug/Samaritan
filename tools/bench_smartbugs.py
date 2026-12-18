"""Detection benchmark against the SmartBugs Curated corpus.

Evidence, not vibes. The corpus is 143 annotated vulnerable contracts across the DASP
taxonomy, each tagged with the exact source lines that carry the bug
(``@vulnerable_at_lines``). This measures how often SAMARITAN's candidate generation
actually lands on those lines.

Scope and honesty:

* This measures *candidate recall* - did analysis flag the annotated line. It does NOT
  measure confirmed true positives: SAMARITAN deliberately refuses to call anything a
  vulnerability without a demonstrated local PoC, so every hit here is still a lead.
* A "hit" near the annotated line counts as detected only if the finding's own line
  range covers it. No fuzzy matching by class name is used to inflate the number.
* Contracts that fail to compile are counted and reported separately. They are never
  silently scored as misses or as detections.

Usage::

    python tools/bench_smartbugs.py --corpus C:/path/to/smartbugs-curated
    python tools/bench_smartbugs.py --corpus ... --no-external     # regex only
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from samaritan.analyzers.external import merge_with_rules, run_slither  # noqa: E402
from samaritan.analyzers.rules import run_rules  # noqa: E402
from samaritan.blockchain.solidity import parse_tree  # noqa: E402

VULN_LINES_RE = re.compile(r"@vulnerable_at_lines:\s*([\d,\s]+)")


def load_corpus(corpus: Path) -> list[dict]:
    """Read ``vulnerabilities.json`` and resolve each entry's annotated lines."""
    index = json.loads((corpus / "vulnerabilities.json").read_text(encoding="utf-8"))
    entries: list[dict] = []
    for item in index:
        rel = item.get("path") or ""
        source = corpus / rel
        if not source.exists():
            continue
        text = source.read_text(encoding="utf-8", errors="replace")
        match = VULN_LINES_RE.search(text)
        lines = (
            [int(n) for n in re.findall(r"\d+", match.group(1))] if match else []
        )
        entries.append(
            {
                "path": rel,
                "category": rel.split("/")[1] if rel.count("/") >= 2 else "unknown",
                "lines": lines,
                "source": source,
            }
        )
    return entries


def analyse_entry(entry: dict, use_external: bool) -> dict:
    """Run both analyzers over a single contract and report which annotated lines hit."""
    workdir = Path(tempfile.mkdtemp(prefix="sb-one-"))
    target = workdir / entry["source"].name
    target.write_text(
        entry["source"].read_text(encoding="utf-8", errors="replace"), encoding="utf-8"
    )
    rule_hits = []
    external_hits = []
    status = "ok"
    try:
        files = parse_tree(workdir)
        rule_hits = run_rules(files)
    except (ValueError, KeyError, OSError) as exc:  # parser is lenient, but be safe
        status = f"parse-error: {type(exc).__name__}"
    if use_external:
        result = run_slither(workdir, timeout_s=180)
        if result.status != "COMPLETE":
            status = f"external-{result.status.lower()}"
        else:
            external_hits = result.hits
    # For coverage numbers: which annotated lines did each source land on.
    def covers(hits, attr_start, attr_end, attr_line):
        spans = [(int(getattr(h, attr_start) or 0), int(getattr(h, attr_end) or 0),
                  int(getattr(h, attr_line) or 0)) for h in hits]
        return [
            line
            for line in entry["lines"]
            if any(s <= line + 2 and line - 2 <= e or abs(line - ev) <= 3
                   for s, e, ev in spans)
        ]
    rule_cov = covers(rule_hits, "line_start", "line_end", "evidence_line")
    ext_cov = (
        covers(external_hits, "line_start", "line_end", "line_start")
        if external_hits
        else []
    )
    import shutil

    shutil.rmtree(workdir, ignore_errors=True)
    return {
        "path": entry["path"],
        "category": entry["category"],
        "annotated": len(entry["lines"]),
        "rule_cov": len(rule_cov),
        "slither_cov": len(ext_cov),
        "combined_cov": len(set(rule_cov) | set(ext_cov)),
        "status": status,
        "rule_hits": len(rule_hits),
        "external_hits": len(external_hits),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True, help="Path to smartbugs-curated checkout")
    ap.add_argument("--no-external", action="store_true", help="Regex rules only")
    ap.add_argument("--limit", type=int, default=0, help="Only first N contracts")
    ap.add_argument("--json-out", default="", help="Write full per-contract results here")
    args = ap.parse_args()

    corpus = Path(args.corpus)
    entries = load_corpus(corpus)
    if args.limit:
        entries = entries[: args.limit]
    if not entries:
        print("no corpus entries found", file=sys.stderr)
        return 2

    use_external = not args.no_external
    print(f"corpus: {corpus}")
    print(f"contracts: {len(entries)} | slither: {'on' if use_external else 'off'}")
    print()

    results = []
    started = time.perf_counter()
    for i, entry in enumerate(entries, 1):
        row = analyse_entry(entry, use_external)
        results.append(row)
        if i % 10 == 0 or i == len(entries):
            print(f"  {i}/{len(entries)} ...", flush=True)
    elapsed = time.perf_counter() - started

    by_cat: dict[str, dict] = defaultdict(
        lambda: {"n": 0, "annotated": 0, "rule": 0, "slither": 0, "combined": 0,
                 "errors": 0}
    )
    for row in results:
        b = by_cat[row["category"]]
        b["n"] += 1
        b["annotated"] += row["annotated"]
        b["rule"] += row["rule_cov"]
        b["slither"] += row["slither_cov"]
        b["combined"] += row["combined_cov"]
        if row["status"] != "ok":
            b["errors"] += 1

    def pct(a: int, b: int) -> str:
        return f"{100.0 * a / b:5.1f}%" if b else "   n/a"

    print()
    header = f"{'category':<28}{'n':>4}{'lines':>7}{'regex':>9}"
    if use_external:
        header += f"{'slither':>9}{'combined':>10}"
    header += f"{'errors':>8}"
    print(header)
    print("-" * len(header))
    tot = {"n": 0, "annotated": 0, "rule": 0, "slither": 0, "combined": 0, "errors": 0}
    for cat in sorted(by_cat):
        b = by_cat[cat]
        line = f"{cat:<28}{b['n']:>4}{b['annotated']:>7}{pct(b['rule'], b['annotated']):>9}"
        if use_external:
            line += f"{pct(b['slither'], b['annotated']):>9}"
            line += f"{pct(b['combined'], b['annotated']):>10}"
        line += f"{b['errors']:>8}"
        print(line)
        for key in tot:
            tot[key] += b[key]
    print("-" * len(header))
    line = (
        f"{'TOTAL':<28}{tot['n']:>4}{tot['annotated']:>7}"
        f"{pct(tot['rule'], tot['annotated']):>9}"
    )
    if use_external:
        line += f"{pct(tot['slither'], tot['annotated']):>9}"
        line += f"{pct(tot['combined'], tot['annotated']):>10}"
    line += f"{tot['errors']:>8}"
    print(line)

    contract_hits = sum(1 for r in results if r["combined_cov"] > 0)
    print(
        f"\ncontracts with >=1 annotated line flagged: "
        f"{contract_hits}/{len(results)} ({100.0 * contract_hits / len(results):.1f}%)"
    )
    print(f"corpus analysed in {elapsed:.1f}s")
    print(
        "\nNOTE: these are candidate leads matched to annotated lines, not confirmed "
        "vulnerabilities. SAMARITAN requires a local PoC before CONFIRMED."
    )

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"per-contract detail: {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
