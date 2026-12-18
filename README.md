# SAMARITAN

**Local-first Web3 security research workspace for authorized bug-bounty work.**

SAMARITAN keeps the whole research workflow in one place: versioned program policy and
scope, pinned source code, static analysis, local proof-of-concept execution, finding
triage, evidence tracking, and professional report generation. It runs on your machine,
against source you already hold, and it never contacts a live deployment or submits a
report for you.

The guiding rule is simple:

> A static-analysis hit is a **candidate lead**. Nothing is called a confirmed
> vulnerability until a local PoC demonstrates the consequence and the impact is mapped
> to the program's exact wording.

---

## Why it exists

Bug-bounty research fails in predictable ways:

- Program rules are scraped once, then drift out of date.
- Scope is assumed instead of checked, so work is wasted on out-of-scope assets.
- A Slither warning is treated as a finding, and the report collapses under triage.
- Evidence is scattered across terminals, notes, and screenshots.
- A report is written from memory instead of from a reproducible PoC.

SAMARITAN makes each of those steps explicit and auditable. Every state change is stored
in SQLite, and every claim is tied to recorded evidence.

---

## What it does

| Area | Capability |
| --- | --- |
| **Program intelligence** | Captures Immunefi program pages as immutable, hash-stamped snapshots. Parses impacts, assets, reward tiers, known issues, prior audits, KYC, prohibited activities, and out-of-scope rules. |
| **Research gate** | Seven mandatory, evidence-backed research items per program. The gate refuses to call a program "researched" until manual review, unresolved areas, and impact mapping are recorded. |
| **Scope enforcement** | An asset must be explicitly listed to be considered in scope. Unlisted assets return `UNCLEAR_REQUIRES_HUMAN_REVIEW` instead of being assumed allowed. |
| **Source analysis** | Deterministic regex/AST-lite rules, plus optional Slither compilation with exact-pin compiler selection and explicit failure states. |
| **PoC lab** | Runs Foundry and Python harnesses in a sanitized, timeout-bounded, output-capped sandbox. A result is `DEMONSTRATED` only from an explicit harness marker, never from an exit code. |
| **Finding lifecycle** | State machine from candidate to triaged, with evidence, transitions, and human review. Agents can propose; they cannot confirm or submit. |
| **Reporting** | Versioned Markdown, HTML, JSON, and PDF reports with a recorded SHA-256 and a completeness validator that flags missing impact mapping. |
| **Web workspace** | FastAPI + Jinja UI with a first-launch guided tutorial, dashboard, program/audit/finding/report pages, and a local console. Loopback only. |

---

## Safety model

- **No live-target testing.** No capability exists to contact a deployment; enabling it is refused.
- **No automatic submission.** Reports are generated for human review and manual submission only.
- **No automatic publication.** Nothing leaves the machine unless a human moves it.
- **Local network only.** The server binds to `127.0.0.1`.
- **Credentials are never stored.** API keys are read from environment variables and never returned by the API.

The scope gate and research gate exist so the tool cannot quietly talk itself into
treating unverified work as finished.

---

## Quick start

Requirements: Python 3.11+ (tested on 3.14), Windows/PowerShell or a POSIX shell.

```powershell
# From the repository root
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

Initialize the workspace and start the local app:

```powershell
$env:PYTHONPATH = "src"
python -m samaritan init
python -m samaritan serve
```

Open `http://127.0.0.1:8420`. On first launch, the guided tutorial walks through the
real interface and can be skipped or restarted later from **Config → Onboarding**.

The CLI is also the primary interface:

```powershell
python -m samaritan --help
python -m samaritan program --help
python -m samaritan audit --help
python -m samaritan report --help
```

---

## Core workflow

1. **Capture a program policy** from Immunefi (or import a local snapshot).
2. **Complete the research gate**: terms, impacts, restrictions, repository, manual
   review, unresolved areas, and validated impact mapping.
3. **Pin the source** at a specific commit and run the scope gate before analysis.
4. **Analyze**: deterministic rules first, Slither when explicitly enabled.
5. **Triage** candidates by hand and discard the noise.
6. **Reproduce** promising leads in the local PoC lab.
7. **Map impact** to the program's exact wording.
8. **Generate a report** in Markdown/HTML/JSON/PDF and review it.

A program is never described as "researched" because a page was scraped. The gate
records who reviewed what, with evidence.

---

## Analysis layers

| Layer | What it does | Network? |
| --- | --- | --- |
| Source rules (`analyzers/rules.py`) | Regex/AST-lite pattern rules over parsed sources | No |
| Compiled analysis (`analyzers/external.py`) | Slither compiles the contract and reasons over AST, data-flow, and storage layout | No |

Compiled analysis is **off by default** because it executes a third-party tool. Enable it
per workspace:

```powershell
$env:SAMARITAN_ALLOW_EXTERNAL_ANALYZERS = "true"
$env:SAMARITAN_ANALYZER_TIMEOUT_S = "600"
```

When disabled, the analysis stage records `status: DISABLED` rather than silently
reporting reduced coverage as a clean result.

### Toolchain

```powershell
pip install "slither-analyzer==0.11.6" solc-select
solc-select install 0.8.24 0.4.26 0.4.25 0.4.24 0.4.19 0.4.9 0.5.17 0.6.12 0.7.6
```

`run_slither` reads every `pragma solidity` under the target and picks the installed
compiler that satisfies **all** of them (including exact pins such as `0.4.9`). If no
installed compiler satisfies the pragmas, the run fails with that sentence, because a
version mismatch would otherwise look identical to "no findings".

---

## Program intelligence and research gate

Immunefi policy snapshots preserve the raw retrieved HTML (`policy_sources`) and parse
enriched structured terms: impacts, assets/repositories, reward tiers (range and fixed),
known issues with resolved page text, prior audits, KYC, Responsible Publication category,
prohibited activities, and out-of-scope rules. A parser upgrade over identical raw content
creates a new snapshot version rather than mutating the old one.

```powershell
python -m samaritan program research-source --snapshot <id> `
  --title "Immunefi Rules" --url https://immunefi.com/rules/ --source-type platform_rule
python -m samaritan program research-record --snapshot <id> `
  --item manual_code_review --status UNDER_INVESTIGATION --evidence "..."
python -m samaritan program research-gate --snapshot <id>
```

The gate exits non-zero and returns `PROGRAM_RESEARCH_INCOMPLETE` until every item is
recorded with a verified status and evidence, all parsed policy basics are present, and
the raw policy source is stored. It never infers manual code review from a successful
parser run.

Equivalent endpoints: `GET /api/programs/{id}/research-gate`,
`GET /api/programs/{id}/research-sources`, `POST /api/programs/{id}/research/record`,
`POST /api/programs/{id}/research/source`.

Research dossiers and the evidence ledger live under `docs/research/`.

---

## Proof-of-concept lab

The PoC lab runs each reproduction in a fresh directory under the artifact root with:

- a sanitized environment,
- a hard timeout (`poc_timeout_s`, default 300s),
- capped output,
- an advisory memory budget.

An outcome becomes `DEMONSTRATED` only when the harness emits its explicit result
marker. Exit codes and model output are never treated as proof.

---

## Reporting

Reports are versioned artifacts, never overwritten. Each has:

- a format (`md`, `html`, `json`, `pdf`),
- a recorded SHA-256,
- a review state,
- a validation result that lists missing fields instead of pretending a partial report is final.

Download them from the Reports page or directly:

```text
GET /api/reports/{report_id}/download
```

---

## First-launch onboarding tutorial

On first launch (until completed or skipped), the real web app shows a guided overlay
with 10 steps pointing to actual interface elements: dashboard cards, capability status,
navigation, audit form, Programs policy panel, PoC engine panel, Findings/Reports, and
Config safety controls.

It supports Previous/Next, Skip, Pause & close (Esc), keyboard Left/Right, a progress bar,
Beginner/Advanced modes, optional technical detail in either mode, background-inert focus
containment, a `<noscript>` notice, and a completion screen. The safe demonstration is
fixed sample data, explicitly labelled simulated; it does not scan or create findings.

Progress, mode, pause/resume, completion, and skip are stored in SQLite
(`onboarding_state`), so restarting resumes where you left off. **Config → Onboarding →
Restart Tutorial** restores first-launch display.

---

## Truthfulness guarantees

- Missing toolchain → `UNAVAILABLE`; compiler/tool error → `FAILED` with the tool's own
  error line; timeout → `TIMEOUT`. Never a silent pass.
- Slither analysing **zero contracts** is reported as a failure, not an empty clean result.
- Slither crashing in SlithIR generation on old sources is retried once with IR-dependent
  detectors excluded, and the detail string says so.
- Compiler findings are appended to regex hits, never used to delete them.
- Corroboration raises confidence and is recorded, but never promotes a finding to `CONFIRMED`.
- A finding without a reproducible PoC and exact impact mapping is reported as a lead,
  not as a confirmed vulnerability.

---

## Measured detection rate

Corpus: [smartbugs-curated](https://github.com/smartbugs/smartbugs-curated) (143 contracts,
222 annotated vulnerable lines).

```powershell
python tools/bench_smartbugs.py --corpus <path-to-smartbugs-curated>
```

| Layer | Annotated lines flagged |
| --- | --- |
| Regex rules only | 29.3% |
| Slither only | 83.3% |
| Combined | 87.4% |

Contracts with at least one annotated line flagged: 129/143 (90.2%).

Caveats, stated plainly: this measures *coverage of known annotations*, not precision and
not confirmation. 3 of 143 contracts fail outright inside Slither 0.11.6's own
parser/SlithIR on 0.4.x syntax; the benchmark reports them as `external-failed` rather
than counting them as zero findings. The weakest category is `arithmetic` (34.8%), because
the anonymised 0.4.x corpus exercises overflow preconditions that modern 0.8.x compilers
reject.

---

## Tests

```powershell
$env:PYTHONPATH = "src"
python -m pytest tests -q
```

The suite covers unit, integration, regression, safety, and policy-research behaviour,
including the onboarding tutorial and concurrent database updates. Static checks:

```powershell
ruff check src tests
mypy
node --check src\samaritan\static\app.js
```

The last verified full run recorded **276 passed, 1 warning**; see
`docs/research/DEVELOPMENT_LEDGER.md` for the exact command and environment.

---

## Repository layout

```text
src/samaritan/
  api/          FastAPI app and HTTP boundary
  bounty/       Program policy parsing and research gate
  analyzers/    Deterministic rules and the Slither bridge
  verification/ PoC execution and evidence
  reporting/    Versioned report generation
  agents/       Specialist agent registry and orchestration
  database/     SQLite schema and migrations
  templates/    Jinja pages
  static/       CSS and vanilla JS
tests/          unit, integration, regression, safety
docs/research/  Program dossiers, source register, development ledger
tools/          Benchmarks and utility scripts
```

---

## Status and limits

- SAMARITAN is a **research workspace**, not an oracle. It does not guarantee a valid bug.
- Static analysis produces leads; a human must verify them.
- The SSV Network program currently has **no confirmed qualifying vulnerability** recorded.
- No report has been submitted or published from this workspace.
- AI-assisted review is optional; the platform is fully functional in deterministic mode.

---

## License

Proprietary. See the repository owner for terms.
