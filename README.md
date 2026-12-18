# SAMARITAN

Offline-first Web3 security research workspace: local analysis, local proof-of-concept,
human-reviewed reports. Python-first; HTML/CSS presentation only.

A Slither hit, or a regex rule hit, is a **candidate lead**. Nothing is reported as a
confirmed vulnerability until a local PoC demonstrates the consequence.

## Analysis layers

| Layer | What it does | Touches the network? |
| --- | --- | --- |
| Source rules (`analyzers/rules.py`) | Regex/AST-lite pattern rules over parsed sources | No |
| Compiled analysis (`analyzers/external.py`) | Slither compiles the contract and reasons over AST, data-flow and storage layout | No |

Compiled analysis is **off by default** because it executes a third-party tool. Enable it
per workspace:

```bash
export SAMARITAN_ALLOW_EXTERNAL_ANALYZERS=true   # opt-in
export SAMARITAN_ANALYZER_TIMEOUT_S=600          # per-invocation timeout
```

When it is disabled, the analysis stage records `status: DISABLED` rather than silently
reporting the reduced coverage as a clean result.

### Toolchain

```bash
pip install "slither-analyzer==0.11.6" solc-select
solc-select install 0.8.24 0.4.26 0.4.25 0.4.24 0.4.19 0.4.9 0.5.17 0.6.12 0.7.6
```

`run_slither` reads every `pragma solidity` under the target and picks the installed
compiler that satisfies **all** of them (including exact pins such as `0.4.9`, whose
comment notes it does not compile with `^0.4.11`). If no installed compiler satisfies the
pragmas, the run fails with that sentence, because a version mismatch would otherwise look
identical to "no findings".

## Program intelligence and research gate

Immunefi policy snapshots preserve the raw retrieved HTML (`policy_sources`) and parse
enriched structured terms: impacts, assets/repositories, reward tiers (range and fixed),
known issues with resolved page text, prior audits, KYC, Responsible Publication category,
prohibited activities, and out-of-scope rules. A parser upgrade over identical raw content
creates a new snapshot version rather than mutating the old one.

The mandatory program research gate has seven evidence-backed items:

```bash
PYTHONPATH=src python -m samaritan program research-source --snapshot <id> \
  --title "Immunefi Rules" --url https://immunefi.com/rules/ --source-type platform_rule
PYTHONPATH=src python -m samaritan program research-record --snapshot <id> \
  --item manual_code_review --status UNDER_INVESTIGATION --evidence "..."
PYTHONPATH=src python -m samaritan program research-gate --snapshot <id>
```

The gate exits non-zero and returns `PROGRAM_RESEARCH_INCOMPLETE` until every item is
recorded with a verified status and evidence, all parsed policy basics are present, and
the raw policy source is stored. It never infers manual code review from a successful
parser run. Equivalent endpoints: `GET /api/programs/{id}/research-gate`,
`GET /api/programs/{id}/research-sources`, `POST /api/programs/{id}/research/record`,
`POST /api/programs/{id}/research/source`.

Research dossiers and the evidence ledger live under `docs/research/`.

## First-launch onboarding tutorial

On first launch (until it is completed or skipped), the real web app shows a guided
onboarding overlay with 10 steps that point to actual interface elements: the Dashboard
cards, capability status, navigation links, audit form, Programs policy form/panel,
PoC lab execution-engine panel, the Findings/Reports pages, and Config safety controls.
It supports Previous/Next, Skip, Pause & close (Esc), keyboard Left/Right arrows, a
progress bar, Beginner/Advanced modes, optional "(Deeper technical detail)" disclosures
expandable in either mode, background-inert focus containment, a `<noscript>` notice,
and a completion screen. The safe demonstration pulls fixed sample data from
`GET /api/onboarding/demo` and is explicitly labelled simulated — it does not scan,
create findings, or call any scan endpoint. Progress, mode, pause/resume, completion,
and skip are stored in SQLite (`onboarding_state`, schema v11), so restarting the app
resumes where the user left off. **Config → Onboarding → Restart Tutorial** restores
first-launch display. State writes are atomic (`BEGIN IMMEDIATE` with an idempotent
insert) so concurrent first requests and overlapping UI actions cannot lose updates.

Equivalent API: `GET/POST /api/onboarding`, `POST /api/onboarding/restart`,
`GET /api/onboarding/demo`, `GET /api/onboarding/meta`.

## Truthfulness guarantees

- Missing toolchain → `UNAVAILABLE`; compiler/tool error → `FAILED` with the tool's own
  error line; exceeded time → `TIMEOUT`. Never a silent pass.
- Slither analysing **zero contracts** (its failure mode on a repo with no build
  framework) is reported as a failure, not as an empty clean result. Targets are
  discovered and passed explicitly.
- Slither crashing in SlithIR generation on old sources is retried once with the
  IR-dependent detectors excluded, and the detail string says so.
- Compiler-level findings are appended to regex hits, never used to delete them. Regex
  hits Slither does not reproduce are kept.
- Corroboration (same file and overlapping line window) raises confidence and is recorded,
  but never promotes a finding to CONFIRMED.

## Measured detection rate

Corpus: [smartbugs-curated](https://github.com/smartbugs/smartbugs-curated) (143 contracts,
222 annotated vulnerable lines).

```bash
PYTHONPATH=src python tools/bench_smartbugs.py --corpus <path-to-smartbugs-curated>
```

| Layer | Annotated lines flagged |
| --- | --- |
| Regex rules only | 29.3% |
| Slither only | 83.3% |
| Combined | 87.4% |

Contracts with at least one annotated line flagged: 129/143 (90.2%).
Per-category numbers come from the benchmark output.

Caveats, stated plainly: this measures *coverage of known annotations*, not precision, and
not confirmation. A finding that flags the right line for the wrong reason still counts
above. 3 of 143 contracts still fail outright, all inside Slither 0.11.6's own
parser/SlithIR on 0.4.x syntax (`AssertionError` in `expression_to_slithir`, `NotConstant`
during constant folding). That is a defect in the third-party tool, not in this repo, and
there is no runtime switch that fixes it. The benchmark reports those as
`external-failed` rather than counting them as zero findings. Weakest category is
`arithmetic` (34.8%): Slither's classic overflow detectors were removed in 0.10 because the
0.8 compiler rejects overflowing arithmetic, so the anonymised 0.4.x benchmark exercises a
precondition that no longer exists on modern targets.

The noise filter suppresses `reentrancy-no-eth`, `reentrancy-benign` and `reentrancy-events`
(they fire on safe checks-effects-interactions code and dominated every report), which is
why Slither recall is 83.3% rather than the 84.7% an unfiltered run scores. On Uniswap
v2-core that filter is the difference between 9 findings that all say "reentrancy" and
nothing else, and a usable ranked list including the logic and validation classes.

## Tests

```bash
PYTHONPATH=src python -m pytest tests -q
```

`tests/unit/test_external_analyzer.py` covers the Slither bridge without needing Slither
installed: detector→class mapping, path normalisation for deduplication, `pragma` caret
semantics, exact-pin compiler selection, fail-fast when no compiler matches, error
extraction from compiler diagnostics and Python tracebacks, the dependency guard (relative
imports need no `node_modules`; an unresolvable package import fails fast), the noise
filter, and that every class the compiled analyzer emits reaches the agents.

`tests/unit/test_poc_scenarios.py` asserts every technical class the analyzers can emit has
a reproduction scenario, runs each Python harness, and runs every Forge scenario on a real
EVM. Two scenarios exist per class where possible, so a finding can be demonstrated with
`forge` and without it.

`tests/unit/test_policy_research.py` and `tests/integration/test_program_research_api.py`
cover enriched policy parsing, raw source preservation, snapshot-upgrade versioning,
research-source registration, and the research gate's blocking/completion behavior.

`tests/unit/test_onboarding.py` and `tests/integration/test_onboarding_api.py` cover the
first-launch tutorial state machine, step bounds, skip/complete/restart persistence,
mode switching, concurrent state/update safety, the simulated demo (no records created),
real-page rendering, every guided target resolving to an existing element on its page,
background-inert/focus-containment and noscript markup, and served JS/CSS behaviour
markers. The interactive flow (step navigation, highlight, mode switch, pause/resume,
completion, Restart Tutorial, Skip) was additionally exercised in a live browser against
a temporary workspace at `127.0.0.1:8797` during the 2026-12-18 verification pass; see
`docs/research/DEVELOPMENT_LEDGER.md`.

## No remote push

This repository performs no remote push or publication. Local commits are only made when
explicitly authorised.
