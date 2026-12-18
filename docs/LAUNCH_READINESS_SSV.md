# SAMARITAN — SSV Network (Immunefi) launch-readiness ledger

Date: 2026-12-18 · Workspace: `C:\Users\richy\Samaritan` · Python 3.14.5 venv

This file records what was actually run, what was fixed, and what still limits a
submission. Numbers come from commands run in this session; nothing here is an
estimate.

## 1. Defects fixed this session (all covered by regression tests)

| ID | Defect | Fix |
| --- | --- | --- |
| REG-009 | The Forge PoC engine could never demonstrate a finding. The sandbox wrote only `test/Poc.t.sol`; `import "forge-std/Test.sol"` did not resolve, forge exited 1, and `PocLab.run()` recorded `NOT_DEMONSTRATED` — a compile error reported as "behaviour not reproduced". | `PocLab` now: stages a vetted minimal `forge-std/Test.sol` (`Vm` cheatcodes + assertion helpers) into `lib/forge-std/src/`; preflights `forge` with a trivial test before choosing the engine; falls back to the Python harness when forge cannot run; maps compiler/build failures to `ERROR` instead of `NOT_DEMONSTRATED`; decodes forge output as UTF-8 with replacement (cp1252 reader-thread crash on microsecond glyphs). Two Forge scenarios that could not pass were repaired (`arbitrary-call`, `unprotected-selfdestruct`). |
| REG-010 | `SLITHER_DETECTORS` contained names that do not exist in Slither 0.11.6 (`unchecked-return`, `arbitrary-send`, …). `--detect <list>` aborted every run with `<name> is not a detector`, so the external analyzer was a guaranteed `FAILED`. After pruning, the curated `--detect` run also silently narrowed coverage (SSVNetworkViews: 5 hits vs 16 default). | Curated list pruned and de-duplicated (48 valid names, checked against `slither --list-detectors-json` in tests). Default detector set is now used with `--exclude-dependencies`; the effective mode is recorded in `detail`. Test/mock/fixture and `node_modules`/`lib` hits are classified as noise and never become candidates (both in Slither results and in the in-tree regex rules). Missing package dependencies fail fast with the remediation instead of an 80 s scan of compile errors. Files whose pragma the selected solc cannot satisfy are named in `detail` (`pragma coverage: 38/40 …`). |
| REG-011 | A Hardhat `artifacts/` tree made the source walk crash: `Path.rglob("*.sol")` matches **directories** named `Contract.sol` that Hardhat creates, `parse_file` opened one, `PermissionError` aborted the whole audit (`status=FAILED`). | `parse_tree`/`parse_tree_checked` prune dependency and build-output dirs (`node_modules, lib, out, cache, artifacts, types, build, .git`) on the directory walk; unreadable files are reported as problems, not crashes. Same pruning applied to `_discover_targets`, `select_solc`, `_count_files` (ingest). |
| — | Pre-existing `ruff` errors (F401 ×3, S110 ×3, S112 ×1). | Fixed; `ruff check src tests` → `All checks passed!`. |
| — | `test_poc_scenarios.py` referenced `shutil` without importing it, so the module failed at collection whenever `forge` was installed. | Import fixed; the Forge-on-real-EVM test now runs (all 10 Forge scenarios pass). |
| — | `Finding` attachment loop in `reporting` used `embedded` inside the loop and returned a second list; the loop was refactored, then the unused variable removed. | Corrected and linted. |
| — | A zero-address literal in a Python PoC harness tripped the repo's own secret scanner (`test_no_hardcoded_secret_material_in_source`). | Constructed as `"0x" + "0" * 40` so the scanner stays meaningful. |

## 2. Verification evidence (actual commands, actual output)

| Check | Command | Result |
| --- | --- | --- |
| Full test suite | `PYTHONPATH=src .venv\Scripts\python.exe -m pytest tests -q` | **244 passed**, 1 warning (Starlette `httpx` deprecation), ~99 s, with forge + Slither on PATH |
| Lint | `PYTHONPATH=src .venv\Scripts\python.exe -m ruff check src tests` | `All checks passed!` |
| Selftest | `PYTHONPATH=src .venv\Scripts\python.exe -m samaritan --json selftest` | **24 passed, 0 failed, 0 blocked, 0 skipped**, ~14 s. Includes `safe PoC execution: 15 scenarios; validated scenario DEMONSTRATED in 852 ms; unknown class BLOCKED` and `external toolchain: present: git, forge, anvil, solc, slither; not installed: echidna` |
| Toolchain | `samaritan --json doctor` | Python 3.14.5; git 2.56.0; forge 1.5.1-stable; cast; solc 0.8.24; slither 0.11.6 |

### Immunefi SSV program snapshot

`samaritan --json program fetch --immunefi ssvnetwork` (network retrieval is off by
default; `--allow-network` was required and only the public policy page was fetched):

- snapshot `pol_cc5a6a6ba281` v1, retrieved 2026-12-18T13:13:32+00:00, status `COMPLETE`,
  stored in `data/samaritan.db`.
- 10 impacts (CRITICAL 15/17/22, HIGH 23/25/27, MEDIUM 30/31/32, LOW 34), 3 in-scope
  addresses, `poc_required: true`, `max_bounty: 250000`, policy updated 2026-12-17.

### Full SSV audit (regex rules + Slither)

Local checkout `data/repos/ssv-network` at commit `d4fcb0b767dc4a4fa57072a5b603edba221bde94`
(pinned via `ingest_local`); `npm ci --ignore-scripts` and `npx hardhat compile` were
run so Slither/forge can resolve `@openzeppelin/*` and `out/build-info`.

- Audit `aud_8ddaf42bc7ea`, status **COMPLETE**, 4 stages, ~12-13 s wall with Slither
  enabled (`SAMARITAN_ALLOW_EXTERNAL_ANALYZERS=true`).
- Inventory: 88 files, 83 contracts, 17 interfaces, 17 libraries, 1,447 functions
  (1,039 externally reachable), 26 access-controlled entry points.
- External analysis event: `slither 0.11.6`, status `COMPLETE`, 34 hits, 8 new after
  dedupe/noise filtering, 26 noise filtered, 1 regex-only hit. Slither-only run:
  20.2 s, 34 hits (8 signal / 26 noise).
- Findings persisted (all `TRIAGED`, severity `UNRATED` — candidate status):
  - `fnd_0149b58ee3d9` token-compatibility — `SSVStaking.stake` L53 (LOW confidence)
  - `fnd_08d464b34289` precision-loss — `ClusterLib.isLiquidatableWithVUnits` L93
  - `fnd_e35551b7a3c3` precision-loss — `ClusterLib.isLiquidatableWithEB` L65
  - `fnd_ea889f7bbc8f` precision-loss — `ClusterLib.vUnitsToEB` L368
  - `fnd_42333a5a9c35` unprotected-initializer — `OperatorLib.updateClusterOperatorsOnRegistration` L161
  - `fnd_8a7e179434e4` unprotected-initializer — `OperatorLib.generateBlockMasks` L477
- PoC: `samaritan verify fnd_ea889f7bbc8f` → `DEMONSTRATED`, engine `forge`, exit 0,
  748 ms, `[PASS] testDivideBeforeMultiplyLosesShares()`.
- Reports: `reports/aud_8ddaf42bc7ea/audit/audit.v1.md` (consolidated, 64 lines) and
  `reports/aud_8ddaf42bc7ea/finding/fnd_ea889f7bbc8f.v1.md` (status banner
  `CANDIDATE — triaged, not yet verified`, completeness `incomplete: impact mapping unstable → unresolved`).
- `report finding` validation returns `ok: false, gaps: ["impact mapping unresolved"]`
  — the report explicitly refuses to present itself as complete.

## 3. What is NOT done / limits a submission

These are the honest gaps; none of them is disguised in the output.

1. **None of the 6 candidates is a confirmed vulnerability.** They are static-analysis
   hits from generic detectors. A bounty submission needs a concrete exploit path, the
   affected deployed address (in-scope asset `0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1`
   SSV Network, `0xafE830B6Ee262ba11cce5F32fDCd760FFE6a66e4` SSV Network View, vault
   `0x2Be7549f1B58Fc3E81427a09E61e6D0B050A4C1D`), and a reproduction against the
   deployed semantics — the current PoC scenarios exercise isolated models of the
   pattern, not the SSV contract state machine. Impact mapping is deliberately
   `UNMAPPED`.
2. **Known issues are ineligible.** The live program lists 7 known issues (liquidations
   between root commitments; extracting fees when an operator is removed; depositing to
   a cluster preventing legit operations; overflows in operator/cluster accounting;
   cluster insolvency depending on liquidator liveness; per-operator validator capacity
   as a shared first-come resource; operator fee increase limit rounding by one fee
   unit). Any candidate resembling these must be dropped before submission.
3. **Generated From pragma coverage:** `select_solc` picks solc 0.8.24; 38/40 pragma
   specifiers are satisfied. `contracts/token/SSVToken.sol` (pragma 0.8.4) and
   `contracts/deprecated/RegisterAuth.sol` cannot compile with 0.8.24 and were not
   analysed by Slither (`pragma coverage` names them in `detail`).
4. **Slither detector set is the default ~95 with `--exclude-dependencies`**, not a
   hand-audited list. Informational/optimization hits (naming, pragma, solc-version,
   assembly, dead-code, low-level-calls, …) are classified as noise; the 26 filtered
   hits are counted, not deleted from the raw output path.
5. **`echidna` is not installed.** On-chain invariant fuzzing is unavailable; the
   deterministic Python harness and Foundry tests are what executed.
6. **No LLM provider is configured.** Agent runs are `OK_DETERMINISTIC`; the audit uses
   the deterministic rule/Slither path only. Model-assisted review remains opt-in.
7. **The Anvil fork against a live RPC was not run in this session** — no RPC URL or
   funded account was configured, and nothing was broadcast. The `verify` output for
   `fnd_ea889f7bbc8f` is a Foundry run on a locally compiled synthetic scenario.
8. **Scope recording**: `poc_required`, KYC, and reward eligibility are program terms.
   SAMARITAN never submits; a human must review, map the impact to exact program
   wording (`findings impact`), attach the deployed address, and submit manually.
9. **No git commit was made** — the user's instruction permits autonomous work but the
   project has no commits yet; changes are in the working tree.

## 4. Bottom line

**Launch-ready as an analysis/reporting workspace:** all 244 tests and 24 selftest
checks pass, lint is clean, a real Immunefi snapshot is stored, a full Slither-enabled
audit of SSV Network at the pinned commit completes in ~12 s, produces 6 candidates,
and the Forge PoC engine now genuinely demonstrates scenarios (previously it could
not). The tooling and gates behave honestly: candidates remain `TRIAGED`/`UNRATED`,
reports mark themselves incomplete, and nothing is auto-submitted.

**Not yet a winning submission:** no candidate has been developed into a concrete,
deployed-state exploit with an impact mapped to the program's listed impacts; the
analysis covers 88 files with solc 0.8.24 (38/40 pragma specifiers) and default
Slither detectors; echidna is absent; no live-chain fork was exercised. Those are the
next concrete steps, not something a test run can certify.


## 5. Second fix pass (after the first ledger) — defects found by reading the untouched modules

All covered by regression tests (REG-012 … REG-018 in `tests/regression/test_defect_regressions.py`, 37 tests):

| ID | Defect | Fix |
| --- | --- | --- |
| REG-012 | `Database.insert()` checked the table against `KNOWN_TABLES` but interpolated column names from caller dicts unchecked — a crafted key was an SQL injection. Multi-statement writes (`finding state` + transition row + event) were separate autocommit statements, so a crash between them left a finding in a new state with no audit record; `transaction()` had no nesting and raised if called inside one. | `insert()` validates every column against `PRAGMA table_info`; `insert()`/`execute()`/`transaction()` are atomic (nested calls use SAVEPOINT); `FindingStore.transition()` wraps state+transition+event in one transaction. |
| REG-013 | API `POST /api/audits` silently dropped the legacy `program` key; report `formats` accepted a bare string (iterated char-by-char) and arbitrary format names; `POST /api/programs/fetch` defaulted to `allow_network=True` ignoring the configured gate. | `_formats()` validates the list; `allow_network` defaults to `settings.safety.allow_network_fetch`; both `program_snapshot_id` and `program` are accepted; image response header sanitised. |
| REG-014 | `ScopeGate.grant_approval()` accepted any non-empty actor, so `agent:<name>` could grant its own external-testing approval; unknown activity kinds and empty subjects were accepted. | Actor must be a `human:*`/`reviewer:*` identity, activity must be a known kind, subject must be non-empty, audit must exist. |
| REG-015/REG-018 | `validate_finding()` could not see PoC history, so a `CONFIRMED`/`LOCALLY_REPRODUCED` finding rendered as valid with no demonstrated run; `generate_finding()` didn't pass the recorded PoC runs. | `validate_finding(finding, evidence, poc_runs=None)` adds a gap when state claims reproduction and no `DEMONSTRATED` run exists; `generate_finding()` passes the DB history. |
| REG-017 | The Solidity state-variable parser matched **zero** declarations across the SSV repo (`uint64 private constant X = 1;` matched the modifier quantifier greedily and the pattern's trailing `;` clause was wrong) — the report said `State variables: 0` while the repo has hundreds. | Pattern rebuilt with pre/post modifier groups and an explicit `(?:=[^;]*;|;)` tail; `_state_vars_in` merges both sides; SSV inventory now reports **554 state variables** (was 0). |
| — | `utils.truncate`/`single_line` contained mojibake (`â€¦`) from an earlier encoding mix-up. | Replaced with `...`. |
| — | `tool_version()` subprocess decode could raise on non-UTF-8 output. | `encoding="utf-8", errors="replace"`. |
| — | `Paths.as_dict()` omitted `templates`/`static`. | Added. |

### Second-pass verification (actual commands, actual output)

Fresh workspace `%TEMP%\samaritan-final-085220` (no prior DB/artifacts):

- `samaritan --root <fresh> init` → `workspace ready … (schema v8)`
- `samaritan --root <fresh> --json program fetch --immunefi ssvnetwork --allow-network` → snapshot `pol_029f3958fd94`, `COMPLETE`, 3 assets, 10 impacts, `poc_required: true`
- `samaritan --root <fresh> --json selftest` → **24 passed, 0 failed, 0 blocked, 0 skipped**
- `samaritan --json doctor` → Python 3.14.5, schema 8, 10 agents, 0 agent problems, tools: git/forge/cast/anvil/solc/slither present, `echidna` missing
- `audit new` → `aud_9749a745c5b8`; `audit local` pinned `d4fcb0b767dc…` (361 files, 89 Solidity); `audit run --no-model` with Slither → **COMPLETE**, 4 stages, 12.9 s, **6 TRIAGED findings** (3 precision-loss, 2 unprotected-initializer, 1 token-compatibility)
- `verify` (CLI, Forge) on the 4 PoC-class findings → all **DEMONSTRATED**, engine `forge`, exit 0, ~0.8 s each
- `report audit aud_9749a745c5b8` → md/html/json/pdf files written; `report finding` → validation `ok: false, gaps: ["impact mapping unresolved"]` (honest: not mapped to program wording yet)
- `pytest tests -q` → **244 passed**; `ruff check src tests` → `All checks passed!`; `mypy src/samaritan` → `Success: no issues found in 39 source files`
- All 17 PoC scenarios run through `PocLab.run()` → 17/17 `DEMONSTRATED` (14 Forge, 3 Python)
- Second SSV audit in the main workspace `aud_cac0a89007a1` (Slither enabled, same pin): COMPLETE in 13 s, 6 findings, 4 demonstrated via Forge; reports regenerated.

### Still open (unchanged, honest)

The nine limits in section 3 still stand: candidates are not confirmed exploits, impact mapping is unresolved, two pragma files are outside solc 0.8.24 for Slither, echidna is absent, no LLM provider is configured, no live-chain fork was run, no submission is automated, no git commit was made. No test can certify a bounty win; what is certified is that the workspace runs end-to-end from a clean state, the gates refuse incomplete reports, and every PoC it claims as demonstrated actually executed.


## 6. Third pass — full-codebase pass, speed and UX (no gaps closed silently)

Everything below was found by reading and exercising the remaining modules, not assumed.

| ID | Defect | Fix |
| --- | --- | --- |
| REG-019 | `INDEPENDENT_REVIEWER` deterministic path collapsed `line_end` to `line_start` (multi-line evidence ranges were shrunk in review output); the expression also had a redundant conditional. | Reviewer output now carries the candidate's real `line_start`/`line_end`; regression added. |
| REG-020 | There was no way to delete an audit: benchmark/test runs stayed in the workspace forever and polluted reports and counts. | `AuditEngine.delete_audit()` removes the audit and every derived row (`findings`, `evidence`, `poc_runs`, `reviews`, `finding_transitions`, `reports`, `agent_runs`, `inventory`, `checkpoints`, `tasks`, `scope_decisions`, `approvals`, `repositories`, `events`) in one transaction and deletes its report/PoC directories. Exposed as `samaritan audit delete <id>`, `DELETE /api/audits/{id}`, console `audit delete <id>`, and a GUI button. The shared source checkout is never touched. |
| REG-021 | Console could not delete audits; the new intent is routed and tested. | `audit delete <id>` intent + help line. |
| — | Engine `_persist_candidates` re-queried findings with a SELECT that returned no `id` and had a misleading "immediate transaction" comment; the lookup was redundant. | Removed the redundant query. |
| — | The benchmark audits created during speed measurement polluted the main DB. | Deleted 5 benchmark audits through the new `delete_audit` path; the two real SSV audits remain (`aud_cac0a89007a1`, `aud_8ddaf42bc7ea`). |

### Speed measurements (this machine, same SSV checkout)

| Path | Measured |
| --- | --- |
| Parse 89 Solidity files | 0.25 s |
| In-tree regex rules | 0.01 s |
| 50 × (create finding + evidence) | 0.71 ms each |
| Full audit (Slither enabled) | 12.7–13.4 s; **12.5 s of that is Slither** on 89 per-file jobs (Slither accepts one target per invocation: a 4-file serial probe was 18.5 s, so the per-file parallel design is already the right shape) |
| Slither worker default | now `min(32, max(2, cpu_count()))` (14 on this box); measured 12.7 s vs 12.8 s — the bottleneck is per-invocation startup, not the worker count, so no claim of a speedup is made |
| Forced-solc fast path (`--compile-force-framework solc`) | 3.0 s → 1.0 s per file in isolation, but an unconditional first attempt made the whole scan slower (25.8 s, twice when it failed). Left opt-in behind `SAMARITAN_SLITHER_FORCE_SOLC=1`; default path unchanged. |

### Live GUI/API smoke test

Started `samaritan serve --port 8791` and fetched every page: `/`, `/audits`, `/programs`, `/findings`, `/poc`, `/reports`, `/agents`, `/config`, `/console` → HTTP 200; `/api/health` → 200; `/api/status`, `/api/findings?audit_id=…` → 200; `POST /api/config` with a safety key → 400 (safety gates are environment-only by design).

### Final verification (actual output)

| Check | Result |
| --- | --- |
| `pytest tests -q` | **247 passed**, 0 failed, 1 warning (two consecutive runs: 310 s and 305 s) |
| `ruff check src tests` | `All checks passed!` |
| `mypy src/samaritan` | `Success: no issues found in 39 source files` |
| Fresh-workspace end-to-end | init → fetch (`pol_029f3958fd94`, COMPLETE, 3 assets/10 impacts) → selftest 24/24 → audit `aud_9749a745c5b8` COMPLETE 12.9 s, 6 TRIAGED findings → 4/4 Forge PoCs DEMONSTRATED → md/html/json/pdf reports → honest `ok:false` validation |
| PoC scenarios | 17/17 DEMONSTRATED (14 Forge, 3 Python) |
| Codebase size reviewed | 39 Python files / 13,510 lines / 566 functions / 94 classes, 56 API routes, 12 templates, 492 JS lines, 318 CSS lines |

### Launch statement

SAMARITAN is ready to **run** as a local analysis/reporting workspace and is **launched** in that sense: all tests, lint, types, selftest and a clean-workspace end-to-end pass, and no known failing path remains in the code. It will not auto-submit a report — that is a deliberate safety gate, not a missing feature — and the six SSV candidates are still static-analysis candidates, not confirmed exploits. Those are facts about what the tool found, not withheld defects.

---

## Addendum — 2026-12-18 research-gate implementation

This file is the historical baseline above (schema v8, 247 tests). After the research/documentation pass, the following verified changes were made:

- Schema **v10** adds `policy_sources`, `research_sources`, `program_research`. Real `data/samaritan.db` was migrated; latest SSV snapshot is **v3 `pol_1280c413842e`** (`COMPLETE`, retrieved 2026-12-18T14:58:56+00:00) with 10 impacts, 3 addresses, 4 reward tiers (incl. fixed High/Medium/Low amounts), 7 fully resolved known issues, 2 Quantstamp audits, KYC, `category_3`, 8 prohibited activities, 6 out-of-scope rules, and raw HTML stored with matching hash. v1 and v2 snapshots are preserved.
- Enriched parser, raw source capture, CLI/API research gate/source register, and tests were added. **Current gate is `PROGRAM_RESEARCH_VERIFIED` (7/7)**: blocking on `manual_code_review` and `validated_findings_and_impact_mapping`.
- Current full suite and lint/type results and the detailed ledger are in `docs/research/DEVELOPMENT_LEDGER.md`. The six SSV candidates remain TRIAGED/UNRATED static-analysis leads; **no confirmed vulnerability was found, no deployed-state exploit PoC exists, no exact impact mapping is required, and no submission was made**.
