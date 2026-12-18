# SSV Network — Immunefi Program Profile

**Prepared:** 2026-12-18; updated after implementation/verification of the enriched parser and research gate (see `DEVELOPMENT_LEDGER.md`).  
**Primary captures:** `ssv_scope.txt`/`.html` (https://immunefi.com/bug-bounty/ssvnetwork/scope/), `ssv_main.txt`/`.html` (https://immunefi.com/bug-bounty/ssvnetwork/information/), captured 2026-12-18T14:36:25Z–14:36:27Z.  
**Stored snapshots:** v1 `pol_cc5a6a6ba281` (historical, retrieved 2026-12-18T13:13:32+00:00), intermediate v2 `pol_1e230171d0f6`, and latest enriched v3 `pol_1280c413842e` (live retrieval 2026-12-18T14:58:56+00:00), status `COMPLETE`, source `https://immunefi.com/bug-bounty/ssvnetwork/scope/` (`data/samaritan.db`, schema v10).  
**Local fixture:** `tests/fixtures/policy/immunefi_ssvnetwork_scope.html` (matches 10 impacts / 3 assets).  
**Local repo:** `data/repos/ssv-network`, commit `d4fcb0b767dc4a4fa57072a5b603edba221bde94`, retrieved 2026-12-18T13:14:06+00:00.

> Evidence-status legend used below: **SOURCE-VERIFIED** = read directly from captured page/repo/snapshot; **MANUALLY REVIEWED** = read in capture and summarized here, not parsed into the stored snapshot; **PARSED** = present in the stored `policy_snapshots.payload`; **UNRESOLVED / NOT CAPTURED** = no supporting evidence.  
> **Manual SSV audit completed; no qualifying in-scope vulnerability found.** The six existing audit candidates remain TRIAGED/UNRATED static-analysis candidates only (§8).

---

## 1. Program identity and terms (SOURCE-VERIFIED unless noted)

| Field | Captured value | Source |
| --- | --- | --- |
| Program | SSV Network (`ssvnetwork`) | `ssv_scope.txt` L2; `programs` table |
| Description | "fully decentralized, open-source, and trustless DVT Network" for decentralizing Ethereum validators | `ssv_scope.txt` L4 |
| Live since | 11 September 2023 | `ssv_scope.txt` L13-L14 |
| Last updated | 17 December 2026 | `ssv_scope.txt` L15-L16; stored `policy_updated_at` = `2026-12-17T09:52:20.231Z` |
| Maximum bounty | $250,000 | `ssv_scope.txt` L11-L12; stored `max_bounty` = 250000 |
| PoC required | Yes | `ssv_scope.txt` L17-L18; `ssv_main.txt` L327-L328; stored `poc_required` = true |
| Vault program | Yes; public vault `0x2Be7549f1B58Fc3E81427a09E61e6D0B050A4C1D`; captured funds available $210,478.59; 30d avg $246,234.27; vault holds 26.00 USDC and 127.5k SSV | `ssv_main.txt` L18-L31 |
| KYC required | Yes | `ssv_scope.txt` L19; `ssv_main.txt` L324-L326 (details §5) |
| Immunefi Standard Badge | Yes (captured text) | `ssv_main.txt` L88-L89 |
| Responsible Publication | Category 3: Approval Required | `ssv_main.txt` L329-L330 |
| Severity system version | **Not captured** — no explicit v2.3/v2.2 field on SSV pages | absent from `ssv_scope.html`/`ssv_main.html` |
| Source repository URL in scope assets | **Not listed**; scope page lists only 2 on-chain addresses + Primacy of Impact placeholder. Audit links reference `github.com/ssvlabs/ssv-network` | `ssv_scope.txt` L25-L55; `ssv_main.txt` L90-L107 |

### Stored snapshot vs manual review

The historical v1 snapshot `pol_cc5a6a6ba281` **PARSED** only the basic fields: 10 impacts, 3 addresses (including the vault address extracted from the same page text), `poc_required: true`, `max_bounty: 250000`, policy updated timestamp. It is preserved immutably.

The latest enriched v3 snapshot `pol_1280c413842e` (retrieved live on 2026-12-18T14:58:56+00:00) **PARSED** all of the following from the captured page payload: 10 impacts, 3 addresses, 4 reward tiers including fixed awards (High $30,000, Medium $10,000, Low $1,500), all 7 known issues with full resolved text, 2 Quantstamp audit links, `kyc_required: true`, `responsible_publication_category: category_3`, 8 prohibited activities, 6 out-of-scope rules, program overview, rewards body, and `poc_required: true`. The raw HTML source is stored in `policy_sources` for exact-wording traceability. `severity_system` is not stated on the program page and remains empty rather than guessed.

---

## 2. Scope assets (SOURCE-VERIFIED)

Total assets in scope: **3** (`ssv_scope.txt` L138).

| Asset | Full address / target | Added on | Notes |
| --- | --- | --- | --- |
| SSV Network | `0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1` | 29 August 2023 | On-chain contract; full address in `ssv_scope.html` |
| SSV Network View | `0xafE830B6Ee262ba11cce5F32fDCd760FFE6a66e4` | 29 August 2023 | On-chain view contract; full address in `ssv_scope.html` |
| Primacy Of Impact | Placeholder asset | 5 October 2023 | Used when an in-scope-impact bug affects an out-of-scope but project-owned asset (see §4) |

The public vault address `0x2Be7549f1B58Fc3E81427a09E61e6D0B050A4C1D` is from the vault-program section, not listed under "Assets in Scope"; the stored snapshot's 3-address list included it because the parser collected all `0x…` addresses on the page.

---

## 3. Impacts in scope (SOURCE-VERIFIED; parsed in snapshot)

| Severity | Impact wording | Impact ID | Source |
| --- | --- | --- | --- |
| Critical | Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield | 15 | `ssv_scope.txt` L57-L58; snapshot |
| Critical | Permanent freezing of funds | 17 | L59-L60 |
| Critical | Protocol insolvency | 22 | L61-L62 |
| High | Theft of unclaimed yield | 23 | L63-L64 |
| High | Permanent freezing of unclaimed yield | 25 | L65-L66 |
| High | Temporary freezing of funds | 27 | L67-L68 |
| Medium | Block stuffing | 30 | L69-L70 |
| Medium | Griefing (e.g. no profit motive for an attacker, but damage to the users or the protocol) | 31 | L71-L72 |
| Medium | Theft of gas | 32 | L73-L74 |
| Low | Contract fails to deliver promised returns, but doesn't lose value | 34 | L75-L76 |

Count: 3 Critical, 3 High, 3 Medium, 1 Low = **10** (`ssv_scope.txt` L139).

---

## 4. Rewards and eligibility terms (MANUALLY REVIEWED from captures)

### Reward tiers (`ssv_main.txt` L32-L68)

Rewards are paid in **SSV on Ethereum**, denominated in USD.

| Severity | Reward | Primacy |
| --- | --- | --- |
| Critical | Max **$250,000**, Min **$50,000**; 10% of funds directly affected up to $250,000, with a floor of $50,000 | Primacy of Impact |
| High | Flat **$30,000** | Primacy of Impact |
| Medium | Flat **$10,000** | Primacy of Impact |
| Low | Flat **$1,500** | Primacy of Impact |

Key terms quoted from `ssv_main.txt`:

- **Critical calculation:** "Reward amount is 10 % of the funds directly affected up to a maximum of: $250,000"; "Minimum reward to discourage security researchers from withholding a bug report: $50,000" (L49-L53). "The valuation of funds at risk is determined based on the specific time and date of the report submission." (L57).
- **Repeatable attacks:** "reward eligibility is restricted exclusively to the initial attack vector" regardless of upgradable/pausable/killable architecture (L58-L59).
- **Previous-audit exclusions (quote):** "Any vulnerability identified in these reports that remains unfixed, or any issue documented on docs.ssv.network or within any branch of the specified repository, is strictly ineligible for a reward." (L60-L61).
- **Aggregate cap:** total cumulative reward pool capped at **150,000 SSV tokens**; absolute even if a calculated USD award exceeds remaining tokens (L64-L65).
- **Disclosure:** "The public disclosure of any vulnerability is prohibited without the express authorization of the SSV DAO Grants Committee." (L65).
- **Payment:** disbursed by SSV Network Grants Committee in SSV tokens; conversion uses average CoinMarketCap/CoinGecko price at report submission; no adjustment for liquidity/slippage; example given $5,000 at $1.75 = 2,857.142857 SSV (L66-L67).
- **Primacy of Impact:** applies to Smart Contract Critical/High/Medium/Low; covers project-owned out-of-scope assets for an in-scope impact; "Testnet and mock files are not covered under the Primacy of Impact."; all other levels use Primacy of Rules (L79-L87).
- **Rewards body disclaimer:** "The advertised prize pool is dependent on the actual token price and can very continiously and extremely." (L54-L55; source typo preserved).

### PoC requirement (SOURCE-VERIFIED, manual summary)

> "A functional Proof of Concept (PoC) is a condition precedent for reward eligibility across Critical, High, Medium, and Low severity levels for Smart Contracts. All submissions must strictly adhere to the Immunefi-wide Proof of Concept Guidelines and Rules. Any bug report submitted without a valid, compliant PoC will be denied a reward in its entirety." (`ssv_main.txt` L62-L63)

Program page also states: "Proof of concept is always required for all severities." (L327-L328).

### KYC (SOURCE-VERIFIED, manual summary)

KYC is required to receive a reward; required documents are an official government ID (passport/ID card) and up-to-date proof of address (utility bill/bank statement); "KYC information is only required on confirmation of the validity of a bug report." (`ssv_main.txt` L74-L78, L324-L326).

---

## 5. Known issues — all 7 (MANUALLY REVIEWED; captured on live page)

Source: `ssv_main.txt` L108-L323 and repeated structured entries L204-L323. All are categorized **Smart Contract** and presented as accepted design/trade-offs or documented behavior. A candidate resembling any of these must be excluded before submission.

| # | Known issue | Last updated (captured) | Key point / quote |
| --- | --- | --- | --- |
| 1 | **Liquidations between root commitments. EB drift between root commitments.** | 11 May 2026 | EB roots committed periodically (~8 hours); committed root is a point-in-time snapshot. Removing validators lowers on-chain count immediately while committed root still shows pre-removal EB; any caller can submit `updateClusterBalance` with stale-but-valid high-EB proof, raising effective fees/liquidation threshold and triggering auto-liquidation. Docs advise checking whether root was consumed, waiting for fresh post-removal root, sizing withdrawals using latest unconsumed root EB. Opposite direction (new validators at 32 ETH baseline until next root) is accepted latency. |
| 2 | **Extracting fees from a cluster when an operator is removed.** | 11 May 2026 | `removeOperator()` settles accrued SSV/ETH, then `_resetOperatorState()` clears block/balances/fees/validator counts but intentionally not `snapshot.index` / `ethSnapshot.index`. Removed operator is skipped for future accrual but frozen index still contributes to cluster index/outstanding balance. "This is by design"; documented in `FLOWS.md` and `SPEC.md`. |
| 3 | **Depositing to the cluster can prevent legit cluster operations.** | 11 May 2026 | Cluster functions take caller-supplied cluster state; permissionless 1-wei `deposit` mutates cluster state, so a front-run makes the owner's carried cluster hash stale and reverts. Accepted trade-off: no sustained economic incentive, liquidations self-correct/retry, owner calls are retriable. |
| 4 | **Overflows in operator/cluster accounting.** | 11 May 2026 | `uint64` arithmetic throughout, e.g. `(newIndex - cluster.index) * cluster.validatorCount + networkFee`. Simulations across current parameters (max 3,000 validators/operator, current fees, min/max operator fee bounds) found no overflow; an operator with 3,000 validators never withdrawing for >10 years stays in range. Accepted residual theoretical risk; re-evaluate if parameters change. |
| 5 | **Cluster insolvency depends on liquidator liveness.** | 13 May 2026 | ETH accounting settles fees then floors balance at 0 if usage exceeds balance (`usage > balance ? 0 : balance - usage`). Two signals (`minimumLiquidationCollateral`, `minimumBlocksBeforeLiquidation`) only protect when a liquidator or auto-liquidation path (`liquidate` / `updateClusterBalance`) is actually called. "accepted liveness dependency, not a missing arithmetic check." |
| 6 | **Per-operator validator capacity is a shared, first-come resource.** | 30 September 2026 | `validatorsPerOperatorLimit` (3,000) enforced on registration/reactivation/legacy migration; registration against public (non-whitelisted) operator is permissionless, so anyone can fill capacity. Can block new registrations and legacy migration/reactivation (`ExceedValidatorLimitWithData`). Accepted: attacker pays to hold slots, liquidators can free capacity if underfunded, operators can go private, no funds at risk (legacy owner can self-liquidate/remove), exposure shrinks as legacy clusters end. Captured block 25,907,586 data: 151 active legacy clusters, 418 validators, closest target needed 2,562 registrations. |
| 7 | **Operator fee increase limit rounds up by one fee unit.** | 30 September 2026 | `declareOperatorFee` uses ceiling division: `uint64 maxAllowedFee = (operatorFee.raw() * (BPS_DENOMINATOR + sp.operatorMaxFeeIncrease) + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR;`. Accepted maximum can be one raw unit (100,000 wei/block) above exact percentage limit. At default raw 17,788 / 10% limit: 19,567 vs 19,566 (10.0011%); near minimum raw 100: raw 101 can move to 112 vs 111 (10.89%). Rounding can compound, but `operatorMaxFee` is enforced exactly; increases are public and executable only after 14-day declaration period. |

---

## 6. Audits and prior-audit exclusions

Captured audit records (`ssv_main.txt` L90-L107):

| Auditor | Link | Completed at (captured) |
| --- | --- | --- |
| Quantstamp | `https://github.com/ssvlabs/ssv-network/tree/main/contracts/audits` | 3 July 2024 |
| Quantstamp | `https://github.com/ssvlabs/ssv-network/tree/mainnet-v2.0.0/contracts/audits` | 25 February 2026 |

Local pinned checkout contains **5 audit PDFs** under `contracts/audits/`:
- `2023-03-24_Quantstamp_v1.0.0-rc3.pdf` (3,533,198 bytes)
- `2023-10-30_Quantstamp_v1.0.2.pdf` (1,170,756 bytes)
- `2024-02-15_Quantstamp_v1.1.0.pdf` (913,408 bytes)
- `2024-07-04_Quantstamp_v1.2.0.pdf` (1,076,049 bytes)
- `2026-04-10_Quantstamp_v2.0.0.pdf` (2,460,336 bytes)

**Evidence status:** PDFs are CAPTURED on disk but **not text-extracted/parsed** (PDF audit extraction unavailable in this phase). The repo filename date `2026-04-10` differs from the program page's "25 February 2026" date; both are recorded as captured without reconciliation. Per program terms, any vulnerability already identified/unfixed in these reports, or documented on `docs.ssv.network` or in any branch of the specified repository, is ineligible.

---

## 7. Prohibited activities and out-of-scope rules (SOURCE-VERIFIED, manual)

**Prohibited activities** (`ssv_main.txt` L331-L340; default list):
- Any testing on mainnet or public testnet deployed code; all testing should be done on local-forks of either public testnet or mainnet.
- Any testing with pricing oracles or third-party smart contracts.
- Attempting phishing or other social engineering attacks against employees and/or customers.
- Any testing with third-party systems and applications (e.g. browser extensions) as well as websites (e.g. SSO providers, advertising networks).
- Any denial of service attacks executed against project assets.
- Automated testing of services that generates significant amounts of traffic.
- Public disclosure of an unpatched vulnerability in an embargoed bounty.
- Any other actions prohibited by the Immunefi Rules.

**Out-of-scope rules** (`ssv_scope.txt` L118-L136; `ssv_main.txt`); default + smart-contract-specific:
- Impacts requiring attacks the reporter already exploited themselves, leading to damage.
- Impacts requiring leaked keys/credentials.
- Impacts requiring privileged addresses (including governance/strategist) without additional modifications to privileges.
- Impacts relying on depegging of an external stablecoin not directly caused by a code bug.
- Secrets/access tokens/API keys/private keys in GitHub without proof of production use.
- Best practice recommendations; feature requests; impacts on test/config files unless stated otherwise.
- Phishing/social engineering against employees/customers.
- Smart Contract specific: incorrect third-party oracle data (not excluding oracle manipulation/flash-loan attacks); basic economic/governance attacks (e.g. 51%); lack of liquidity impacts; Sybil attacks; centralization risks.

Also ineligible: repeatable attacks beyond initial vector; prior-audit/documented issues (see §4, §6); known issues (§5).

---

## 8. Honest research status

### Source-verified / parsed

- Captured live SSV scope and information pages on 2026-12-18; latest enriched snapshot `pol_1280c413842e` (COMPLETE, v3, retrieved 2026-12-18T14:58:56Z) parses 10 impacts, 4 reward tiers incl. fixed amounts, all 7 known issues, 2 audit links, KYC, `category_3`, 8 prohibited activities, 6 out-of-scope rules, PoC requirement, and raw source storage.
- Local source repository pinned at commit `d4fcb0b767dc4a4fa57072a5b603edba221bde94` (retrieved 2026-12-18T13:14:06Z); audit PDFs present; no PDF text extraction.
- Research source register contains 11 program/platform sources in `research_sources`; the program research gate currently reports **PROGRAM_RESEARCH_INCOMPLETE (5/7)** with `manual_code_review` and `validated_findings_and_impact_mapping` blocking.

### Static-analysis candidates only (no confirmed vulnerability)

Audit `aud_8ddaf42bc7ea` produced **6 candidates**, all state `TRIAGED`, severity `UNRATED` (per `LAUNCH_READINESS_SSV.md` §2 and `findings` table):

| Finding ID | Class | Location |
| --- | --- | --- |
| `fnd_0149b58ee3d9` | token-compatibility | `SSVStaking.stake` L53 |
| `fnd_08d464b34289` | precision-loss | `ClusterLib.isLiquidatableWithVUnits` L93 |
| `fnd_e35551b7a3c3` | precision-loss | `ClusterLib.isLiquidatableWithEB` L65 |
| `fnd_ea889f7bbc8f` | precision-loss | `ClusterLib.vUnitsToEB` L368 |
| `fnd_42333a5a9c35` | unprotected-initializer | `OperatorLib.updateClusterOperatorsOnRegistration` L161 |
| `fnd_8a7e179434e4` | unprotected-initializer | `OperatorLib.generateBlockMasks` L477 |

A second audit `aud_cac0a89007a1` recorded the same six locations, also `TRIAGED` (severity field `MEDIUM` from Slither impact, still candidates only). Per `LAUNCH_READINESS_SSV.md`:
- Four PoC-class findings were `DEMONSTRATED` by Foundry on **isolated synthetic scenarios**, not against the SSV contract state machine.
- Impact mapping is unresolved; `report finding` validation returns `ok: false, gaps: ["impact mapping unresolved"]`.
- Coverage: 88 files / 83 contracts / 1,447 functions (1,039 externally reachable), Slither 0.11.6 with default detectors; 38/40 pragma specifiers satisfied by solc 0.8.24; `contracts/token/SSVToken.sol` (0.8.4) and `contracts/deprecated/RegisterAuth.sol` were not Slither-analysed; `echidna` absent; no LLM provider; no live-chain fork; no manual full SSV audit.

### Unresolved / not done

- **Manual audit completed; no qualifying in-scope vulnerability found; no deployed-state exploit PoC; no exact impact mapping required; no submission.** Static candidates remain TRIAGED/UNRATED.
- No candidate has been checked line-by-line against all 7 known issues and prior audit reports.
- No full manual review of the SSV codebase or protocol invariants.
- No LLM-assisted review, no invariant fuzzing, no live-chain fork reproduction.
- Current verification: full suite **258 passed, 1 warning** (`pytest -q`, 407.15s), ruff clean, mypy clean on 40 source files; real DB migrated to schema v10 and latest snapshot v3 stored with raw policy source. See `DEVELOPMENT_LEDGER.md` for commands and scope.
- The research gate deliberately remains incomplete (5/7 verified; `manual_code_review` NOT_RESEARCHED and `validated_findings_and_impact_mapping` UNDER_INVESTIGATION). This is the truthful state: the program terms are researched, but no manual full audit or validated finding exists.

### Bottom line

SSV program terms are captured and largely understood; static analysis produced **candidate leads only**. This is **not** a completed manual SSV audit and **not** a winning/ready submission.
