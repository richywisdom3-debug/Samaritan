# Source Register

**Prepared:** 2026-12-18; updated after the implementation/verification pass (see `DEVELOPMENT_LEDGER.md`)  
**Workspace:** `C:\Users\richy\Samaritan`  
**Capture root:** `C:\Users\richy\AppData\Local\Temp\immunefi_raw\`  
**Status values:** `CAPTURED`, `PARSED`, `PARTIAL`, `ACCESS_BLOCKED` (plus `MANUAL_REVIEWED` noted in Notes where applicable).

**Access-date basis:** capture file mtimes range **2026-12-18T14:35:41Z–2026-12-18T14:39:33Z**; canonical URLs were extracted from the captured HTML. No server-side access timestamp or HTTP status log was saved. Local database and repository records carry their own retrieval timestamps shown below.

---

## 1. Immunefi platform sources

| # | Source | URL / local capture | Type | Accessed / retrieved | Evidence status | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Immunefi Rules | https://immunefi.com/rules/ — `rules.html`, `rules.txt` | Official rules | 2026-12-18T14:35:41Z–14:36:26Z | CAPTURED | Read in full; prohibited whitehat/project behavior, KYC, PoC, AI/scanner report rule. |
| 2 | Common Vulnerability Exclusion List | https://immunefi.com/common-vulnerabilities-to-exclude/ — `exclusions.html`, `exclusions.txt` | Official exclusions | 2026-12-18T14:35:41Z–14:36:26Z | CAPTURED | Read in full; default exclusions and default prohibited testing activities (local forks only). |
| 3 | Severity Classification Systems index | https://immunefi.com/severity-classification-systems/ — `severity.html`, `severity.txt` | Official reference | 2026-12-18T14:35:41Z–14:36:26Z | CAPTURED | Lists v2.3/v2.2 in use; links to Help Center impacts article (not captured). |
| 4 | Severity System v2.3 | https://immunefi.com/immunefi-vulnerability-severity-classification-system-v2-3/ — `sev_v23.html`, `sev_v23.txt` | Official severity reference | 2026-12-18T14:36:53Z–14:37:03Z | CAPTURED | Four-level scale; impacts and out-of-scope/prohibited lists read. |
| 5 | Severity System v2.2 | https://immunefi.com/immunefi-vulnerability-severity-classification-system-v2-2/ — `sev_v22.html`, `sev_v22.txt` | Official severity reference | 2026-12-18T14:36:53Z–14:37:04Z | CAPTURED | Five-level scale including None; compared with v2.3. |
| 6 | Immunefi Top 10 Bugs | https://immunefi.com/immunefi-top-10/ — `top10.html`, `top10.txt` | Official research/reference | 2026-12-18T14:37:32Z | CAPTURED | V01–V10 classes, prevention, references; read in full. |
| 7 | Learn with Immunefi | https://immunefi.com/learn/ — `learn.html`, `learn.txt` | Learning index | 2026-12-18T14:37:30Z | CAPTURED | Index of resources/help articles; linked articles not fetched. |
| 8 | Responsible Publication Policy | https://immunefi.com/responsible-publication/ — `responsible_pub.html`, `responsible_pub.txt` | Official policy | 2026-12-18T14:37:33Z | CAPTURED | Categories 1–3 table, global standards, penalties; read in full. |
| 9 | Safe Harbor | https://immunefi.com/safe-harbor/ — `safe_harbor.html`, `safe_harbor.txt` | Platform page | 2026-12-18T14:37:32Z | CAPTURED | Reviewed; not central to SSV bounty rules. |
| 10 | Case Studies index | https://immunefi.com/case-studies/ — `case_studies.html`, `case_studies.txt` | Platform blog/case index | 2026-12-18T14:37:31Z | CAPTURED | Captured for orientation; not primary evidence in case studies dossier. |
| 11 | Help Center / Zendesk articles (impacts, PoC guidelines, Hacker's Guide) | Linked from `severity.html`, `rules.html`, `learn.html`; not captured | Help Center articles | Not captured | ACCESS_BLOCKED | Task context reports 401/403; no local capture verifies status. Exact article URLs/contents unverified. |

---

## 2. SSV Network program sources

| # | Source | URL / local capture | Type | Accessed / retrieved | Evidence status | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| 12 | SSV Network program scope | https://immunefi.com/bug-bounty/ssvnetwork/scope/ — `ssv_scope.html`, `ssv_scope.txt` | Official program scope page | 2026-12-18T14:36:25Z–14:36:27Z | CAPTURED | 3 assets, 10 impacts, 3 Critical/3 High/3 Medium/1 Low, max $250k, PoC required, KYC required, vault program. |
| 13 | SSV Network program information | https://immunefi.com/bug-bounty/ssvnetwork/information/ — `ssv_main.html`, `ssv_main.txt` | Official program terms page | 2026-12-18T14:36:25Z–14:36:27Z | CAPTURED | Rewards, critical calculation, aggregate 150k SSV cap, disclosure, audits, all 7 known issues, KYC, Primacy, prohibited activities. |
| 14 | Stored SSV policy snapshots | `data/samaritan.db` → `policy_snapshots`: v1 `pol_cc5a6a6ba281`, v2 `pol_1e230171d0f6`, latest v3 `pol_1280c413842e` hash `69fa9dee…` | Parsed policy snapshots | v1 2026-12-18T13:13:32+00:00; v2 14:52:08+00:00; v3 14:58:56+00:00 | PARSED | v1 preserved as partial schema record; v2 intermediate preserved. v3 enriched: 10 impacts, 3 addresses (vault/placeholder nuance), 4 reward tiers incl. fixed rewards, 7 fully resolved known issues, 2 Quantstamp audit links, KYC, `category_3`, 8 prohibited activities, 6 out-of-scope rules, raw source in `policy_sources`. DB schema v10. |
| 15 | SSV policy test fixture | `tests/fixtures/policy/immunefi_ssvnetwork_scope.html` | Test fixture (program page) | File mtime 2026-12-17 20:33 local | CAPTURED | Read; matches captured scope (assets/impacts/exclusions). Used for parser tests, not live evidence. |
| 16 | SSV Network source repository | `data/repos/ssv-network`; commit `d4fcb0b767dc4a4fa57072a5b603edba221bde94` (commit date 2026-12-17T00:07:51+01:00) | Repository | Retrieved 2026-12-18T13:14:06+00:00 (DB `repositories`) | CAPTURED | Verified `git rev-parse HEAD`; source of static analysis. Scope page does not list a repo asset. |
| 17 | SSV audit PDFs | `data/repos/ssv-network/contracts/audits/` — 5 Quantstamp PDFs (2023-03-24 v1.0.0-rc3, 2023-10-30 v1.0.2, 2024-02-15 v1.1.0, 2024-07-04 v1.2.0, 2026-04-10 v2.0.0) | Audit reports | Present in pinned repo retrieved 2026-12-18 | PARTIAL | Files present; **not text-extracted/parsed**; contents unverified. Program page lists Quantstamp audits completed 3 Jul 2024 and 25 Feb 2026. |
| 18 | Existing SAMARITAN audit records | `data/samaritan.db` audits `aud_8ddaf42bc7ea`, `aud_cac0a89007a1`; findings `fnd_0149b58ee3d9`, `fnd_08d464b34289`, `fnd_e35551b7a3c3`, `fnd_ea889f7bbc8f`, `fnd_42333a5a9c35`, `fnd_8a7e179434e4` (plus duplicates in second audit) | Local audit/finding records | Created 2026-12-18T13:14–13:52Z | PARSED | All `TRIAGED`; first audit severity `UNRATED`; 4 Forge synthetic PoC runs `DEMONSTRATED` per DB; no confirmed vulnerability, impact unmapped. |

---

## 3. Bug-fix reviews / case-study sources

| # | Source | URL / local capture | Type | Accessed / retrieved | Evidence status | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| 19 | Raydium Tick Manipulation Bugfix Review | https://immunefi.com/blog/bug-fix-reviews/raydium-tick-manipulation-bugfix-review/ — `post_raydium.html`, `post_raydium.txt` | Bug-fix review | 2026-12-18T14:39:33Z | CAPTURED | Published 2024-09-02 (HTML metadata); $505k RAY; root cause/fix captured. |
| 20 | Top 5 Bugs from the Fuel Attackathon | https://immunefi.com/blog/bug-fix-reviews/top-5-bugs-from-the-fuel-attackathon/ — `post_fuel.html`, `post_fuel.txt` | Bug-fix review | 2026-12-18T14:39:32Z | CAPTURED | Published 2024-09-25; 5 bugs and report numbers; report #5 corrected to 32465 in article. |
| 21 | Top 3 Bugs from the ThunderNFT Invite Only Program | https://immunefi.com/blog/bug-fix-reviews/top-3-bugs-from-the-thundernft-invite-only-program/ — `post_thunder.html`, `post_thunder.txt` | Bug-fix review | 2026-12-18T14:39:31Z | CAPTURED | Published 2024-12-18; 3 bugs; all fixed. Capture contains stray Shardeum sentence at L9. |
| 22 | Sky Remote Code Execution Bugfix Review | https://immunefi.com/blog/bug-fix-reviews/sky-remote-code-execution-bugfix-review/ — `post_sky_rce.html`, `post_sky_rce.txt` | Bug-fix review | 2026-12-18T14:39:31Z | CAPTURED | Published 2025-02-25; $50k; gray-matter eval RCE; no report ID captured. |
| 23 | Top 3 Bugs from the Shardeum Ancillaries Audit Competition | https://immunefi.com/blog/bug-fix-reviews/top-3-bugs-from-the-shardeum-ancillaries-audit-competition/ — `post_shardeum_anc.html`, `post_shardeum_anc.txt` | Bug-fix review | 2026-12-18T14:39:32Z | CAPTURED | Published 2024-11-12; reports 34508, 33692, 34298. |
| 24 | Top 3 Bugs from the Shardeum Core Audit Competition | https://immunefi.com/blog/bug-fix-reviews/top-3-bugs-from-the-shardeum-core-audit-competition/ — `post_shardeum_core.html`, `post_shardeum_core.txt` | Bug-fix review | 2026-12-18T14:39:32Z | CAPTURED | Published 2024-10-29; reports 34456, 33696, 33632; summaries only, no code excerpts. |
| 25 | Web3 Security Library README | Local `w3lib_readme.txt` / `.md`; source URL not recorded in capture | Repository index | 2026-12-18T14:38:39Z | CAPTURED | Index of resources; reviewed for context. |
| 26 | Immunefi bugfix writeups index | Local `writeups_readme.txt` / `.md`; links to `github.com/immunefi-team/Web3-Security-Library/blob/main/BugFixReviews/README.md`; exact fetch URL not recorded | Repository index | 2026-12-18T14:38:39Z | CAPTURED | Lists historical writeups/payouts; used for context, not as primary SSV evidence. |

---

## 4. Local workspace sources

| # | Source | Path | Type | Accessed / retrieved | Evidence status | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| 27 | Launch-readiness ledger | `docs/LAUNCH_READINESS_SSV.md` | Local verification record | Read 2026-12-18 | CAPTURED | Historical record: 244→247 passed tests, selftest 24/24, lint/mypy clean, audit IDs, coverage limits, no confirmed vulnerability. Current verification is recorded in `docs/research/DEVELOPMENT_LEDGER.md`. |
| 28 | SAMARITAN README | `README.md` | Local documentation | Read 2026-12-18 | CAPTURED | Analysis layers, truthfulness guarantees, benchmark caveats (noise filter; benchmark measures annotations, not precision). |
| 29 | SAMARITAN build directive | `AGENTS.md` | Local spec | Read 2026-12-18 | CAPTURED | Phases 1–9 in §19; used for `DEVELOPMENT_LEDGER.md`; also requirements for reports, no auto-submit, no remote push. |
| 30 | Implemented research-gate slice | `src/samaritan/bounty/research.py`, `src/samaritan/bounty/program.py`, `src/samaritan/database/__init__.py`, `src/samaritan/cli.py`, `src/samaritan/api/app.py` | Local code | Implemented and verified 2026-12-18 | COMPLETED_AND_VERIFIED | Added schema v10 tables (`policy_sources`, `research_sources`, `program_research`), enriched parser, CLI/API research gate and source register, and tests; real DB migrated and enriched snapshot v3 stored. Gate correctly remains incomplete (5/7) pending manual code review and validated findings. |

---

## 5. Other captures present but not used as primary evidence

Captured under `C:\Users\richy\AppData\Local\Temp\immunefi_raw\` on 2026-12-18: `home`, `bounties`, `reports`, `blog`, `blog_bugfix`, `blog_research`, `leaderboard`, `hall_of_fame`, `hackers`, `bug_bounty_program`, `case_plether`, `case_alchemix`, `boosts_readme`. These were not needed for the platform dossier, SSV profile, or case studies; their contents were not relied on for any claim above. `case_plether` and `case_alchemix` are case-study pages but were not analyzed.

**No remote upload, push, or publication was performed.** These documentation files are local only.
