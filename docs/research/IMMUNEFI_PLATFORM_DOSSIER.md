# Immunefi Platform Dossier (for SAMARITAN)

**Prepared:** 2026-12-18 (verified from captured official pages; implementation follow-up recorded in `DEVELOPMENT_LEDGER.md`)  
**Evidence basis:** raw page captures in `C:\Users\richy\AppData\Local\Temp\immunefi_raw\`  
**Capture timestamps (file mtime, UTC):** 2026-12-18T14:35:41Z to 2026-12-18T14:39:33Z  
**Canonical URLs:** extracted from the captured HTML (`<link rel="canonical">`); local captures are cited inline as `file.txt` / `file.html`.

> Scope note: this dossier records only what the captures support. Anything not in the captures is marked **not captured / unverified**.

---

## 1. Platform rules relevant to SAMARITAN

Source: `rules.txt` / `rules.html` — https://immunefi.com/rules/ (CAPTURED 2026-12-18).

The rules state they apply in addition to each program's own rules, and that violations can lead to suspension or permanent ban, forfeiture of reports, and zero payout (`rules.txt` L2-L6).

### Directly relevant prohibitions for an automated research workspace

| Rule (short quote from `rules.txt`) | Relevance to SAMARITAN |
| --- | --- |
| "Any testing with mainnet or public testnet contracts. Testing on mainnet or public testnet is grounds for an immediate and permanent ban" (L9) | Local analysis only; no live-chain interaction without explicit human authorization. |
| "Misrepresenting assets in scope", "Misrepresenting severity", "Misrepresenting impacts" (L10-L12) | Findings must stay `TRIAGED`/`UNRATED` until mapped to the exact program asset and impact wording. |
| "Automated testing of services that generates significant amounts of traffic" (L13) | No high-traffic automation against any target or platform service. |
| "Exploiting/attacking or threatening to exploit/attack a project on Immunefi" (L14) | No exploitation outside authorized local reproduction. |
| "Publicly disclosing a bug report--or even the existence of a bug report for a specific project--before it has been fixed and paid" (L33) | No publication; reports remain local. |
| "Failing to abide by the Responsible Publication Policy categories set by projects" (L34) | SSV is Category 3: Approval Required (see §5). |
| "Placeholder bug submissions" / "Submitting spam/very low-quality bug reports" (L36, L40) | Reports must be complete and evidence-backed; current report validation refuses incomplete mapping. |
| "Submitting a bug report with no PoC or an incomplete PoC if it is required by the project's bug bounty program" (L42) | SSV requires PoC for all severities. |
| "Submitting AI-generated/automated scanner bug reports that lack the required information regarding the vulnerability's impact on the reported asset" (L47) | Scanner output alone is not a report; impact on the reported asset is mandatory. |
| "Submitting fixes to a project's repository without their express consent" (L48) | No code changes to target repositories. |
| "Failing to provide KYC information necessary for a bug report payment within a reasonable length of time" (L43) | SSV requires KYC for payout. |
| "Routing around Immunefi and communicating with a project directly" (L45) | All submission/communication is through Immunefi by a human. |

Also prohibited: contacting non-support staff about a report, harassment, "beg bounty" behavior, requesting gas fees, disputing a paid/closed report, phishing/social engineering, multiple accounts, AI/scanner submissions lacking impact information, unauthorized disclosure of sensitive information, mediation abuse (`rules.txt` L16-L51). Projects are likewise prohibited from stealth-fixing and several other behaviors (L52-L65).

---

## 2. Severity systems: v2.3 and v2.2

Source: `severity.txt` — https://immunefi.com/severity-classification-systems/ (CAPTURED 2026-12-18).  
Systems listed as **currently in use**: v2.3 and v2.2; v2.1, v2, v1.2 and earlier are "Being Phased Out" (`severity.txt` L5-L13). Each project lists its severity classification on its program page in "Rewards by Threat Level" (L4).

### v2.3 (`sev_v23.txt`, https://immunefi.com/immunefi-vulnerability-severity-classification-system-v2-3/)

Quote: "At Immunefi, we classify bugs on a simplified 4-level scale: Critical, High, Medium, Low" (`sev_v23.txt` L2-L6).

- **Smart Contracts**
  - **Critical:** governance voting manipulation deviating from voted outcome; direct theft of user funds (not unclaimed yield); direct theft of user NFTs (not unclaimed royalties); permanent freezing of funds/NFTs; unauthorized NFT minting; predictable/manipulable RNG abuse; unintended alteration of NFT representation; protocol insolvency (L37-L46).
  - **High:** theft of unclaimed yield/royalties; permanent freezing of unclaimed yield/royalties; temporary freezing of funds/NFTs (L47-L53).
  - **Medium:** contract unable to operate due to lack of token funds; block stuffing; griefing; theft of gas; unbounded gas consumption (L54-L59).
  - **Low:** contract fails to deliver promised returns, but doesn't lose value (L60-L61).
- **Blockchain/DLT:** 4 levels; Critical includes total network shutdown, permanent chain split requiring hard fork, direct loss of funds, permanent freezing of funds (L14-L33).
- **Websites and Apps:** 4 levels; Critical includes arbitrary system commands, sensitive server data/files, taking down app/website, unauthorized state-modifying actions, wallet interactions, theft (L62-L116).
- Note: "if the exploit requires elevated privileges or uncommon user interaction, the level of the bug may be downgraded to reflect that or rejected" (L9-L12).

### v2.2 (`sev_v22.txt`, https://immunefi.com/immunefi-vulnerability-severity-classification-system-v2-2/)

Quote: "simplified 5-level scale: Critical, High, Medium, Low, None" (`sev_v22.txt` L2-L7).

Key differences visible in capture: includes a **None** level for best practices / misconfigured SPF-DMARC / missing headers / automated scanner reports without demonstrated impact / UI-UX recommendations / non-future-proof NFT rendering (L120-L125); Smart Contract Critical includes "Miner-extractable value (MEV)" (L43); severity numbering is 5 Critical through 1 None rather than 4-1. The default out-of-scope and prohibited-activity lists are substantively the same as v2.3 (`sev_v22.txt` L34-L125 vs `sev_v23.txt` L117-L168).

---

## 3. Primacy of Impact vs Primacy of Rules

Source for the program application: `ssv_main.txt` L79-L87 (https://immunefi.com/bug-bounty/ssvnetwork/information/). Platform-wide explanation of the terms was not separately captured beyond the program page; the program page defines the application.

SSV Network adheres to **Primacy of Impact** for Smart Contract **Critical, High, Medium and Low** (`ssv_main.txt` L80-L84). Quote:

> "If a category's severity level is covered within the Primacy of Impact, it means that even if the impacted asset is not in-scope but is owned by the project, then it would be considered as in-scope of the bug bounty program as long as it involves an impact under that respective severity level. When submitting a report, just select the Primacy of Impact asset placeholder." (L85)

Also: "Testnet and mock files are not covered under the Primacy of Impact." (L86), and "All other severity levels not listed here are considered under the Primacy of Rules, which means that they are bound by the terms of the bug bounty program." (L87).

The SSV scope page lists the placeholder asset **Primacy Of Impact** added 5 October 2023 (`ssv_scope.txt` L36, L52-L55).

---

## 4. Top 10 smart contract vulnerability classes

Source: `top10.txt` — https://immunefi.com/immunefi-top-10/ (CAPTURED 2026-12-18). Introduced as the ten most common smart contract vulnerabilities for EVM-based chains, derived from Q1 2023 hacks and historical bugfix reviews (`top10.txt` L6).

| ID | Class | Core issue (from capture) | Relevance to SSV/SAMARITAN candidates |
| --- | --- | --- | --- |
| V01:2023 | Improper Input Validation | Inputs not validated/sanitized; can manipulate logic or cause unexpected behavior (L18-L25). | SSV cluster functions consume caller-supplied cluster state; uninitialized locals and validation gaps are the main static candidate categories. |
| V02:2023 | Incorrect Calculation | Incorrect/inconsistent math, precision/range assumptions, corner cases (L42-L50). | Directly relevant to cluster fee/EB accounting and precision-loss candidates. |
| V03:2023 | Oracle/Price Manipulation | Abuse of external price/data sources; stale prices, shallow liquidity (L65-L72). | SSV uses periodic EB roots; oracle/root staleness is explicitly a documented known issue, so generic "oracle" hits need known-issue exclusion. |
| V04:2023 | Weak Access Control | Missing/weak authorization on critical functions (L81-L89). | SSV has 26 access-controlled entry points (per `LAUNCH_READINESS_SSV.md`); candidate review must verify actual privilege boundaries. |
| V05:2023 | Replay Attacks/Signature Malleability | `ecrecover` lacks replay protection; nonce/signature encoding issues (L97-L106). | Mostly relevant if SSV/verification paths use signatures; no SSV signature candidate was produced in the recorded audit. |
| V06:2023 | Rounding Error | Fixed-point/decimal rounding discrepancies (L111-L119). | Divide-before-multiply candidates in `ClusterLib` are in this family but remain unconfirmed. |
| V07:2023 | Reentrancy | External call before state update (L123-L131). | No SSV reentrancy candidate recorded; generic reentrancy hits were noise-filtered in prior benchmark work (`README.md`). |
| V08:2023 | Frontrunning | Transaction ordering advantage; mempool visibility (L134-L142). | SSV documents 1-wei deposit front-running as an accepted design trade-off/known issue. |
| V09:2023 | Uninitialized Proxy | Uninitialized proxy/storage control (L145-L153). | Uninitialized-local static hits are not the same as an uninitialized proxy; must not be escalated without a path. |
| V10:2023 | Governance Attacks | Quorum/vote manipulation, flash-loaned voting power (L159-L167). | SSV scope excludes basic governance attacks; governance/privileged-address impacts are out of scope unless privileges are modified. |

The article's own prevention themes: fuzzing/symbolic execution and invariant testing to catch edge cases (V01/V02/V06), role-based access control and clear role documentation (V04), nonces and signature verification (V05), checks-effects-interactions and reentrancy guards (V07), commit-reveal/bundling (V08), and initialization checks (V09).

---

## 5. Responsible Publication Policy

Source: `responsible_pub.txt` — https://immunefi.com/responsible-publication/ (CAPTURED 2026-12-18).

| Report state | RP Category 1 (Transparent) | RP Category 2 (Notice Required) | RP Category 3 (Approval Required) |
| --- | --- | --- | --- |
| Fixed and paid | Publish at will | 21-day project notice/review | Project approval required |
| Duplicate / known issue | No | No | No |
| Closed out of scope or no-fix with bug unfixed | No | No | No |
| Closed by Immunefi | No | No | No |
| Mediation summary differs and bug fixed | Publish at will | 21-day notice/review | Project approval required |
| Project unresponsive/unresolved | No automatic right | No automatic right | No automatic right |

(`responsible_pub.txt` L13-L40)

**Category 3 rules (SSV's category, per `ssv_main.txt` L329-L330):** a researcher may immediately publish screenshots of the **severity** only; "You cannot publish the payout amount or project name. You must get explicit permission from the project in the Immunefi Dashboard to write a bugfix review or post any other information anywhere about the bug report." (`responsible_pub.txt` L60-L68). After consent: payout amount, project name, initial submission, mediation summary, summary of responses.

Global standards: publication right follows the project's category, not project silence; no publication during mediation; all parties abide by the category; violation merits "a final warning at minimum or a permanent ban and could result in the loss of your bug bounty reward for the report in question and the closure of all other reports." (`responsible_pub.txt` L69-L77).

**SAMARITAN implication:** SSV findings must not be published, summarized publicly, or shared outside the local workspace / authorized human review without explicit SSV approval through the Immunefi dashboard.

---

## 6. Testing rules and prohibited activities

Source: `exclusions.txt` (https://immunefi.com/common-vulnerabilities-to-exclude/) and default prohibited list in `sev_v23.txt` L160-L168 / `ssv_main.txt` L331-L340.

Prohibited by default (projects may add restrictions):

- "Any testing on mainnet or public testnet deployed code; all testing should be done on local-forks of either public testnet or mainnet"
- "Any testing with pricing oracles or third-party smart contracts"
- "Attempting phishing or other social engineering attacks against our employees and/or customers"
- "Any testing with third-party systems and applications (e.g. browser extensions) as well as websites (e.g. SSO providers, advertising networks)"
- "Any denial of service attacks that are executed against project assets"
- "Automated testing of services that generates significant amounts of traffic"
- "Public disclosure of an unpatched vulnerability in an embargoed bounty"
- "Any other actions prohibited by the Immunefi Rules"

These match SSV's captured "Prohibited Activities: Default prohibited activities" (`ssv_main.txt` L331-L340).

**Common vulnerability exclusions** (`exclusions.txt` L3-L51): attacks the reporter already exploited to damage; leaked keys/credentials; privileged addresses (governance/strategist) unless the contracts are intended to have no privileged access to the vulnerable functions; stablecoin depeg not caused by a code bug; GitHub secret mentions without proof they are in use in production; best-practice recommendations; feature requests; test/config files unless the program says otherwise. Smart-contract-specific exclusions: incorrect third-party oracle data (but not oracle manipulation/flash-loan attacks), basic economic/governance attacks (e.g. 51%), lack of liquidity impacts, Sybil attacks, centralization risks. Website/app exclusions include theoretical impacts without proof, physical/local-network access, self-XSS, no-impact CSRF/headers, scanner reports without demonstrated impact, etc. (`exclusions.txt` L19-L43).

---

## 7. Access gaps / unverified

- **Help Center / Zendesk articles:** the severity page links to an impacts-explanation article (URL present in HTML, target not captured) and the rules mention a PoC rules article (`rules.txt` L14, L42) and the Hacker's Guide/Help Center (`learn.txt` L17-L20). No Zendesk/Help Center capture exists in `immunefi_raw`. Task context reports 401/403 access failures; **no local capture verifies the exact status**, so those articles are **ACCESS_BLOCKED / unverified** here.
- **SSV severity-system version:** the captured SSV pages do not contain a `severitySystem` field or explicit "v2.3" text (grep returned none); SSV's 10 impacts match a subset of v2.3 Smart Contract labels, but the assigned version is **not explicitly captured**.
- **Platform-level Primacy of Impact definition:** only the SSV program page's definition was captured; no separate platform article on Primacy of Impact was fetched.
- **No HTTP request/status log** was saved alongside the captures; statuses for fetched pages are inferred from non-empty `.html`/`.txt` content and canonical tags, not response headers. Capture access time comes from file mtimes, not server timestamps.
- Pages captured but not relied on as primary evidence: `home`, `bounties`, `reports`, `blog`, `blog_bugfix`, `blog_research`, `leaderboard`, `hall_of_fame`, `hackers`, `bug_bounty_program`, `case_studies`, `case_plether`, `case_alchemix`, `safe_harbor`, `boosts_readme`, `w3lib_readme`, `writeups_readme`. The two case-study pages are captured but were not used as primary evidence in `SECURITY_RESEARCH_CASE_STUDIES.md`.
- **PoC Guidelines article** (linked from rules and SSV program page) was not captured, so its detailed requirements are not reproduced here.
