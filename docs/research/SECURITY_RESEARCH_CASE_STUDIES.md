# Security Research Case Studies — Source-Backed Methodology Takeaways

**Prepared:** 2026-12-18 (verified from captured bug-fix reviews; implementation follow-up recorded in `DEVELOPMENT_LEDGER.md`)  
**Evidence basis:** only the raw Immunefi bug-fix-review captures in `C:\Users\richy\AppData\Local\Temp\immunefi_raw\` (`post_*.txt` / `post_*.html`), captured 2026-12-18T14:39:31Z–14:39:33Z.  
**Limits:** the captures summarize selected findings; they do not include full report PoCs or complete patches unless quoted in the article. Details not present are marked **not captured**. All six articles state the vulnerabilities were **FIXED** as of publication.

---

## Summary matrix

| Case study (source capture) | Class(es) | Root cause in one line | Core validation gap |
| --- | --- | --- | --- |
| Raydium Tick Manipulation (`post_raydium.txt`) | Improper account/input validation (arbitrary account substitution) | `increase_liquidity` did not verify `remaining_accounts[0]` was the pool's `TickArrayBitmapExtension`, letting a caller flip tick bitmap state | No account-identity derivation check; tests did not cover malicious `remaining_accounts` |
| Fuel Attackathon — 5 bugs (`post_fuel.txt`) | Revert-path message emission; language ABI visibility; compiler register/DCE modeling; unchecked small-int overflow; gas metering mismatch | Multiple: effects on reverted tx, unintended external methods, dead-code elimination of live instruction, type-specific overflow, gas charged on wrong length | Missing negative/boundary/compiler-surface tests; assumptions about VM/compiler/library behavior |
| ThunderNFT IOP — 3 bugs (`post_thunder.txt`) | Missing ownership validation on order side change; hardcoded quantity; workflow logic/liveness | `update_order` allowed arbitrary NFT sell order; `execution_result.amount` hardcoded to 1; sell-order bid acceptance reverted | No invariant tying order ownership/quantity to settlement; no end-to-end bid-acceptance test |
| Sky RCE (`post_sky_rce.txt`) | Unsafe deserialization / code injection (RCE) | `gray-matter` parsed attacker-controlled Markdown with JavaScript engine enabled, running `eval` | Trusting a library's default unsafe option; untrusted URL → parser → command execution not traced |
| Shardeum Ancillaries — 3 bugs (`post_shardeum_anc.txt`) | Schema/extra-field injection; SameSite/CSRF+XSS chain; vulnerable dependency | Missing field allowlist on gossip receipt; CSRF token absent + XSS in 404 JSON; outdated Socket.IO | Trusting same-site cookies; sanitization only on success paths; no dependency CVE check |
| Shardeum Core — 3 bugs (`post_shardeum_core.txt`) | Missing signature verification; insufficient privileged-role validation; missing unexpected-field rejection | `repair_oos_accounts` accepted unverified account data; Golden Ticket validation insufficient; `signAppData` accepted extra fields | Unauthenticated internal endpoints; missing domain/field allowlists; no adversarial node tests |

---

## 1. Raydium Tick Manipulation Bugfix Review

- **Source URL:** https://immunefi.com/blog/bug-fix-reviews/raydium-tick-manipulation-bugfix-review/ (`post_raydium.canonical`; published 2024-09-02)
- **Program/target:** Raydium AMM (Solana), CLMM, `increase_liquidity.rs`; reported 10 January 2024 by whitehat `@riproprip`; bounty **$505,000 in RAY tokens** (`post_raydium.txt` L6-L9).
- **Vulnerability class:** Improper input/account validation — unverified account passed via `remaining_accounts`.
- **Root cause:** `increase_liquidity` checks `pool_state.is_overflow_default_tickarray_bitmap(vec![tick_lower, tick_upper])` and, when true, takes `Some(&remaining_accounts[0])` without verifying it is the correct `TickArrayBitmapExtension` for the pool (`post_raydium.txt` L31-L46, L82-L101). An attacker can supply a different pool's bitmap extension (article describes creating a secondary pool and using its bitmap), flip tick status, bypass liquidity-removal checks at price ticks, and repeatedly double-count liquidity until swaps yield excessive Token A/B (L137-L159).
- **Fix captured:** add `require_keys_eq!(remaining_accounts[0].key(), TickArrayBitmapExtension::key(pool_state_loader.key()));` inside the conditional (L160-L174).
- **What validation missed:** (1) account identity must be bound to the pool state, not merely present; (2) `remaining_accounts` are untyped caller-supplied accounts and require explicit validation; (3) no negative test for a valid-looking but wrong bitmap account; (4) the exploit required a multi-step state sequence (create/zero/manipulate ticks), not a single-call pattern.
- **Implications for SAMARITAN:**
  - Add/keep checks for “caller-supplied account/address must equal deterministic derivation” and account-ownership binding; generic scanner hits rarely establish this.
  - Candidate triage should look for missing validation on every externally supplied account/parameter, especially arrays like `remaining_accounts`.
  - PoC scenarios should model cross-instance substitution (attacker-controlled account from another pool) and multi-transaction state changes, not only isolated arithmetic.

---

## 2. Top 5 Bugs from the Fuel Attackathon

- **Source URL:** https://immunefi.com/blog/bug-fix-reviews/top-5-bugs-from-the-fuel-attackathon/ (`post_fuel.canonical`; published 2024-09-25)
- **Program/target:** Fuel Attackathon (June 17–July 22, 2024), pool up to **$1,000,000 USDC**; article says all vulnerabilities fixed as of publication (`post_fuel.txt` L6-L7, L9-L9). Assets span `fuel-core`, `sway`, `sway-lib-std`, `fuel-vm`.

### 2.1 Messages to L1 included during reverts allows theft from bridge — Report 32965

- **Severity/impact (captured):** Critical — Direct loss of funds. Asset: `FuelLabs/fuel-core` v0.31.0.
- **Class:** Reverted-execution state/message handling (bridge withdrawal replay).
- **Root cause:** `executor/src/executor.rs::update_execution_data` extends `execution_data.message_ids` from `MessageOut` receipts of the current transaction **even when `reverted == true`** (`post_fuel.txt` L9-L52). A user can emit a message to L1 and revert the L2 tx, undoing the token burn while the L1 message remains relayable; repeating drains bridge funds (L52-L56).
- **What validation missed:** The invariant “a reverted transaction must not produce cross-chain effects” was not enforced/tested. Revert path shared the message-collection code with success path.
- **SAMARITAN implication:** Treat revert/failure branches as first-class attack paths. Evidence checks should assert no persistent external effect (message, transfer, approval) on reverted execution. Candidate scenarios need “success then revert/replay” sequences.

### 2.2 ABI Supertraits are available externally — Report 33351

- **Severity/impact:** Critical — Direct loss of funds. Asset: `FuelLabs/sway` v0.61.2.
- **Class:** Language/ABI visibility violation (unintended externally callable method).
- **Root cause:** ABI supertrait methods were intended to be inherited internally, but were exposed externally; example calls `renounce_ownership()` from a contract that only declared `abi MyAbi : Ownable` (`post_fuel.txt` L57-L116). Comment in `sway-core/src/language/ty/program.rs::validate_root` says supertraits “do not expose their methods to the user,” but actual ABI did (L62-L69).
- **What validation missed:** Compiler tests verified source-level intent, not the generated external ABI surface; no test asserted that supertrait methods are unreachable via external calls.
- **SAMARITAN implication:** Source/regex review cannot prove ABI surface. For compiled targets, compare intended interface against compiler-generated ABI and flag externally reachable methods that should be internal. Access-control candidates must be checked against actual callability.

### 2.3 Sway compiler wrongly modeled WQAM register usage — Report 32269

- **Severity/impact:** High — Incorrect sway optimization leading to incorrect bytecode. Asset: `FuelLabs/sway` commit `7b56ec…`.
- **Class:** Compiler backend bug — incorrect liveness/register modeling causing DCE of live code.
- **Root cause:** `virtual_ops.rs::use_registers` omitted `r1` for `WQAM`, though WQAM uses `r1` as a memory pointer; dead-code elimination treated results as dead and removed needed instructions (`post_fuel.txt` L156-L173).
- **What validation missed:** Compiler optimization tests did not cover this instruction's true read/write register semantics; no differential check of optimized vs unoptimized behavior for that opcode.
- **SAMARITAN implication:** Analyzer/toolchain findings can originate in the compiler/tool itself, not just application source. For high-value compiler-level claims, require differential execution/bytecode comparison; report tool-version scope explicitly (SAMARITAN already records Slither/solc versions).

### 2.4 Lack of overflow protection in `pow` for unsigned integers in standard libraries — Report 33227

- **Severity/impact:** Medium — article lists impact “Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield.” Asset: Sway stdlib `math.sw`.
- **Class:** Unchecked arithmetic / overflow (type-specific).
- **Root cause:** `pow` for `u8`, `u16`, `u32` used raw `exp` without overflow protection; VM handles overflow for `u64`/`u256` only, so smaller types wrap (`post_fuel.txt` L175-L204). Capture includes a contract and test showing wrapped results (`20.pow(2)` on u8, `1000.pow(4)` on u32) (L205-L260).
- **What validation missed:** Boundary testing per integer width; assumption that VM overflow checks apply uniformly to all types.
- **SAMARITAN implication:** Arithmetic candidates should enumerate exact type widths and boundary inputs in PoC; do not generalize overflow behavior across types. This aligns with SAMARITAN's precision/overflow classes.

### 2.5 CCP instruction low-cost memory clearing — Report 32465

- **Severity/impact:** High — Modification of transaction fees outside of design parameters. Asset: `FuelLabs/fuel-vm`.
- **Class:** Resource/gas metering mismatch.
- **Root cause:** `code_copy` (CCP) charges gas based on contract bytecode length, but copies/zero-fills using caller `offset` and `length`; large offset yields empty source and zero-fills `length` bytes cheaply (`post_fuel.txt` L262-L304). Capture includes PoC test measuring remaining gas (L306-L356). Note in article: report number was corrected from 33519 to 32465 (L357).
- **What validation missed:** Metering invariant “gas charged must cover worst-case work actually performed,” including zero-fill semantics and extreme offsets/lengths.
- **SAMARITAN implication:** Include economic/resource-metering checks (gas, fee, gas griefing/block stuffing) where in scope; PoC should measure actual cost vs expected. This maps to Medium impact classes like “Theft of gas” in SSV scope.

---

## 3. Top 3 Bugs from the ThunderNFT Invite Only Program

- **Source URL:** https://immunefi.com/blog/bug-fix-reviews/top-3-bugs-from-the-thundernft-invite-only-program/ (`post_thunder.canonical`; published 2024-12-18)
- **Program/target:** ThunderNFT Invite-Only Program on Fuel (Sway), 12 Aug–2 Sep 2024; 12 invited researchers; **41 valid reports rewarded from $65,000 USDC** (`post_thunder.txt` L6-L8). All fixed. Article text at L9 mistakenly says “Shardeum Ancillaries audit competition” (capture/editorial artifact); the article title and findings are ThunderNFT. Report numbers and finders below are as captured.

### 3.1 Insufficient validation in order modifications leading to theft of NFTs — Report 34980

- **Finder/severity:** Solosync6 — Critical. Asset: `contracts-v1/thunder_exchange/src/main.sw`.
- **Class:** Missing ownership/authorization validation in state transition.
- **Root cause:** `update_order` allows changing an order from buy to sell side; `_validate_maker_order_input` permits side switching but does not verify the attacker owns the NFT. Attacker creates buy orders for valuable NFTs, converts them to sell orders without ownership, then calls `cancel_order`; contract relies on strategy returning order info without additional ownership verification, transferring the arbitrary NFT to the attacker (`post_thunder.txt` L10-L23).
- **What validation missed:** Ownership invariant across order lifecycle (`maker` of a sell order must custody/own the asset); cancellation settlement trusted order data without re-checking ownership.
- **SAMARITAN implication:** Model multi-step state transitions and check asset custody/ownership at each transition, not only at creation. Cancellation/refund paths are attacker-reachable and must validate entitlement at settlement.

### 3.2 Hardcoded logic in execution result library leads to maker losses — Report 34534

- **Finder/severity:** NinetyNineCrits — Critical. Asset: `contracts-v1/libraries/src/execution_result.sw`.
- **Class:** Hardcoded value / incorrect calculation (input not propagated).
- **Root cause:** Makers specify desired quantity in `MakerOrder`, but when a taker fulfills, `_execute_sell_taker_order` results in the maker receiving only 1 unit while being charged full price because `execution_result.amount` is hardcoded to 1 (`post_thunder.txt` L24-L32). For ERC1155, maker gets 1 token regardless of requested quantity.
- **PoC steps captured:** deploy/init; deploy ERC1155 with arbitrary mint; taker mints 10; maker orders 10 units; taker fills transferring only 1 (tx fails if more sent); verify maker receives 1 (L33-L40).
- **What validation missed:** Test did not assert delivered quantity equals requested quantity, or compare charged amount with delivered amount. A constant was never varied.
- **SAMARITAN implication:** Look for hardcoded literals in settlement/accounting paths; PoC should assert user-specified quantity/amount is actually delivered and that fees/charges match. Input-propagation tests across order→fill paths.

### 3.3 Flawed logic in ThunderExchange: NFT owners with sell order blocked from accepting bids — Report 34714

- **Finder/severity:** zeroK — Medium. Asset: `contracts-v1/thunder_exchange/src/main.sw`.
- **Class:** Business-logic/liveness defect (state mismatch in workflow).
- **Root cause:** `_execute_sell_taker_order` validates `msg_asset()`; after `place_order` on sell side transfers NFT to ThunderExchange, the seller no longer holds the asset_id, so calling `execute_order` to accept a bid fails the built-in transfer check and reverts (`post_thunder.txt` L41-L57).
- **What validation missed:** No end-to-end multi-actor workflow test for “seller lists NFT then accepts an existing bid”; unit tests covered individual operations but not custody transition interaction.
- **SAMARITAN implication:** Include full workflow/state-machine tests across actors (list → bid → accept/cancel). Medium-severity liveness/logic defects can be real findings even without direct fund theft; keep severity honest.

---

## 4. Sky Remote Code Execution Bugfix Review

- **Source URL:** https://immunefi.com/blog/bug-fix-reviews/sky-remote-code-execution-bugfix-review/ (`post_sky_rce.canonical`; published 2025-02-25)
- **Program/target:** Sky (formerly MakerDAO), web app `vote.makerdao.com`; reported 25 September 2023 by researcher `xss`; fixed 28 September 2023; validated within two days; **$50,000 maximum critical bounty** per their BBP (`post_sky_rce.txt` L6-L8). Report ID not captured.
- **Vulnerability class:** Unsafe deserialization / code injection → remote code execution (Web2/app).
- **Root cause:** Proposal creation accepts a URL to a `.md` file; the app parses it with `gray-matter` **without disabling the JavaScript engine**, which runs `eval` on Markdown content. Attacker-controlled Markdown could inject the `javascript` argument and execute system commands such as `cat /etc/passwd` via a gist and read the output through the polling API (`post_sky_rce.txt` L18-L24).
- **Fix captured:** route Markdown through `matterWrapper`, which validates input and disables the JS engine by overriding `parse`/`stringify` to return empty values (L25-L27).
- **What validation missed:** Library's default insecure option (`gray-matter` JS engine/eval) not disabled; untrusted remote Markdown URL → parser → command execution chain not threat-modeled; no security test with malicious front-matter. Attack surface was a configuration default, not custom code.
- **Implications for SAMARITAN:**
  - Web/app scope needs taint analysis from user-controlled URL/file content into parsers/deserializers and command execution; Solidity-only rules are insufficient.
  - Check dependency/library configuration for dangerous defaults (eval/JS engine, YAML unsafe load, template injection), not just package CVEs.
  - Severity mapping for app RCE: “Execute arbitrary system commands” / sensitive file retrieval is Critical under v2.3.
  - PoC must demonstrate the full chain and observable output, not merely that a library is present.

---

## 5. Top 3 Bugs from the Shardeum Ancillaries Audit Competition

- **Source URL:** https://immunefi.com/blog/bug-fix-reviews/top-3-bugs-from-the-shardeum-ancillaries-audit-competition/ (`post_shardeum_anc.canonical`; published 2024-11-12)
- **Program/target:** Shardeum Ancillaries + Shardeum Core simultaneous audit competitions, 8 July–14 August 2024; 52 submissions rewarded from a pool up to **$500,000 USDC** (shared across both); active development allowed real-time fixes; all fixed as of publication (`post_shardeum_anc.txt` L6-L9).

### 5.1 Malicious Archiver can overwrite account data on any active archiver — Report 34508

- **Finder/severity:** periniondon630 — Critical. Asset: `shardeum/archive-server`.
- **Class:** Untrusted input / extra-field mass assignment in gossip path.
- **Root cause:** `collectMissingReceipts` validates only that supplied receipt data matches `txId` and `txTimestamp` and forwards the whole receipt object to `storeReceiptData` without filtering extra fields (`post_shardeum_anc.txt` L10-L30). A malicious archiver attaches global account-config fields to a receipt; victim archiver interprets them as instructions and updates global network account settings. Attack sequence: gossip request → victim requests receipt details → malicious archiver returns crafted receipt → victim stores it (L127-L156).
- **What validation missed:** No allowlist/schema on receipt object; equality check on two fields treated as sufficient validation; trust boundary between archivers/gossip peers not tested with malicious payloads.
- **SAMARITAN implication:** Input validation must reject unexpected fields, not merely check required ones (also mirrored in Shardeum Core #3). For protocol/service targets, model trust boundaries and malicious-peer tests; generic Solidity tools would not cover TS/Node services.

### 5.2 Bypassing SameSite through XSS to shutdown node — Report 33692

- **Finder/severity:** neplox, `@neploxaudit` — Low. Asset: `shardeum/validator-gui`.
- **Class:** CSRF protection weakness chained with reflected XSS (same-site boundary).
- **Root cause:** `validator-gui` relied solely on `SameSite=Strict` without CSRF tokens; SameSite cookies are still sent for same-site requests across subdomains/ports. XSS in `shardus-core` `/src/p2p/SyncV2/routes.ts` `validatorListRoute` reflected the user-supplied `hash` unsanitized in a 404 JSON error, allowing `<img onerror=fetch('https://validator-gui.example.com/api/node/stop', {credentials:'include', method:'post'})>` to invoke the stop endpoint with the victim's session (`post_shardeum_anc.txt` L157-L175).
- **What validation missed:** Treating SameSite=Strict as complete CSRF protection; no CSRF token on state-changing endpoint; XSS in error responses overlooked; no test for chained cross-service attack (two apps hosted on same server).
- **SAMARITAN implication:** Findings can require chains across components; a Low standalone bug becomes meaningful when composed. Analyze error paths for unsanitized reflection, verify CSRF tokens rather than cookie flags alone, and document preconditions/severity honestly.

### 5.3 Archive-Server can be killed by connected shardus-instance — Report 34298

- **Finder/severity:** riproprip, `@riproprip` — Medium. Asset: `shardeum/archive-server`.
- **Class:** Vulnerable dependency / parser crash (DoS).
- **Root cause:** Archive Server used an outdated Socket.IO vulnerable to **CVE-2023-32695**; a connected shardus instance can send `42 [{"toString":"1337"}, "1337"]`, causing the parser to invoke a non-function `toString` property and crash (`post_shardeum_anc.txt` L176-L207).
- **What validation missed:** Dependency version/CVE review; malformed packet fuzzing of socket parser; assumption that connected peers are benign.
- **SAMARITAN implication:** For service targets, dependency vulnerability scanning (SCA) and malformed-input fuzzing are needed alongside source analysis. Keep dependency/version evidence attached to findings.

---

## 6. Top 3 Bugs from the Shardeum Core Audit Competition

- **Source URL:** https://immunefi.com/blog/bug-fix-reviews/top-3-bugs-from-the-shardeum-core-audit-competition/ (`post_shardeum_core.canonical`; published 2024-10-29)
- **Program/target:** same Shardeum competitions (8 July–14 August 2024, up to $500,000 USDC pool, 52 rewarded submissions); all fixed as of publication (`post_shardeum_core.txt` L6-L9). Report IDs/finders as captured; detailed code excerpts for these three are not in the capture (only summaries).

### 6.1 Account balance can be manipulated due to broken signature verification — Report 34456

- **Finder/severity:** neplox, `@neploxaudit` — Critical; impact Direct loss of funds. Asset: `shardeum/shardus-core` (`dev`).
- **Class:** Missing signature verification / authentication bypass on internal protocol endpoint.
- **Root cause:** Internal `repair_oos_accounts` endpoints are used by validators to restore broken accounts after consensus, but the passed account data's signatures are not verified; an attacker can forge a request to set any account to any value, breaking the `AccountPatcher` trie-hash consensus mechanism (`post_shardeum_core.txt` L10-L17).
- **What validation missed:** Treating internal endpoints as trusted; no signature verification or access control test with forged account data.
- **SAMARITAN implication:** Internal/“trusted” protocol paths are attack surface; verify signatures and caller authorization before state mutation. Impact mapping must connect to the actual endpoint/asset.

### 6.2 Taking over the network with Golden Ticket — Report 33696

- **Finder/severity:** ZhouWu — Critical; impact “Network not being able to confirm new transactions (total network shutdown)”. Asset: `shardeum/shardus-core` (`dev`).
- **Class:** Insufficient validation of privileged admission mechanism (authorization bypass).
- **Root cause:** The protocol's Golden Ticket mechanism intended for protocol operators had insufficient ticket validation, allowing anyone to join the validator network without fulfilling conditions; gaining majority seats gives control of consensus, network data, and availability (`post_shardeum_core.txt` L18-L26).
- **What validation missed:** No adversarial test that tickets from unauthorized parties are rejected; admission logic assumed operator-only use.
- **SAMARITAN implication:** Access-control analysis should cover role-granting/admission mechanisms, not just direct admin functions. Map network-level impacts to the relevant program's exact wording.

### 6.3 Decentralized operations could be performed without necessary consensus — Report 33632

- **Finder/severity:** neplox, `@neploxaudit` — Critical; impact total network shutdown. Asset: `shardeum/shardeum` (`dev`).
- **Class:** Missing input validation / unexpected fields in signed payload.
- **Root cause:** `signAppData` validates required fields (`nominator`, `nominee`, `stake`, `certExp`) but does not reject unexpected extra fields; a malicious validator can mislead other nodes into signing arbitrary data; with enough signatures, attacker can reconfigure the network to full control (`post_shardeum_core.txt` L27-L35).
- **What validation missed:** Required-field validation without allowlist/unknown-field rejection; signed payload domain separation not enforced; no test with extra fields.
- **SAMARITAN implication:** Schema validation must reject unknown fields (same lesson as Ancillaries #5.1); signature payloads need strict canonical encoding/domain separation. Input-validation findings should be verified by constructing the malformed payload and observing the unintended action.

---

## 7. Cross-cutting methodology takeaways for SAMARITAN

1. **Validation gaps are usually at boundaries:** caller-supplied accounts (`remaining_accounts`), unexpected object fields, internal endpoints, and ABI surface. Regex/Slither hits on arithmetic are only leads; exploitability depends on whether a caller can actually reach and control the input.
2. **Revert/failure paths and multi-step sequences matter:** Fuel revert-message bug and Raydium/ThunderNFT state transitions would not appear in single-call arithmetic tests. PoCs should model attacker/victim state transitions and assertions about final balances/ownership.
3. **Hardcoded constants and quantity propagation** are high-value logic bugs (ThunderNFT #2). Compare user-specified amounts/quantities to actual settlement.
4. **Configuration and dependency defaults** can be the root cause (Sky `gray-matter` eval; Shardeum Socket.IO CVE). Smart-contract-only tooling is insufficient for web/service scopes.
5. **Signature verification and “internal” trust boundaries** must be checked explicitly (Shardeum Core #1/#2/#3).
6. **Chained, low-severity issues can compose** (SameSite + XSS → node shutdown), so severity and impact assessment cannot stop at the first component.
7. **Honest uncertainty:** These captures are secondary summaries, not full reports or full patches. Reconstructing exact exploit steps for SSV would require reading the actual prior audit reports and source paths, which was not done in this phase. Do not reuse these case studies as evidence of an SSV vulnerability.
