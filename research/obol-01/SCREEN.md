# OBOL-01 — Obol Validator Manager (OVM)

## Why this target

The user's filter: **paid, no payment before submission, self-hosted/light channel, new and
less crowded.** Re-ran the DefiLlama sweep with a submission-fee check
(`submission|entry|registration|participation fee`, `pay to submit`, `payment required`).

Of 167 protocols listed in 2026 with TVL ≥ $1M, only 3 were paid + self-hosted + no platform
+ no fee:

| candidate | verdict |
|---|---|
| **TxFlow Bridge** ($48M) | **Discarded.** Only auditable code is the bridge `0xcDE3F99b…`, which is **OpenZeppelin-audited** (0 Critical, 0 High, 1 Medium M-01 known-unfixed, 5 Low, 5 Notes). The core is closed-source ("nothing to clone and review"). No new bug found in `Bridge2.sol` after a full read (withdrawals, validator rotation, roles, emergency unlock, permit deposits). |
| **Definity** ($22M) | **Out.** Solana, not Solidity. |
| **Umia** ($2M) | **Out.** Certora-audited and **no paid bounty** (the sweep's "paid" was a tokenomics false positive). |

So the pick is **Obol** (listed 2025-11, $1.05B TVL, Ethereum, Staking Pool) — it satisfies the
constraints and, unlike TxFlow, the code is **open-source**.

## Terms (verified)

- Bounty page `docs.obol.org/advanced-and-troubleshooting/security/bug-bounty`.
- **Paid**, **self-hosted** (`security@obol.tech`), **no submission fee**.
- **In scope:** Charon (Go), DV Launchpad + public API, **the Obol Validator Manager (OVM)
  smart contracts**, the OBOL token, legacy Obol Splits (OWR/OTR — lower priority), public relay.
- Out of scope: social engineering, UX, third-party, obol.org static site, operator host
  security, the Obol Stack, experimental charon alpha.
- Priorities: **direct smart-contract vulnerabilities (where capital lives) ranked above
  operational ones.**

## Scope read

Repo `ObolNetwork/obol-splits` (forge). The factory is deployed on mainnet at
`0x2c26B5A373294CaccBd3DE817D9B7C6aea7De584` (confirmed: docs §"OVM factory deployment"; it is
the **factory**, not an OVM instance — `owner()`/`version()` correctly revert on it, and it
carries the `new ObolValidatorManager(...)` creation code, 17 445 bytes).

Read in full: `src/ovm/ObolValidatorManager.sol`, `src/ovm/ObolValidatorManagerFactory.sol`,
`src/lido/ObolLidoSplit.sol` (+ factory).

### What holds

| path | verdict |
|---|---|
| `_distributeFunds` principal/reward split | `_fundsToBeDistributed = balance − fundsPendingWithdrawal`; principal capped at `amountOfPrincipalStake`; threshold heuristic is documented |
| **`fundsPendingWithdrawal == Σ pullBalances` invariant** | maintained by `_distributeFunds` (PULL), `withdrawPullBalance`, and `sweep` (the V3 High fix `fundsPendingWithdrawal -= sweepAmount` is present and correct) |
| uint128 casts | `_fundsToBeDistributed > type(uint128).max` reverts; reaching the `fundsPendingWithdrawal` overflow needs ~3.4e20 ETH (unreachable) |
| `sweep` | `beneficiary != 0` requires owner; default sweeps to the principal recipient; no underflow (`Σ pullBalances ≥ pullBalances[principal]`) |
| `withdrawPullBalance` | permissionless, CEI (zeroes before transfer), no reentrancy |
| `consolidate` / `withdraw` (EIP-7251 / 7002) | fee read from the predeploy, `msg.value` checked against `maxFee × count`, per-call `fee`, excess refunded; overflow reverts |
| `deposit` | `onlyOwnerOrRoles(DEPOSIT_ROLE)`, `amountOfPrincipalStake += msg.value`; credential non-validation is a documented trust assumption |
| `transfer` / `transferOwnership` role retention | documented accepted behaviour |
| Factory | validates owner/recipients non-zero, `principalThreshold ∈ [1, 2048 ETH]` |
| `ObolLidoSplit` | stETH→wstETH wrap, fee capped `< 100 %`, `rescueFunds` refuses stETH/wstETH (no fee bypass) |

### Known coverage (out of scope)

- **3 audits:** Zobront 2023 (V1), Nethermind 2025 (V2, V3). V3 = **0 Critical, 1 High
  (`sweep` accounting — Fixed), 0 Medium/Low, 1 Info**.
- **`KNOWN_ISSUES.md`** is comprehensive: PUSH→PULL reentrancy, underflow DoS, principal/reward
  threshold heuristic, OTR decimals, role assignments, `sweep` asymmetry, `transfer` role
  retention, `deposit` credentials, `sweepToBeneficiaryContract` revert, `withdrawPullBalance`
  no guard, `recoverFunds` ETH, excess-fee refunds, clone direct calls, `ObolLidoSplit`
  empty-balance revert.

## Verdict — first pass

**No new bug.** The OVM core is sound, the factory and Lido split are sound, and the obvious
surface is covered by three audits plus a thorough known-issues list.

## The structural problem with the filter

A protocol that runs a **paid, self-hosted bounty** has almost always been **audited** — the
bounty is part of its security programme. The **unaudited** protocols either have **no bounty**
or are **closed-source** (TxFlow Core). So "paid + self-hosted + lightly assured" is close to
empty: of 167 new protocols, zero had paid + self-hosted + open-source + unaudited Solidity.

**Next options:** (a) go after the OVM's legacy OWR/OTR contracts (in scope, lower priority),
(b) target the *newest* OVM logic (EIP-7251 consolidation / EIP-7002 withdrawal fee handling)
with a formal or differential tool, or (c) accept that the paid-program filter selects for
audited code and change strategy (e.g., pick a funded protocol with **no** bounty and disclose
privately, or hunt the closed-source core of a paying programme via its testnet).

---

## Fifth pass — proved the core invariant with a stateful test

Reading cannot prove an accounting invariant; a stateful fuzz can. Installed Foundry v1.10.0
from the official pinned release (SHA-256 verified against the published `.sha256`), confirmed
the OVM's own suite passes **45/45**, then wrote a stateful invariant test
(`research/obol-01/poc/OVMInvariant.t.sol`) that drives an `ObolValidatorManager` through random
sequences of `deposit`, `sendETH`, `distributeFunds`, `distributeFundsPull`, `sweep` (all and
partial), `withdrawPullBalance(principal)`, `withdrawPullBalance(reward)`.

Two invariants, checked after every call:

1. **`Σ pullBalances == fundsPendingWithdrawal`** — the invariant the V3 audit's High finding
   broke in `sweep` and that the fix restores.
2. **`address(ovm).balance >= fundsPendingWithdrawal`** — the contract is always solvent for
   every outstanding pull balance.

Result: **PASS at 300 runs × depth 30, ~8 800 calls per selector, zero reverts** on every
state-changing selector. Output: `evidence/ovm_invariant_output.txt`.

The `sweep`-fix invariant holds under stateful fuzzing; the OVM is solvent across random
deposit/distribute/sweep/withdraw interleavings.

## Verdict — OBOL-01

**No new bug.** The whole in-scope Solidity surface — OVM, factory, ObolLidoSplit, OWR, OTR —
has been read, and the OVM's central accounting invariant is now proven by a stateful test on
top of the three audits (Zobront 2023, Nethermind 2025 V2+V3) and the `KNOWN_ISSUES.md`.

## Sixth pass — proved the EIP-7002 fee accounting

Path 3 (tooling on the newest logic). `research/obol-01/poc/OVMFeeFuzz.t.sol`: a constant-fee mock
(the real EIP-7002/7251 fee is constant within a block) and a fuzz over
`withdraw(pubKeys, amounts, maxFee, excessFeeRecipient)` with random `msg.value`, key count (1-20)
and fee. Assertions: the OVM's ETH balance is **unchanged** by the call, and the refund equals
**`msgValue - fee*n`** exactly. PASS at 3000 runs. The fee comes from `msg.value`, never the
contract's own balance, so a withdrawal cannot spend principal or reward.
# OBOL OWR/OTR — legacy, no new bug

OTR (OptimisticTokenWithdrawalRecipient) mirrors OWR: same _distributeFunds, same PUSH->PULL
reentrancy (documented known issue, principal trusted), same permissionless recoverFunds to the
rightful recipient only. No new bug. Legacy/deprecated; lower priority in scope.
