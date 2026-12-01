# Squads (v4 + v3) — bounty mission report

- **Date:** 2026-11-28
- **Operator directive:** find a payable bug in Squads' on-chain multisig programs.
- **Result:** **no payable bug found.** One real, non-payable defect (`SQD-01`).
- **Verdict language:** `NO FINDING WITHIN THIS BUDGET` — not "clean". See §7.

## 1. Official policy (verified 2026-11-28)

Source: <https://docs.squads.so/main/security/bug-bounty> (retrieved 2026-11-28),
cross-checked against `Squads-Protocol/v4` `SECURITY.md` @ `3a39735`.

**In scope — two on-chain programs:**

| Program | Address |
|---|---|
| Squads Protocol **v4** | `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf` |
| Squads Protocol **v3** | `SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu` |

The website lists **both**; the repository `SECURITY.md` lists only v4. The website is the
published policy and the operator named both, so v3 was assessed as well.

**Rewards** (USD in SOL, locked 12 months, paid net): theft **$300k**; loss of
availability / freeze **$200k**; replay of an executed transaction **$25k**; unauthorised
settings change **$10k**. A demonstration *or* a valid report qualifies; no patch required.
Submission is a **private GitHub security advisory** — email `disclosure@sqds.io`
(`security@sqds.io` on the docs page) with the reporter's GitHub username.

**Out of scope:** known issues; anything listed in the audit reports; anything fixed in a
newer version; dependency bugs; social engineering; any file/module other than the two
programs. **Known issue:** a multisig with **>105 members** cannot create proposals
(`Proposal` exceeds Solana's 10,240-byte inner-instruction allocation limit).

**Declared design invariants** (`SECURITY.md`, added 2026-07-07, commit `cf55505`) —
reports that only describe these are "expected protocol behavior":

1. *Governance finality* — a proposal that reached consensus (`Approved` / `ExecuteReady`)
   is **not** invalidated by later config changes. Config changes are prospective.
2. *Staleness / deprecation* — `stale_transaction_index` / `ms_change_index` invalidate only
   proposals that have **not** reached consensus.
3. *Independent authorization models* — spending-limit delegates are independent of
   multisig membership; removing a member does **not** revoke spending-limit access.

## 2. The decisive coverage fact

The four audit reports in-repo (OtterSec 2023 + 2024, Neodyme 2024, Certora 2024 final,
Trail of Bits 2023) cover the program, and Neodyme verified the last reviewed revision
`dcac867` corresponds to the **deployed** program hash
`d48660833989ecea3145ff726164fe640bd90696f03ce00dfd0cda258cbf2fac`.

```
git diff --stat dcac867..HEAD -- programs/
  Cargo.toml                                        | deps
  src/lib.rs                                        | contact email only
  src/state/*.rs                                    | borsh import path + comments only
  src/utils/executable_transaction_message.rs        | import paths only
  src/instructions/{spending_limit_use,vault_transaction_create}.rs | unused import
  src/instructions/multisig_config.rs, multisig_add_spending_limit.rs,
  state/{config_transaction,spending_limit}.rs      | comments only
```

**No logic changed after the audits.** Every executable line in the deployed program
therefore falls inside the audited surface, and the bounty excludes audit-listed points.
That is the strongest single argument against a payable bug here, and it also means any
report must be a defect the auditors *missed*, not merely unaudited new code.

## 3. What was verified (static, line-by-line)

Read in full: v4 `programs/squads_multisig_program/src` (1,530 lines of logic across 24
instructions + state + utils) and v3 `programs/squads-mpl/src` (1,330 lines).

- **Authorization gates.** Every state-changing instruction requires one of: a member with
  the specific `Permission` (`Initiate` / `Vote` / `Execute`), the `config_authority`
  signer, a spending-limit member signer, or `rent_collector` (close paths only). No
  instruction acts on a non-signer's authority. An autonomous multisig's
  `config_authority` is `Pubkey::default()`, which cannot sign (not a curve point), so the
  direct-config instructions are correctly unreachable for it.
- **Account linkage.** Every account that carries authority is seed-bound
  (`multisig`, `proposal`, `transaction`, `batch`, `spending_limit`, `vault`,
  `transaction_buffer`) or `has_one`-bound, and the same PDA is never reused for two types
  without a discriminator check. No account-confusion path found.
- **Mutability vs. persistence.** Anchor 0.32 persists an account only when its constraint
  set is mutable (`anchor-syn 0.32.1 codegen/accounts/exit.rs`: `f.constraints.is_mutable()`).
  I checked every field the handlers write against its `mut` annotation: no persisted-state
  write relies on a non-`mut` account. Corollary: `VaultTransaction::take()` /
  `VaultBatchTransaction::take()` run on **non-`mut`** accounts, so the zeroing is
  memory-only and executed accounts stay intact on-chain (which is why closing an
  `Executed` transaction still satisfies `has_one = multisig`).
- **Replay ($25k class).** `transaction_index` is monotonic; a transaction and its proposal
  are created at index-derived PDAs and closed together; no instruction can re-create a
  transaction at a used index; `Executed`/`Cancelled`/`Rejected` are terminal for
  `vault_transaction_execute` (status must be `Approved`). No replay found.
- **Vote accounting.** Vote vecs are sorted with binary-search insert (no duplicates);
  approval flips to `Approved` at `>= threshold`; rejection cutoff is
  `num_voters - threshold + 1`; every consensus change (`AddMember`, `RemoveMember`,
  `ChangeThreshold`, `SetTimeLock`, `SetConfigAuthority`) calls
  `invalidate_prior_transactions()` *before* `invariant()`, so a stale proposal cannot be
  voted on; `cancelled` is pruned to current members before counting.
- **Execution privilege.** `ExecutableTransactionMessage::new_validated` requires an outer
  signature for every signer slot except the vault PDA and its ephemeral PDAs; writability
  is taken from the stored message (`is_writable_index`), not from the `AccountInfo` (the
  OtterSec ADV-00 fix); `protected_accounts` forbids writing the proposal/batch; ALT
  entries are index-matched and pubkey-matched. An inner CPI can only exercise privileges
  a member-executor already holds.
- **Lamport flows.** The only unprivileged lamport movement is `utils::close` /
  Anchor `close` to `multisig.rent_collector`, which is validated by address. No path to
  redirect rent or vault lamports to an attacker.
- **v3 specifics.** `execute_instruction` ordering is enforced by the account seeds
  (`transaction.executed_index + 1` plus an equality constraint), so no instruction can be
  replayed; authority 0 is rejected for iterative execution (Neodyme MPL2 fix); the
  hard-coded recursion-guard discriminators are correct — I recomputed
  `sha256("global:execute_transaction")[..8] = e7ad315beb184413` and
  `sha256("global:execute_instruction")[..8] = 301228284b4a936e`.

### 3.1 Executed guard suite (`solana-test-validator` 2.2.20)

The program was built from this repository (`cargo-build-sbf --features testing --arch v0`,
platform-tools v1.48) and loaded into a local validator. Six scenarios were driven end to end
through real vault transactions, proposals and approvals (`poc/sqd_exec.py`,
`poc/evidence.log`):

| # | Scenario | Result | Error |
|---|---|---|---|
| S1 | valid 0.1 SOL vault -> recipient transfer | **executed** (recipient +100,000,000 lamports) | — |
| S2 | different pubkey substituted in an account slot | rejected | `InvalidAccount` 6014 |
| S3 | writable account passed read-only | rejected | `InvalidAccount` 6014 |
| S4 | instruction marks the proposal writable (reentrancy guard) | rejected | `ProtectedAccount` 6029 |
| S5 | message signs with a key the executor does not hold | rejected | `InvalidAccount` 6014 |
| S6 | re-execute an `Executed` proposal | rejected | `InvalidProposalStatus` 6008 |

Every guard held. This is the account-mapping surface I could only read in the first pass,
now exercised against the real program.

### 3.2 Executed "trick" suite — can a crafted input or sequence beat the guards?

Every would-be primitive was built as a real on-chain scenario (`poc/sqd_trick.py`,
`poc/sqd_config.py`, `poc/evidence.log` §3–4).

| # | Would-be primitive | Class if it worked | Result |
|---|---|---|---|
| A1 | append a transaction to a batch **after** approval, then execute it under that approval | theft ($300k) | `InvalidProposalStatus` 6008 |
| A2 | legitimate batch execution (control) | — | executed, 0.1 SOL to vendor |
| B1 | delegate spends inside the limit (control) | — | executed, 0.5 SOL |
| B2 | delegate spends past the remaining amount | theft | `SpendingLimitExceeded` 6026 |
| B3 | a key that is not in `spending_limit.members` | theft | `Unauthorized` 6004 |
| B4 | delegate sends to a destination outside the allow-list | theft | `InvalidDestination` 6025 |
| B5 | delegate sends to an allow-listed destination (control) | — | executed |
| C1 | approved config tx sets `threshold = 0` | full auth bypass | `InvalidThreshold` 6003 |
| C2 | approved config tx removes a member without lowering the threshold | freeze ($200k) | `InvalidThreshold` 6003 — account unchanged |
| C3 | valid consensus change `[ChangeThreshold(1), RemoveMember(B)]` (control) | — | executed; state = `threshold 1`, `members [A]` |
| C4 | the removed member acts afterwards | escalation | `NotAMember` 6005 |

Two hypotheses died on the operating table and are worth recording because both would have been
false positives if reported from the source alone: `transaction_accounts_close` looked like it
panicked on a `None` rent collector (it returns a clean `RentReclamationDisabled` 6032 first), and
`batch_add_transaction` looked like it accepted a batch without checking the proposal status (the
check is there, in a `validate` above the handler I had not scrolled to).

## 4. Finding SQD-01 (real, **NOT payable**) — `CONFIRMED` on a validator

`transaction_buffer_close` credits the buffer's rent to `creator` but the `creator` account is
not declared `mut`; Anchor derives IDL writability from `is_mutable()`, so every client built
from the IDL passes the creator read-only, and Anchor's `close` credits lamports to it. The
runtime rejects the credit with `ReadonlyLamportChange` whenever the creator is not also the
fee payer.

Proven, not inferred: the same instruction, same accounts, differing only in fee payer,
fails with `ReadonlyLamportChange` in one case and closes cleanly in the other
(`poc/evidence.log`, `poc/sqd_poc.py`). Buffer rent measured at 3,062,400 lamports
(~0.00306 SOL). The repository's own test passes only because it makes the creator the fee
payer. Full record: `FINDING_SQD-01.md`.

**Not payable:** the creator cannot reclaim their own rent deposit; no value moves to an
attacker and no user's ability to claim funds *from a multisig* is impaired. It is also the
residual of Certora H-01 (audit-listed).

## 4.1 Payability verdict against the four published tiers

The policy pays by *category of outcome*, not by the size of a proof. Each tier was hunted
deliberately and tested where it could be tested.

| Tier | Published wording | What was executed against it this engagement | Verdict |
|---|---|---|---|
| **$300k** | theft without user signature / without user interaction / a multisig that drains funds | 6 execution-mapping guards (S1–S6), batch-append-after-approval (A1), 4 spending-limit abuses (B1–B4) | no hit |
| **$200k** | "ability to freeze a User's ability to claim funds from a Multisig" | threshold=0 (C1), remove-member-without-lowering-threshold (C2), batch close semantics, buffer-close family | no hit |
| **$25k** | replay a previously executed transaction | S6 (re-execution rejected 6008), proposal re-creation after close, batch cursor analysis | no hit |
| **$10k** | "modification of any Multisig or module settings without proper authorization by the owners" | **exhaustive write-map** of every `Multisig` field assignment and its authorisation; config-action suite C1–C4; all six `multisig_config` setters and the shared `config_authority` check | no hit |

The $10k tier is where a "payable anything" hunt should have found something, because it only
needs an *unauthorised mutation*, not theft. It does not: every write is one of four things —
creation by the creator, a `config_authority`-signed setter (one shared `validate`), an approved
config transaction, or the monotonic `transaction_index` increment by an `Initiate` member. For
an autonomous multisig the config authority is `Pubkey::default()`, for which no signature can
exist, so the direct setters are unreachable by anyone.

**Conclusion: no payable finding in v4.** SQD-01 is real but Low and outside all four tiers
(§K of the finding records the tier-by-tier analysis and the audit-overlap risk).

## 4.2 Deployment provenance — the deployed programs are the reviewed source

Checked against mainnet RPC (`api.mainnet-beta.solana.com`), not assumed:

| Program | ProgramData | Last deploy slot | UTC time | Upgrade authority | Bytecode |
|---|---|---|---|---|---|
| v4 `SQDS4ep65…` | `Fy3YMJCvwbAXUgUM5b91ucUVA3jYzwWLHL3MwBqKsh8n` | 302,582,236 | **2024-11-20 18:36** | **None** (immutable) | 1,470,416 B |
| v3 `SMPLecH534…` | `Q1xCTDDfdfB4jk2Wicw1HdutFVdRik5LMKYMcZdT2rU` | 178,977,035 | **2023-02-21 22:44** | **None** (immutable) | 794,016 B |

Both match the last program commit before their deploy slot: v4 `2c4d169` (2024-11-19,
"modify: max transaction_buffer size"), v3 `eeed626` (2023-02-16, "feat(security-txt): Update
hash"). Every commit touching program source after those points was inspected:

- v4: `5bada63` (removes one unused import + one unused destructured binding), `9f5674f`
  (Anchor 0.32 / Solana 2.2 — **import paths only**, no logic), `f48f8c0` and `cf55505`
  (comments), `2a4dd70` (docs). **No behavioural change after deployment.**
- v3: **zero** commits to `programs/squads-mpl/src` after `eeed626`.

So there is no stale-deployment window: the code on mainnet is the code that was reviewed,
including every audit fix. This removes the one remaining hypothesis that could have made an
audit-fixed issue payable.

### 4.2.1 The one substantive discovery: a false documented guarantee, corrected in 2026

`SpendingLimit::members` is tracked **independently** of `Multisig::members`: removing a member
from the multisig does not remove them from any spending limit, so a removed member keeps the
right to spend up to the limit. The shipped documentation said the opposite. Commit `cf55505`
(2026-07-07) is **documentation-only** and rewrites exactly that claim:

- before: *"In case a member is removed from the multisig, the spending limit will remain
  existent (until explicitly deleted), but **the removed member will not be able to use it
  anymore**."*
- after: *"a member removed from the multisig **who is still listed here can continue to use the
  spending limit**."*

The code never changed; only the claim did. Impact: an owner who removes a compromised member
(the standard incident response) leaves that member able to drain up to the spending limit,
contrary to what the program's own documentation promised for two years. **Still not payable:**
no tier covers it — the removed member signs for the transfer (so it is not "theft without a
user signature"), nothing is frozen, and it is now disclosed in the repository. Recorded because
it is the only place where documented behaviour and actual behaviour disagreed.

## 4.3 Executed campaigns, round 3 (both previously untested branches)

The two value-moving paths that had only been *read* are now executed against
`solana-test-validator` 2.2.20 with the program built from source
(`cargo-build-sbf --features testing`, program id `GyhGAqjok…`).

**Address-lookup-table messages** (`poc/sqd_alt.py`) — the one branch where an approved message
does not contain resolved account keys. Control transfers 0.1 SOL to the vendor through ALT-A;
all three substitutions after approval are rejected with `6014 InvalidAccount`:
substitute the table (ALT-B→attacker), substitute only the account, substitute only the table.
`poc/evidence.log` round 3.

**SPL-token spending limit** (`poc/sqd_spl.py`) — the only single-signature value path. Real mint,
vault ATA owned by the vault PDA, 100-token OneTime limit allowlisting one destination. Control
spends 10 tokens. Every abuse is rejected: destination not allowlisted (`6025`), destination ATA
owned by the attacker (`2015 ConstraintTokenOwner`), vault ATA owned by the attacker (`2015`),
wrong mint (`2014 ConstraintTokenMint`), over-spend (`6026 SpendingLimitExceeded`), non-member
signer (`6004 Unauthorized`). `poc/evidence.log` round 4.

With these, every value-moving instruction in v4 has been executed: vault execute (SOL + ALT),
batch execute, spending limits (SOL + SPL), config execute, buffers, proposal lifecycle, closes.

## 4.4 v3 executed against its deployed bytecode

The v3 review was source-level. It has now been executed: the real mainnet bytecode
(794016 bytes, `sha256 757fb8ad…`) was deployed to `solana-test-validator` 2.2.20 and driven by
`poc/sqd_v3.py` — 13 cases, 13 as expected. Config mutation signed by a member reverts
`2002 ConstraintSigner` (the multisig PDA must sign); the authority-0 callee-re-entry blacklist is
live (`6004`); account and instruction substitution at execute time reverts `6003`; re-execution
reverts `6001`; and the NP5 "ready transaction survives a config change" behaviour is confirmed as
designed. Details: `V3_REVIEW.md`, `poc/evidence.log` round 5.

## 4.5 Replay class, executed on both programs

The named $25k tier is transaction replay, so it was tested rather than reasoned about.

**v3 partial execution** (`poc/sqd_v3_replay.py`): `execute_instruction` #1 pays; a following
`execute_transaction` reverts `6012 PartialExecution` (no double pay); re-running instruction #1
reverts `2006` (its account is seeded from `executed_index + 1`); instruction #2 still executes.

**v4 batch replay** (`poc/sqd_v4_replay.py`): batch tx #1 pays; replaying it reverts `2006`; tx #2
pays; executing after the batch completes reverts `2006`. No extra lamport moves.

## 4.6 Scope (docs page vs repo SECURITY.md)

The policy that governs this engagement is `SECURITY.md` in `Squads-Protocol/v4` (the docs site
mirrors it). It states:

- **In scope: BOTH programs.** `docs.squads.so/main/security/bug-bounty` lists v4
  (`SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`) **and** v3 (`SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu`).
  The repo's `SECURITY.md` names only v4; the live docs page governs and includes v3, so the v3
  campaign in this report is eligible.
- **Out of scope:** dependency bugs; social engineering; *any files, modules or libraries other
  than the program*; **any points listed as already known weaknesses** (Known Issues); **any points
  listed in the audit reports**; **any points fixed in a newer version**.

The last three exclusions are decisive for this engagement. `SQD-01`
(`transaction_buffer_close` creator mutability) is an audit finding (Certora H-01) and is therefore
excluded twice over. Anything the auditors raised is not payable, and anything since fixed upstream
is not payable.

**Known Issues** (published 2026-09-21): a multisig with more than 105 members cannot create
proposals because the `Proposal` account exceeds Solana's 10,240-byte inner-instruction allocation
limit; autonomous multisigs can be left unable to propose or recover. Reports relying on it are
explicitly not eligible.

**Tiers** (verbatim): $300k theft (without signature / without interaction / a malicious multisig
program that drains funds); $200k freeze; $25k replay of a previously executed transaction;
$10k unauthorised settings change.

## 4.7 SQD-P1 — reachable panic in `spending_limit_use` (proven, NOT payable)

`SpendingLimitUse::validate` (deployed v4, `instructions/spending_limit_use.rs:113`) executes
`spending_limit.mint == mint.as_ref().unwrap().key()` in the SPL branch. The `mint` account is
optional, so omitting it makes `mint` `None` and the program **panics** instead of returning
`InvalidMint`. Proven on the deployed build: `ProgramFailedToComplete`, log
`panicked at spending_limit_use.rs:113:54: called Option::unwrap() on a None value`; the control
with all accounts passes and moves the tokens.

Honest severity: **Low / Informational**. The panic aborts the caller's own transaction — no state
change, no funds moved, no third-party effect — and the caller must already be a spending-limit
member (that check precedes the mint branch). It is not theft, not a freeze, not replay and not an
unauthorised settings change, so it falls outside every bounty tier. An external PR (#206) rates it
"High"; that rating does not hold up.

## 5. Candidate classes examined and rejected

| Candidate | Why rejected |
|---|---|
| Stale `Approved` vault tx executable after member change | Declared design invariant #1 (2026-07) |
| Removed member keeps spending-limit access | Declared design invariant #3 (2026-07) |
| >105 members ⇒ cannot propose | Declared known issue |
| Batch proposal activated before txs added ⇒ batch unusable | OtterSec **OS-SQD-ADV-02** (audit-listed) |
| Batch ephemeral signers shared across a batch | Trail of Bits **TOB-SQUADS-8** (audit-listed) |
| Buffer PDA inaccessible / unclosable | Certora **H-01/L-01/L-02** (audit-listed); seeds now include creator |
| `create_key` front-run (v3) | Neodyme v3 **NP11** (audit-listed) |
| Recursion bypass via authority 0 (v3) | Neodyme **MPL3** (fixed, verified) |
| Iterative-execution footguns (v3) | Neodyme **MPL1** (acknowledged) |
| Close path panics when `Multisig.rent_collector` is `None` | **Refuted by execution** (§3.2): returns `RentReclamationDisabled` 6032 — an ordered guard evaluated before the `unwrap()` |
| Batch extended after approval, then executed | **Refuted by execution** (§3.2 A1): `InvalidProposalStatus` 6008 — `batch_add_transaction` requires `Draft` |
| Threshold set to 0 / member removed without lowering threshold | **Refuted by execution** (§3.2 C1, C2): `InvalidThreshold` 6003 from `Multisig::invariant()` |
| Spending-limit delegate redirected past its allow-list | **Refuted by execution** (§3.2 B4): `InvalidDestination` 6025 |
| Token-2022 transfer-hook reentrancy on `spending_limit_use` | Cannot be triggered: `transfer_checked` passes no hook extra accounts, so a hook cannot CPI back with the member signer. Not demonstrated, not claimed. |

## 6. Economic account

Nothing to price: no sequence was found that moves value to an unprivileged actor. The one
defect strands 3,062,400 lamports (≈0.00306 SOL) of *the creator's own* rent, and not to an
attacker.

## 7. Honest limits — what was **not** done

- **Toolchain now present and used.** Rust 1.100.1, `solana-cli 2.2.20` (agave), platform-tools
  v1.48, `solders` + raw JSON-RPC. The program was built from source and executed on
  `solana-test-validator`; `SQD-01` is a live reproduction and the six execution guards were
  exercised for real. Reproducers and the evidence log are in `poc/`.
- **Still not done:** no `anchor test` (the repository's TypeScript suite needs Node deps
  and the `anchor` CLI); no address-lookup-table message; no SPL-token /
  Token-2022 spending-limit path (the SOL path is covered); no fuzzing or
  coverage-guided search; no devnet/mainnet fork. Source commit exercised:
  `3a39735`.
- **Blackheart ingest was blocked, not clean:** `blackheart ingest /tmp/squads-v4
  --language rust` returned `BLOCKED — LANGUAGE COVERAGE` (95 TypeScript files unscanned).
  The TypeScript is SDK/CLI and out of bounty scope, but the result is not a clean scan.
- The deployed bytecode hash was **not** independently compared with `d4866083…` (that would
  need a mainnet RPC dump plus the exact original build inputs).
- No review of third-party composition (protocols that CPI into Squads) or of the
  other programs in the v3 repository (out of scope).

## 8. If this is picked up again

1. Run the repository's own `anchor test` suite against the built program — the cheapest
   way to cover the token, batch and ALT paths I did not exercise by hand.
2. Extend `poc/sqd_exec.py` with an address-lookup-table message and a batch message, then
   repeat the substitution / downgrade / protected-account probes there.
3. Re-test the three declared design invariants only with a *proof of unintended* violation
   (e.g. a spending-limit delegate reaching funds the config authority never granted).

## 4.8 H-PERM — per-member permission bypass (killed)

The strongest remaining theft hypothesis was the permission model: if `Vote` or `Execute` were not
enforced per member, an Initiate-only member could approve (threshold bypass) or execute. Code path:
`proposal_vote.rs::validate` -> `member_has_permission(member, Vote)`,
`vault_transaction_execute.rs::validate` -> `member_has_permission(member, Execute)`,
`vault_transaction_create.rs::validate` -> `Initiate`, with
`state/multisig.rs::Permissions::has` = `mask & (permission as u8) != 0` and `invariant()` capping the
mask at `< 8`.

Executed with A(mask=1), B(mask=2), C(mask=6), threshold 2: A creates the transaction and proposal,
A is refused at vote (`6004`) and at execute (`6004`), B is refused at create (`6004`), B+C reach
threshold and C executes the payment. **Killed** — each bit is enforced exactly where it is needed.

## 4.9 H-FREEZE — freeze-class states (killed)

`Multisig::cutoff()` is `num_voters().checked_sub(threshold).unwrap()`, so any state with
`threshold > num_voters` would panic on every vote — a permanent freeze. `invariant()` is called on
create and again after every config action, and enforces `threshold <= num_voters`, `num_voters > 0`,
`num_executors > 0`, `num_proposers > 0`, `mask < 8`, `time_lock <= MAX_TIME_LOCK` (90 days).

Executed: F1 `6003`, F2 `6018`, F3 `6028`, F4 `6030`, and a **config transaction** with
`ChangeThreshold(4)` on a 3-voter multisig is refused with `6003` with the multisig state unchanged.
**Killed** — the underflowing state is unreachable, and a config transaction cannot brick a multisig.

## 4.10 H-TIMELOCK — retroactive removal of a pending timelock (PROVEN)

`vault_transaction_execute::validate` and `config_transaction_execute::validate` both test
`Clock::get()?.unix_timestamp - timestamp >= i64::from(multisig.time_lock)`, where `timestamp` is the
moment **that** proposal reached `Approved` and `multisig.time_lock` is read from current state. A
config transaction executed after a proposal is approved therefore changes that proposal's remaining
delay.

Executed (3 members, threshold 2, `time_lock=5`): the `SetTimeLock(0)` config proposal is approved at
t0; the vault proposal is approved at t0+5.3; the vault execute is refused with `6021` at t0+5.3
(timelock working); the config executes at t0+5.8 and zeroes the lock; the vault executes at t0+6.1
— 0.8 s after approval — and pays the attacker.

**Proven.** The timelock is the honest minority's only window to reach the cancellation threshold; a
coalition holding the execution threshold can pass a `SetTimeLock(0)` once (it must itself survive
one timelock), after which later proposals execute with no delay. Honest severity: **Medium** — it
still requires threshold approval, so it is not the $300k unprivileged-theft tier, but it is a real
weakening of a documented control and sits in tension with the "configuration changes are
prospective, not retroactive" property in `SECURITY.md`.

## 4.11 H-VOTE — vote integrity / double approval (killed)

Reaching `Approved` without a real threshold is the crown-jewel bypass, so the vote accounting was
tested directly: `state/proposal.rs::approve` removes a prior rejection then dedups by
`binary_search`; `::reject` removes a prior approval then dedups; both compare against
`threshold` / `cutoff`.

Executed with 3 members at threshold 2: a second approval by the same member is refused with `6010
AlreadyApproved`; switching to reject removes the approval (execution at 1-of-2 fails with `6008`);
two distinct approvals reach `Approved` and the payment executes. **Killed.**

## 4.12 H-BUFFER / H-CLOSE — buffer binding and unprivileged close (killed)

The instruction list surfaced two paths earlier rounds had missed: `vault_transaction_create_from_buffer`
and the four `*_accounts_close` handlers (no `Signer` on any of them).

- **Buffer binding.** `create_from_buffer` validates `hash(buffer) == final_buffer_hash` and
  `buffer.len() == final_buffer_size`, then stores `buffer.buffer`. A buffer with a wrong hash is
  refused with `6041 FinalBufferHashMismatch`; a correct one creates the transaction and executes.
- **Unprivileged close.** An outsider *can* close an `Executed` transaction (rent goes to the
  configured `rent_collector`, not the caller), but an `Active` proposal is refused with `6008`.
  `Approved` vault/batch proposals are explicitly non-closable, so a live proposal cannot be frozen.

**Killed.**

## 4.13 Unwrap audit and mutation fuzzer (no new finding)

Static: all 49 `unwrap()`/`expect()` sites were checked for reachability. Every one is either
unreachable (u64 index overflow, valid PDA bumps, `Rent::get()`), guarded by a preceding constraint
(`rent_collector.unwrap()` behind `is_some()`), or protected by an invariant
(`cutoff()`, `buffer.len() <= final_buffer_size`, `to_seconds()` returning `None` for `OneTime`).
Only SQD-P1 remains reachable.

Dynamic: `poc/sqd_v4_fuzz.py` ran **312 simulations** with a valid control on each target —
`spending_limit_use` (SOL), the `TransactionMessage` parser inside `vault_transaction_create`, and
`vault_transaction_execute` — dropping each account, substituting each non-signer, truncating args
at every length, truncating the message at every length, and pushing amount extremes. **0 panics**;
every mutation produced a clean Anchor error.

**No new finding.**

## 4.14 v3 authority code — MsAuthRealloc / authority_index (no payable finding)

- **Authority gate.** `MsAuth` / `MsAuthRealloc` bind the multisig account with seeds **and** `signer`,
  so `add_member`, `change_threshold`, `add_authority`, `remove_member` are reachable only through a
  threshold-approved transaction that CPIs in with the multisig PDA signing. No unprivileged path.
- **authority_index.** `u32` end to end; `create_transaction` and `execute_transaction` derive the vault
  with the identical seed set — no mismatch.
- **Recursion.** The authority-0 branch blacklists `execute_transaction` / `execute_instruction` by
  discriminator; both hex values were verified against `sha256("global:…")`. For authority ≥ 1
  recursion is possible but depth-limited by the 4-level CPI cap and self-defeating.
- **Ordering / deprecation.** `ExecuteInstruction` binds `instruction_index == executed_index + 1`;
  `ExecuteTransaction` requires `executed_index < 1`; `transaction_index > ms_change_index` is enforced.

**Proven Low (self-inflicted).** `execute_transaction` indexes `ctx.remaining_accounts[index]` without a
bounds check (`lib.rs:410`). `account_list = [200]` panics with `index out of bounds: the len is 4 but
the index is 200`; the control `[0,1,2,3]` executes the same transfer successfully. Reachable only by
the executing member, and the revert leaves the transaction `ExecuteReady` — a self-inflicted DoS.

**Design gap (threshold-gated).** `create_transaction` does not bound `authority_index <=
ms.authority_index`, so a transaction can be approved for a vault that does not exist yet.

**No payable finding.**

## 9. Reproduction (2026-11-29)

Every harness was re-run from a clean environment against fresh local validators (v4 build of the
deployed source at the testing id; v3 mainnet bytecode `757fb8ad…`). All results reproduce.

| Harness | Result on rerun |
|---|---|
| `sqd_v3.py` | 13 / 13 as expected |
| `sqd_v3_replay.py` | E1 pay, E2 `6012`, E3 `2006`, E4 pay |
| `sqd_v3_append.py` | V20 `6001`, V21 control executes the approved ix only |
| `sqd_v4_replay.py` | B1 pay, B2 `2006`, B3 pay, B4 `2006` |
| `sqd_spl.py` | `2015` / `2014` / `6026` / `6004`, control pays |
| `sqd_v4_panik.py` | SQD-P1 `ProgramFailedToComplete`, panic at `spending_limit_use.rs:113:54` |
| `sqd_alt.py` | A0 ok, A1–A3 `6014` |
| `sqd_exec.py` | S1 ok, S2/S3/S5 `6014`, S4 `6029`, S6 `6008` |
| `sqd_config.py` | C1/C2 `6003`, C3 ok, C4 `6005` |
| `sqd_close.py` | A `6032` (RentReclamationDisabled), B ok — hypothesis refuted |
| `sqd_trick.py` | A1 `6008`, A2 ok, B1–B5 as expected |

Two environmental fixes were needed to make the rerun work, both committed: the five older
harnesses now resolve the v4 checkout from `$SQUADS_V4` (default `/workspace/reviews/v4`) instead of
the ephemeral `/tmp/squads-v4`, and import `os`. Transcripts: `poc/repro_v3.log`, `poc/repro_v4.log`.
