# SQD-01 — `transaction_buffer_close` cannot pay the rent refund when the creator is not the fee payer

**Verdict: `CONFIRMED` (executed on a local validator) · Severity: Low · Payable: NO**
Program built from source (`cargo-build-sbf --features testing --arch v0`), executed on
`solana-test-validator` 2.2.20. Evidence: `poc/evidence.log`, reproducer `poc/sqd_poc.py`.

## A. Identification

| | |
|---|---|
| Finding ID | `SQD-01` |
| Title | Close destination of `transaction_buffer_close` is not writable, so the rent refund is rejected |
| Target | Squads Protocol v4 — `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf` |
| Component | `programs/squads_multisig_program/src/instructions/transaction_buffer_close.rs` |
| Affected version | v4 program v2.1.0 (repo `3a39735`); behaviour present since the buffer feature (`1fdb66f`) |
| Discovery date | 2026-11-28 |
| Researcher | OpenHands (BLACKHEART) |
| Status | `REPORTED-INTERNALLY` / `NOT-SUBMITTED` — not payable |

## B. Technical classification

- **Category:** availability of a rent refund (self-inflicted only), not theft / not freeze of
  multisig funds.
- **CWE:** CWE-665 (Improper Initialization) — an account-mutability annotation omitted.
- **Severity:** Low (CVSS 3.1 ~3.1: `AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:L`). The attacker is
  the creator themselves; a third party can cause nothing.
- **Security boundary:** none crossed. No unprivileged actor gains value or blocks another
  user's funds.
- **Attack prerequisites:** the buffer creator is not the transaction fee payer (or otherwise
  not a writable account in the message).

## C. Root cause

`transaction_buffer_close.rs`:

```rust
#[account(
    mut,
    // Rent gets returned to the creator
    close = creator,
    constraint = transaction_buffer.creator == creator.key() @ MultisigError::Unauthorized,
    seeds = [SEED_PREFIX, multisig.key().as_ref(), SEED_TRANSACTION_BUFFER,
             creator.key().as_ref(), &transaction_buffer.buffer_index.to_le_bytes()],
    bump
)]
pub transaction_buffer: Account<'info, TransactionBuffer>,

/// The member of the multisig that created the TransactionBuffer.
pub creator: Signer<'info>,          // <-- no `mut`
```

`mut` is on the account being **closed**, which Anchor requires
(`anchor-syn` `parser/accounts/constraints.rs` → `add_close`: *"mut must be provided before
close"*). Anchor does **not** require `mut` on the close **destination**.

Anchor then derives the destination's writability from `Constraints::is_mutable()`
(`anchor-syn 0.32.1 src/lib.rs:701`, used by `src/idl/accounts.rs:25` and
`codegen/accounts/__client_accounts.rs:99`), so the generated IDL and every client built from
it mark `creator` `isMut: false` — confirmed in `sdk/multisig/idl/squads_multisig_program.json`
and `sdk/multisig/src/generated/instructions/transactionBufferClose.ts`.

At runtime Anchor's `AccountsExit` for a `close` field calls `AccountsClose::close`, i.e.
`anchor_lang::common::close`, which does:

```rust
**sol_destination.lamports.borrow_mut() = dest_starting_lamports.checked_add(info.lamports())...;
```

crediting the lamports (including the closed account's rent) to `creator`. Solana rejects a
lamport increase on an account that the message did not mark writable
(`InstructionError::ReadonlyLamportChange`).

Every other close destination in the program is correctly `mut`:
`rent_collector` in all four `*_accounts_close` instructions and `multisig_remove_spending_limit`,
and `creator` in `vault_transaction_create_from_buffer` (`#[account(mut, address = ...)]`).
`transaction_buffer_close` is the single omission.

## D. Attack analysis

- **Hypothesis:** a creator can always reclaim an abandoned buffer's rent.
- **Attacker assumptions:** none — the "attacker" is the creator, using their own key.
- **Preconditions:** an existing `TransactionBuffer` created by `creator`; the close
  transaction is paid for by a different key (a relayer, a treasury, another member).
- **Sequence:** `transaction_buffer_create` (creator A, fee payer B) → …
  → `transaction_buffer_close` (creator A, fee payer B) → **fails**.
- **Required permissions:** `Signer` on A (the creator).
- **Consequence:** the close transaction aborts, so the rent is not returned *on that path*.
  The failure is fail-closed: no state changes, no value moves, and the buffer is unchanged.
- **Correction to an earlier draft of this section:** the deposit is *not* permanently lost in
  the ordinary case. `transaction_buffer_close` checks only `transaction_buffer.creator ==
  creator.key()` — not multisig membership — so the creator can retry with themselves as fee
  payer (writable by force) and the close succeeds. The workaround is free and trivial. The
  deposit is unrecoverable only where the creator can never be a fee payer at all: a **PDA
  creator** (a program that created the buffer through `invoke_signed`) or a lost creator key.

## E. Proof of concept — EXECUTED

- **Environment:** Squads v4 built from this repository with
  `cargo-build-sbf --features testing --arch v0` (platform-tools v1.48, `solana-cli 2.2.20`),
  loaded via `solana-test-validator --bpf-program GyhGAqjok… squads_multisig_program.so`.
  Runner: `poc/sqd_poc.py` (raw JSON-RPC + solders; instructions built exactly as the
  IDL-generated client builds them).
- **Repro:** autonomous multisig (2 members, threshold 1); member A creates
  `TransactionBuffer` index 0 with `final_buffer_size = 200` and an empty payload; then
  `transaction_buffer_close` is submitted twice with the *same* account list, differing only
  in the fee payer.
- **Observed (evidence.log):**
  - Case A, fee payer ≠ creator:
    `simulate err: {'InstructionError': [0, 'ReadonlyLamportChange']}`,
    log `Program … failed: instruction changed the balance of a read-only account`;
    on-chain with the same error; the buffer account is still present.
  - Case B, fee payer == creator: `simulate err: None`, on-chain success, buffer closed.
  - Full log and signatures: `poc/evidence.log` section 1.
  - Buffer rent measured at **3,062,400 lamports** (≈ 0.00306 SOL), not the ~0.0071 SOL
    estimated in the static pass.
- **Why the repository test passes:** `tests/suites/instructions/transactionBufferClose.ts`
  uses `payerKey: members.proposer.publicKey` **and** `creator: members.proposer.publicKey`,
  so the creator is the fee payer and therefore writable. The test never covers
  `creator ≠ fee payer`.

## F. Evidence

- `programs/squads_multisig_program/src/instructions/transaction_buffer_close.rs:14-35`
- `sdk/multisig/idl/squads_multisig_program.json` → `transactionBufferClose.accounts[2]`
  (`creator`, `isMut: false`)
- `sdk/multisig/src/generated/instructions/transactionBufferClose.ts` → `creator.isWritable: false`
- `anchor-syn 0.32.1` `src/lib.rs:701` (`is_mutable = self.mutable.is_some()`),
  `src/idl/accounts.rs:25` (`let writable = acc.constraints.is_mutable();`),
  `src/parser/accounts/constraints.rs` `add_close` (mut required on the closed account only)
- `anchor-lang 0.32.1` `src/accounts/account.rs:252-265` (`exit_with_expected_owner`) and
  `src/common.rs::close`
- `tests/suites/instructions/transactionBufferClose.ts:157-179` (creator == fee payer)

## G. Independent verification

- **Method:** source proof plus execution on `solana-test-validator` 2.2.20 with the program
  built from this repository (`poc/evidence.log`).
- **Reviewer:** none. The run is a same-model reproduction, not an independent review.
- **Alternative explanation considered and eliminated:** Solana might permit lamport credits
  to a read-only account. It does not — the validator returned `ReadonlyLamportChange` on the
  real program, and the identical instruction succeeds once the destination is writable.
- **Remaining uncertainty:** a client that marks the destination writable irrespective of the
  IDL would not hit the failure; the impact is then "the official IDL/SDK cannot close a
  buffer it created".

## H. Impact

- **Confidentiality / integrity:** none.
- **Availability:** the creator's own rent deposit (3,062,400 lamports ≈ 0.00306 SOL
  measured) can be unreclaimable.
- **Privilege escalation:** none.
- **Affected scope:** the `TransactionBuffer` feature (v4 only).
- **Mitigation:** the creator closes the buffer by paying the fee themselves. The defect costs
  a failed transaction in the sponsored-gas / relayer path, not the deposit — except for a PDA
  creator, which can never pay a fee and therefore never close.
- **Severity justification:** no value moves to an attacker, no attacker is enriched, no user's
  ability to claim funds *from a multisig* is impaired, no setting is modified. It sits outside
  all four bounty categories. Honest rating: **Low** (informational in practice).

## K. Eligibility against the published policy

Policy: <https://docs.squads.so/main/security/bug-bounty> (retrieved 2026-11-29), which is the
sole eligibility authority. Four tiers: theft $300k, freeze $200k, replay $25k, settings $10k.
Exclusions include *"any points listed in the audit reports"* and *"any points fixed in a newer
version"*.

| Tier | Wording | Does SQD-01 meet it? |
|---|---|---|
| $300k | theft without user signature / without interaction / a multisig that drains funds | no — no value moves to anyone |
| $200k | "freeze a User's ability to claim funds from a Multisig" | no — the buffer is not a multisig's funds and the creator can still close it |
| $25k | replay a previously executed transaction | no |
| $10k | "modification of any Multisig or module settings without proper authorization" | no — nothing is modified |

**Audit overlap — checked, not assumed.** Certora's 2024 report files **H-01
`transaction_buffer_close.rs` — "Transaction buffer account may become inaccessible and
unclosable" (High, Fixed)**, plus L-01 and L-02 on the same feature. Read in full, H-01's root
cause is **PDA indexing**: buffers were indexed by the multisig transaction index, so advancing
that index stranded them; the fix introduced a per-creator `buffer_index` and the "can be closed
anytime by the creator" comment now in the code. SQD-01 is a **different root cause** — the close
*destination* is declared read-only — and is **not fixed** in the shipped source. It is therefore
not literally a listed point, but it is symptom-adjacent to a High already reported for the same
file, and a triager may reasonably call it a duplicate of the H-01 family. That risk is stated
here rather than hidden.

## I. Remediation

- Add `mut` to the destination: `#[account(mut)] pub creator: Signer<'info>` in
  `TransactionBufferClose`, matching `vault_transaction_create_from_buffer`.
- Regression test: close a buffer with `creator ≠ fee payer`.
- `retest_result`: reproduced on `solana-test-validator` 2.2.20 (`poc/evidence.log`).
  A same-model reproduction, not an independent retest.

## J. Disclosure

- **Policy:** Squads self-hosted bounty; reports go to a private GitHub security advisory
  opened by the team after an email to `disclosure@sqds.io` with the reporter's GitHub username.
- **Status:** **not submitted.** Rationale: this is the residual of Certora **H-01**
  ("Transaction buffer account may become inaccessible and unclosable"), which the bounty
  policy explicitly excludes, and it fits none of the reward categories. Submitting it would
  burn the one-shot first-reporter position on a non-payable issue.
