# Squads v3 (`squads-mpl`) — review pass

Program: `SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu` (`programs/squads-mpl`), in scope per
the published policy. Source: `github.com/Squads-Protocol/squads-mpl` (cloned to
`/workspace/reviews/v3`). Other programs in that repo (`program-manager`, `roles`, `txmeta`,
`validator`) are **out of scope** — the policy lists only the two program IDs.

## 1. What was read

All 14 instructions and every authorization context in `account.rs`:

| Instruction | Authorization |
|---|---|
| `create` | creator pays; threshold validated `1..=members` |
| `add_member`, `remove_member`, `add/remove_member_and_change_threshold`, `change_threshold`, `add_authority` | **`MsAuth`/`MsAuthRealloc`: the multisig PDA must be a signer** — reachable only through an approved internal transaction |
| `create_transaction` | member (`is_member`) |
| `activate_transaction` | member **and** creator; `status == Draft`; `transaction_index > ms_change_index` |
| `add_instruction` | member **and** creator; `status == Draft`; (`authority_index == 0 ⇒ program_id == squads-mpl`) |
| `approve_transaction` / `reject_transaction` | member; `status == Active`; `transaction_index > ms_change_index` |
| `cancel_transaction` | member; `status == ExecuteReady`; threshold cancellations to cancel |
| `execute_transaction` | member; `status == ExecuteReady`; `executed_index < 1` |
| `execute_instruction` | member; `status == ExecuteReady`; `authority_index >= 1`; instruction PDA must be `executed_index + 1` |

State machine (`state.rs`): monotonic `transaction_index`; `ms_change_index` set to the current
`transaction_index` on every membership/threshold change; approvals stored as a **sorted
`Vec<Pubkey>`** (no bitmask, so no shift-overflow class); `keys` kept sorted so
`is_member`'s `binary_search` is valid (`init` sorts+dedups, `add_member` sorts, `remove_member`
removes by index).

## 2. The classic v3 attack, and why it does not work

The dangerous shape in v3 is: an approved transaction under `authority_index = 0` is invoked
with `invoke_signed(..., ms_authority_seeds)`, i.e. **the multisig PDA itself is a signer**.
A malicious callee could inherit that signer and CPI back into squads-mpl calling
`add_member` / `change_threshold`, whose only guard is `MsAuth` (the ms PDA as signer). That
would be full control from one approved interaction.

It is closed twice over:

1. `add_instruction` rejects any authority-0 instruction whose `program_id != squads-mpl`
   (`lib.rs`, `if tx.authority_index == 0 && &incoming_instruction.program_id != ctx.program_id`),
   so an authority-0 transaction can never call a foreign program.
2. `execute_transaction` blacklists the two execute endpoints by discriminator for authority 0
   (`e7ad315beb184413`, `301228284b4a936e`) — Neodyme's reentrancy fix, present.

For `authority_index >= 1` the signer is a *separate* authority PDA, not the multisig PDA, so
`MsAuth` still fails. There is no path from a callee back to a config mutation.

## 3. The one behavioural deviation — and why it is not a finding

`ExecuteTransaction` is the only vote/execute context **without** the
`transaction.transaction_index > multisig.ms_change_index @DeprecatedTransaction` constraint
(`ActivateTransaction`, `VoteTransaction` both have it). Consequence: a transaction that already
reached `ExecuteReady` stays executable after the multisig changes members or threshold.

This is **known and intentional**. Neodyme's audit, finding **NP5**:

> "MPL currently implements a feature that invalidates all in-progress proposals whenever a
> change to the multisig config is made... **There are no issues with the technical
> implementation**, but documentation can be improved... the 'make it impossible to vote on TX
> when a multisig changes, **but ready TX can still be executed**' behavior is not obvious."

So it is (a) deliberate and (b) listed in an audit report — out of scope on both counts. Filed
here so the next pass does not re-discover it and report it as a bug.

## 4. Audit coverage of the money paths (exclusions)

- **Neodyme**: 0-authority reentrancy (fixed by the endpoint blacklist — verified present);
  NP4 external execution / sandwich (feature deprecated and removed — `allow_external_execute`
  is documented DEPRECATED in `Ms` and all execution now requires a member signer); NP5
  change-index semantics (above); NP8 payer special-case.
- **Bramah**: "Missing Constraint in Both MsAuth and MsAuthRealloc Allows Writing Arbitrary
  ms_change_index" — fixed in the current code by deriving `ms_change_index` from
  `multisig.transaction_index` inside the handler, with `MsAuth` holding no transaction account
  at all; "Improper Transaction Invalidation When Performing Internal Transaction" — fixed by
  that same derivation; "Missing Instruction Account Key Validation in Execute Transaction" —
  the current `execute_transaction` compares every provided account key against the stored
  `MsAccountMeta.pubkey` and derives each instruction PDA from `[squad, transaction, i,
  instruction]`; "Missing Constraint Allows Any Party To Execute Transaction" — fixed, every
  path now requires `is_member(member)`; "Potential Incorrect Space Reallocation In Add Member".
- **OtterSec** (OS-SQD-SUG-01, signed multisig program) — the fix was bypassed by the 0-authority
  recursion, which Neodyme then had closed; verified closed.

## 5. Verdict

No payable finding in v3 at this depth. Every value-moving path requires a member signer; every
config mutation is reachable only through an approved internal transaction whose instruction
bytes are frozen in `Draft`; execution is PDA-bound per instruction and ordered; the known
deviations are all in the audit reports.

## 6. Not done (honest limits)

- The `Ms::SIZE_WITHOUT_MEMBERS` / realloc arithmetic was read but not executed; Bramah's
  #5 finding covers that area and is marked fixed.
- No on-chain execution for v3. The v3 program was **not** deployed to a validator this pass
  (the toolchain is rebuilt from scratch each session); all statements above are source-level.
  Any candidate would need a `solana-test-validator` run before it could be called a finding.
- `program-manager`, `roles`, `txmeta`, `validator` not reviewed — out of scope.

## Executed campaign against the deployed bytecode (2026-11-29)

The review above was source-level. The deployed program was then executed: the real mainnet
bytecode was fetched from mainnet RPC (`794016` bytes, `sha256 757fb8ad…`), deployed to
`solana-test-validator` 2.2.20 at `SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu`, and driven by
`poc/sqd_v3.py` — 13 cases, 13 as expected (`poc/evidence.log` round 5).

The two shapes that would pay are both closed by execution, not by reading:

- **Config escalation without the multisig.** `change_threshold` and `add_member` signed directly
  by a member revert `2002 ConstraintSigner`; the `MsAuth` / `MsAuthRealloc` signer constraint
  requires the multisig PDA, which only an authority-0 transaction executed by
  `execute_transaction` can supply.
- **Callee re-entry from an authority-0 transaction.** An instruction with the
  `execute_transaction` discriminator reverts `6004 InvalidAuthorityIndex` at execute time, and a
  foreign program id is rejected at `add_instruction`. The blacklist added in `0947040` (2023-01-25)
  is present in the deployed program, which was deployed after it.

Account binding at execute time is enforced: substituting the recipient, or the `MsInstruction`
account, reverts `6003 InvalidInstructionAccount`. Re-execution reverts `6001`.

The one behaviour that looked like a candidate in source review — a transaction surviving a config
change — was confirmed on-chain as **documented** behaviour: an *Active* transaction created before
a change is `6008 DeprecatedTransaction` (cannot be approved), while a transaction already
`ExecuteReady` still executes (V13). That is Neodyme NP5, not a defect.

Verdict: no payable bug in v3.
