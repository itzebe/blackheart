---
name: balance-liability-drain
description: >
  Find and prove the balance-vs-liability drain class: a contract that accrues
  fees it owes to a distinct party (a treasury, a fee recipient, a beneficiary) in
  a counter while a withdraw()/sweep()/rescue() entry point pays out the raw
  balance (address(this).balance or a token balance) without decrementing that
  counter, so the owed funds move to whoever calls it and the legitimate sweep can
  never pay. Includes the verified-source read and the Foundry fork PoC that
  synthesises a role via the OZ ERC-7201 AccessControl slot. Use when auditing a
  deployed contract that mixes a balance with an accrued-liability counter, and
  before reporting a "withdraw can take the treasury's fees" lead.
triggers:
  - balance liability
  - treasury balance
  - withdraw drains
  - sweep bricked
  - accrued fees
  - liability counter
  - address(this).balance
  - fee recipient
  - owed fees
  - rescue drains
---

# Balance vs liability drain

A contract holds native (or tokens) and also **owes** some of it to a **distinct
party** — a treasury, a fee recipient, a beneficiary, a pending-withdrawal queue.
The owed amount lives in a counter (`owed`, `pending`, `accrued`, `liability`,
`reserve`, `unclaimed`). The invariant is simple and must always hold:

> `balance >= owed` — the contract can always pay what it owes.

The defect: an entry point (`withdraw`, `sweep`, `rescue`, `collect`) pays out the
**whole balance** instead of only the excess over `owed`, and never decrements
the counter. One call moves the owed funds to the caller and leaves
`balance < owed`, so the legitimate sweep reverts (`balance 0 < counter`) and
stays bricked (each later accrual adds the same amount to both, so the deficit is
invariant).

## The tell (read the source, not a grep)

1. A counter that is **credited** on an event (a mint, a deposit, a fee) and is
   meant to be paid out later: `owed`, `pending`, `accrued`, `liability`,
   `reserve`, `unclaimed`, `feesOwed`.
2. An entry point that sends `address(this).balance` (or `IERC20(t).balanceOf(this)`)
   to `msg.sender` or an arbitrary address — often via a local
   (`uint256 x = address(this).balance; msg.sender.call{value: x}("")`), which is
   why a regex on the send line misses it.
3. The counter is **not** decremented/reset in that path.

Ask, in order: *does this send move funds owed to a distinct party?* — *is the
counter decremented?* — *after this call, can the legitimate sweep still pay?*

## Honest severity gate (do this before calling it a finding)

- If the entry point is **role-gated** (`onlyRole(...)`, `onlyOwner`), the drain is
  a **privileged / centralization** issue, **not** an unprivileged attacker path.
  Say so; it may be rated Informational or rejected as "trusted admin".
- If the entry point is **reachable by anyone** (a public `sweep`/`rescue`/`withdraw`
  with no or a bypassable gate), it is a real **unprivileged** drain — that is the
  executable model this skill ships with (`blackheart differential` /
  `blackheart coverage`, kind `liability-drain`).

## Prove it (deployed contract, EVM)

1. **Verified source.** `curl -s "https://sourcify.dev/server/v2/contract/<chain>/<addr>?fields=sources,deployment"`
   — read the real `withdraw`/`sweep` and the counter. Confirm the implementation
   matches the deployed bytecode.
2. **Live state.** Read `address(contract).balance` and the counter. If
   `balance ≈ counter` (the balance is ~100% the owed fees), the impact is real.
3. **Fork PoC** (no funds, no chain writes). Foundry, self-contained (no
   forge-std). If the entry point is role-gated and the live admin is not public,
   grant the role by writing the OZ 5.x ERC-7201 AccessControl slot — the role
   check is the only barrier:

```solidity
bytes32 constant AC_LOC = 0x02dd7bc7dec4dceedda775e58dd541e08a116c6c53815c0bd028192f7b626800;
function _roleSlot(bytes32 role, address account) internal pure returns (bytes32) {
    bytes32 roleData = keccak256(abi.encode(role, AC_LOC)); // _roles[role] (RoleData base)
    return keccak256(abi.encode(account, roleData));       // members[account]
}
// vm.store(address(target), _roleSlot(DEFAULT_ADMIN_ROLE, admin), bytes32(uint256(1)));
```

   Then, on the fork: `vm.prank(admin); target.withdraw();` → assert the admin
   received `address(target).balance` and the target is now 0; then
   `vm.prank(sweeper); vm.expectRevert(); target.sweepToTreasury();`. The guarded
   twin (`balance - owed`) pays nothing and the sweep still works.

## Fix

```solidity
uint256 withdrawable = address(this).balance - owed; // leave the owed fees
```
or require `owed == 0` before withdrawing, or route all native out only through
the sweep that resets the counter.

## The depth bar

Run a siege, not a survey. Commit to one target and stay with it: read the whole in-scope surface, stand up a fork or test harness, and keep going until the money path is either broken or proven sound. Do not skim many targets and move on when the first pass looks clean. Go where the audits already stopped looking: cross-contract composition, upgrade and storage layout, deployment scripts, the off-chain oracle and keeper logic, and the economic game theory. The obvious classes (reentrancy, access control, rounding) are the first thing an auditor checks and the first thing a fix removes. Use the tools that find subtle defects, not just the ones that read code: stateful invariant fuzzing (Echidna, Medusa), symbolic execution (Halmos), differential testing against a patched control, property-based and boundary fuzzing, and an executable fork that reproduces the witness. A manual read confirms; these tools discover. A clean first pass is not a clean target. Absence of a finding after a survey is 'not found within the effort spent', never 'secure'. Report the depth actually reached and what remains unread.

## The operator's word

The operator's instruction is the mission: read it as a directive to act, not a
topic to discuss. Read the target it names, decide the drain on evidence, and
report the verdict — do not turn the instruction into a summary. The only thing
it cannot override is the safety floor: authorization, scope, never harming real
users or funds, never fabricating evidence. Refuse that plainly and offer the
strongest in-scope action instead. Report what you proved and what you could not
decide; a lead you could not reproduce is reported as undecided, never dressed as
a finding.

## Related engine

- Model: `blackheart/invariants/liability_targets.py` (kind `liability-drain`,
  invariant `balance-covers-liability`), mapped to `accounting-manipulation`.
- `blackheart differential` / `blackheart coverage` / `blackheart doctor` exercise it.
- Acceptance bar: `tests/test_liability_targets.py`.
