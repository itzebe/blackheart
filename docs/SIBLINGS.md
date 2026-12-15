# Sibling access-control asymmetry (`blackheart siblings`)

Most access-control bypasses are not clever: **a check exists on one path and is
missing on the next**. The same is true of contracts — one function checks the
owner (or a role, or a signature) and its sibling that writes the same authority
does not.

`blackheart siblings <path> [--json]` (`blackheart/ingest/guard_asymmetry.py`)
finds that shape directly.

## What it does

For every **authority** state slot (a name matching
`owner|admin|role|operator|governor|minter|pauser|upgrader|manager|authority|
controller|guardian|keeper|signer|relayer`) it collects the externally-callable,
state-changing functions that **write** it, and asks whether they agree on being
guarded. When at least one writer carries a recognised access-control guard and
another writer of the **same slot** does not, the unguarded writer is reported as
a lead:

```
src/V.sol:8 V.admin - guarded (owner) by setAdminSafe but unguarded by setAdmin (lead, not a finding)
```

A recognised guard is one of:

- `require(msg.sender == <state slot>)` or `require(<state slot> == msg.sender)`
  (a **state** slot or `owner()`; comparing to a *parameter* is a self-transfer
  check, not access control, and does not count). A local bound once to a state
  slot counts too -- `_admin: address = self.future_admin` then
  `assert msg.sender == _admin` is the two-step ownership handover, not an
  omission;
- `msg.sender in <authority set>` -- `assert msg.sender in self.admins`, or the
  loop form `for i in range(2): if admins[i] == msg.sender: ... raise` (the
  container must be authority-named: membership in a `blacklist` is a
  restriction, not an authorization; the loop form only counts with a
  `raise`/`revert`, because a matching `if` with no failure path is a branch);
- `require(<authority mapping>[msg.sender])` -- the mapping spelling of the same
  idea (`require(admins[msg.sender])`);
- `_checkOwner()`;
- `hasRole(...)` / `_checkRole(...)` (a role guard);
- `ecrecover(...)` / `ECDSA.recover(...)` (a signature guard).

Modifiers are resolved through the contract's `modifier_bodies`, so
`onlyOwner` is understood by its body, not its name.

## Vyper

The same analysis runs on `.vy` modules (`scan_vyper_tree`), through
`ingest.vyper_synth.vyper_to_surface`, so a body arrives in the
`require(msg.sender == <slot>)` form the Solidity reader expects. Harness trees
(`test/`, `tests/`, `testing/`, `script/`, `mock/`, ...) are skipped for both
languages, and a slot renamed to avoid a parameter collision is reported under
its source name.

## Why authority slots only

A non-authority slot is noisy: `balances` written by a guarded `mint` and an
unguarded `transfer` is normal, and comparing it would bury the real signal. The
authority name filter keeps the output precise and on-theme: it is the
"one function checks the owner, its sibling doesn't" bug.

## Honest limits

- It is a **lead, never a finding**. A lead still needs triage: the unguarded
  writer may be intentionally public.
- It compares **writers of the same slot**. A guard that lives only on a nested
  call (`g(h(x));`) or through a modifier whose body the lexer cannot read is a
  miss, not a false positive.
- It reads the lexer's function body. A statement it does not parse is not a
  write it can see; it does not model assembly.
- Build output, vendored trees and harness trees (`test/`, `script/`, `*.t.sol`)
  are skipped, like every other reader.

## Acceptance bar

`tests/test_guard_asymmetry.py` pins the positive case (an unguarded `setAdmin`
beside a guarded `setAdminSafe`), the guarded twin (no lead), only-guarded
writers, a self-transfer `msg.sender` comparison, a non-authority slot, role and
signature guards, write-vs-comparison detection, and the tree walker's hygiene.
