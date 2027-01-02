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

## The guards real code writes

Three forms decide whether a writer is guarded, and missing any one of them made
the command report **no asymmetry** on code that had one:

- **An inherited modifier.** `onlyRole` and `onlyOwner` are declared by an
  OpenZeppelin base, not by the contract that uses them. A lexer-only read of the
  child finds no modifier body, so every role-guarded writer looked unguarded.
  `scan_tree` now resolves the contract's inheritance against its own tree *and*
  its resolved dependencies before judging a guard (the registry is built lazily,
  so a tree with no inheritance pays nothing).
- **A negated comparison that reverts.** `if (msg.sender != pendingOwner)
  revert;` is the second half of a two-step handover and guards exactly as
  `require(msg.sender == owner)` does. A negated comparison with no revert after
  it is a branch or a restriction, never a guard.
- **A one-shot initialiser.** `initialize(...) initializer` writes the same
  config slots a guarded setter writes, once. Calling it an unguarded sibling
  reported 22 false leads on one real tree.

A hand-rolled role table indexed by a role *and* the caller
(`require(roles[ADMIN_ROLE][msg.sender])`) is a membership guard, like the
single-index form.

## A guard it cannot read is UNKNOWN, never absent

The inherited-modifier resolution needs the dependency on disk. Measured on
Twyne's `twyne-contracts-v1` tree (`VaultManager`, `CollateralVaultFactory`) with
its OpenZeppelin submodule **not** vendored: `setAdmin` and
`setCollateralVaultFactory` are `onlyOwner`, but the base that
declares `onlyOwner` was nowhere, so the modifier body was empty and the command
reported three writers as "unguarded" on a correctly guarded contract — a false
lead of exactly the kind this command must not produce. Fetching the submodule
made all three disappear, which proved the leads were the missing dependency and
not the code.

A guard-shaped modifier (`only*`, `*Owner`, `*Admin`, `*Role`, `auth*`,
`guard*`, `restrict*`, `signer*`) that is applied but declared nowhere in the tree
now makes the writer `UNKNOWN`:

```
twyne/VaultManager.sol:249 VaultManager.admin - guarded (one-shot) by initialize
but UNKNOWN by setAdmin: onlyOwner is not declared in the tree
(not a finding, not a clean result)
```

Three rules keep it honest. A slot with a genuinely unguarded writer is still a
**LEAD**, and the UNKNOWN writer is named beside it rather than dropped. A slot
whose only non-guarded writer is UNKNOWN is reported as `UNKNOWN` (exit status
unchanged; the record carries `status`), so the answer is "vendor the dependency",
never "clean". And a non-guard modifier from an unvendored dependency
(`nonReentrant`, `whenNotPaused`) never makes a writer UNKNOWN, because otherwise
every OpenZeppelin-using tree would go quiet — only a guard-shaped name can.

The same rule reaches the **certifier**: `synthesize` derives
`authorization:<slot>` only when every writer *sets* the slot and one is gated, so
an UNKNOWN writer used to be counted as unguarded and the invariant was certified
broken on a correctly guarded contract. A slot with an `unresolved:` writer now
derives nothing (`_config_authorization_specs`), because a guard that cannot be
read is not a missing guard.

Measured on `trust-ethos/ethos-smart-contracts` (77 files, `AccessControlV2`
over OpenZeppelin 5.4, Soldeer dependencies verified by checksum): before these
forms, **3 false leads** (all three two-step handovers or initialisers) and a
silent miss on an inherited `onlyRole`; after them, **0 leads** on that audited
tree and **1 lead** on a planted contract that differs from its sibling only by
the missing `onlyRole`. Dependencies are read so a guard resolves, and skipped so
their own asymmetries are never reported as the target's.

## The configuration a guard protects, and its certified form

An authority-named slot is not the only one an author gates. `setFee` behind
`onlyOwner` beside an unguarded `setFeeUnsafe` is the same omission, and the slot
is called `fee`. `siblings` therefore also compares a **configuration**: a scalar
that is not authority-named, that every writer *sets* (a plain assignment whose
value does not read the slot), and that at least one writer gates.

Three exclusions keep that precise, and each is a test:

- **a per-actor ledger** (`mapping(address => uint256) balances`) — a guarded
  `mint` beside an unguarded `transfer` writes a mapping and a running total;
- **a counter** — a slot moved by `+=`, `-=` or `delete`, or assigned a value
  derived from itself (`fee = fee * 2`), is accounting, not a configuration;
- **a computed assignment** — `rewardPerTokenStored = rewardPerToken()`, or a
  local bound from a call, is an accumulator. `synthesize` resolves one hop
  through the operation's own locals for the same reason.

The lead has a **certified** form, which is the point: `synthesize` derives
`authorization:<slot>` when every writer sets the slot and at least one of them
carries a recognised access-control guard (`owner`, `role`, `membership`,
`signature`). The expected value is the one the reset state carries, so a setter
that is unreachable for the unprivileged actors the model explores leaves the
invariant holding, and an unguarded sibling breaks it:

```
tests/fixtures/privileged_config
VulnerableConfig  authorization:feeBps  witness: setFeeUnsafe          (1 step)
GuardedConfig     authorization:feeBps  no violation
```

A slot with no gated writer makes no claim and derives nothing — a public
configuration is public. Measured on `trust-ethos/ethos-smart-contracts` (OZ 5.4,
Soldeer dependencies verified): the model now derives
`authorization:contractAddressManager`, `authorization:pendingOwner` and, on
`EthosVouchV2`, `authorization:configuredMaximumVouchAmount` /
`authorization:configuredMinimumVouchAmount` — and **no violation**, because the
audited setters are all gated. `rewardPerTokenStored` is *not* derived: it is an
accumulator.

One assumption is named rather than hidden. A contract reached through a proxy is
deployed **already initialised**, so `initialize` is not an attacker entry point.
When the flag is readable (`require(!_initialised)`) the model seeds it; when it
is not — OpenZeppelin keeps it behind assembly in namespaced storage — the call is
assumed consumed and the report says so. Without that, every upgradeable contract
would report an unguarded initialiser.

## Why authority slots only

A non-authority slot is noisy: `balances` written by a guarded `mint` and an
unguarded `transfer` is normal, and comparing it would bury the real signal. The
authority name filter keeps the output precise and on-theme: it is the
"one function checks the owner, its sibling doesn't" bug.

## Honest limits

- It is a **lead, never a finding**. A lead still needs triage: the unguarded
  writer may be intentionally public.
- It compares **writers of the same slot**. A guard that lives only on a nested
  call (`g(h(x));`) is a miss, not a false positive. A modifier whose body is in
  neither the tree nor a resolved dependency is still unreadable, so its writer
  is judged unguarded -- the one place where the missing guard is a real risk.
- It reads the lexer's function body. A statement it does not parse is not a
  write it can see; it does not model assembly.
- Build output, vendored trees and harness trees (`test/`, `script/`, `*.t.sol`)
  are skipped, like every other reader.

## Acceptance bar

`tests/test_guard_asymmetry.py` pins the positive case (an unguarded `setAdmin`
beside a guarded `setAdminSafe`), the guarded twin (no lead), only-guarded
writers, a self-transfer `msg.sender` comparison, a non-authority slot, role and
signature guards, write-vs-comparison detection, and the tree walker's hygiene.
Four more pin the forms real code writes: an `onlyRole` inherited from another
file is resolved and its unguarded sibling is the single lead; a negated
comparison that reverts counts as a guard and one that does not revert does not;
an `initializer` is never an unguarded sibling; and a hand-rolled two-index role
table is a guard.

## Arithmetic asymmetry, in any language

The authority-slot check above asks "does a writer of this slot carry a guard its
sibling carries". The same question, asked of arithmetic, is the class a
hypothesis-led review walks straight past: two routines compute the same
subtraction, one establishes the ordering first and the other does not. The guard
is not in the routine that lacks it, so no routine-local rule and no bug-class
hunt reaches it -- which is why it is found by reading the twins side by side, or
by this check.

`blackheart/ingest/arith_asymmetry.py` reports a bare `-` or `/` beside a twin's
real guard: an `if`, a ternary, `saturating_sub`/`checked_sub`, a `max`/`min`
clamp, or an explicit zero check before a division. It reads through the shared
function extractor, so Move, Rust, Python, Solidity, Vyper, Go and the rest are
one reader, and `blackheart siblings` runs it on every tree regardless of stack.

Two routines are compared on one of two bases, and the base is recorded on the
finding as `basis`:

- **`similar`** -- the bodies are near-clones. The shape is already evidence, so
  the left-hand quantity agreeing is enough.
- **`family`** -- the bodies diverged, but the routines belong to one operation
  family in one container (`handle_repay` and `handle_liquidation` share a word).
  A name is weaker evidence than a body, so it has to be paid for: *both*
  operands must be the same quantity, not just the left-hand one.

A quantity is the same when one identifier is the other's words plus more, which
is what a second author or a refactor produces: `debt_amount` finds
`total_debt_amount`. A single generic word is not an identity -- `amount` is
contained in `debt_amount` and `debt` in `debt_to_burn`, and neither pair is the
same quantity -- so a two-word strict subset is required. Each defect is reported
once, against the closest twin, because a bare site pairs with every clone that
guards it.

Measured. On the Creek lending tree the check reports the defect a reviewer found
by hand -- `handle_repay` at reserve.move line 108 subtracting `debt_interest`
bare, where `handle_liquidation` at line 144 establishes
`debt_amount > repay_interest_and_revenue` first -- and nothing else across 552
routines. On the whole served Creek contracts tree the wider pairing adds 1,404
family comparisons and **no** new lead (one before, one after), and it is faster,
because the sites are computed once per routine instead of once per pair. Three
harness trees (`dvdf`, `adversarial`, `erc4626`) report zero before and zero
after. The four-language fixture reports the same defect in Move, Rust, Python
and Solidity and stays silent on all four guarded twins.

What it does not do, and says so:

- A guard expressed as a call into a helper (`if (!is_solvent(...))`) cannot be
  evaluated here, so the site is **not judged**: it is never reported as bare,
  because calling an unreadable guard an absent one accuses a routine that is in
  fact guarded. The count travels with the run as `unread_guards`, printed by
  `blackheart siblings` and carried in `--json`. A conditional that compares
  against a literal (`assert!(amount > 0)`) establishes nothing about
  `amount >= fee`, and does not count.
- A twin whose body diverged *and* whose name shares no word is not paired. The
  evidence is weak on both axes, and pairing there would be a guess.
- A quantity spelled in unrelated words (`outstanding` for the same field as
  `debt_amount`) is not related; only a word-boundary superset is.
- A `*=`/`+=` overflow, or an underflow through a `u128` width change, is outside
  the class: the check reads an explicit subtraction or division.

Acceptance bar: `tests/test_arith_asymmetry.py`, which pins the four-language
positive, the guarded twins, the loop-counter negative, the operand relation, the
diverged-body family pairing, the wrong-quantity rejection, and one row per
defect, and the two sides of an unreadable guard: a helper call is counted and
not accused, while a comparison against a literal is still reported.
