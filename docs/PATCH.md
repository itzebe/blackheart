# Manufacturing the control

A witness is evidence of a bug only when a control does **not** exhibit it.
`blackheart/control.py` obtains that control from outside: a verified deployment
or a pinned patched commit. `blackheart patch` derives one from the certificate
itself, for the two families where the missing control is mechanically
derivable: a missing **authorization guard** and a missing **debit**.

```console
$ blackheart patch --source ./contracts --contract Access
PROVEN: the witness reproduces on the target and the patched model rejects it
  Access.setOwner: require(msg.sender == owner)
  because attacker calls Access.setOwner and writes owner without an owner check
  witness invariant: Access:authorization:owner
```

## What it derives, and what it refuses

**Authorization.** For an `authorization:<slot>` violation, the operation the
witness used that writes `<slot>` is guarded with `require(msg.sender == <slot>)`
— the check the code was missing. The guard is built in the executor's own
grammar (`("bin", "==", ("sender",), ("id", slot))`), never a guessed string.

**The missing debit.** For a `solvency:<liability>-<asset>` or
`ether:solvency:<liability>` violation, the operation the witness used that pays
**without** reducing the claim is patched with the write it was missing:
`<liability>[msg.sender] = 0`. The write is inserted in front of the operation's
first external call, not in front of the operation — a debit before `amount` is
read would leave the payout with nothing to send, which looks exactly like a fix
and is not one.

```console
$ blackheart patch --source tests/fixtures/solvency --contract VulnerableBank --depth 4
PROVEN: the witness reproduces on the target and the patched model rejects it
  VulnerableBank.withdraw: balanceOf[msg.sender] = 0
  because attacker calls VulnerableBank.withdraw, which pays without reducing
  balanceOf; the patch writes balanceOf[msg.sender] = 0 before the payout
  witness invariant: VulnerableBank:solvency:balanceOf-SolvencyToken
```

Every other violation is `NOT_APPLICABLE` with the reason. A conservation
violation (an unbacked credit with no payout) implies no missing write, and a
stale snapshot or a wrong rounding is a code change no guard expresses. The route
for those is the patched source (`blackheart/control.py`) or a PoC on both
deployments.

A composed target needs a large sequence budget: the fixture above reaches its
witness only past the default. `--max-sequences` raises it, and a truncated
search says so instead of reading as "no witness".

## What "proven" requires

`PROVEN` needs four facts, and each one closes a way the proof could be an
artefact:

1. the target still violates the invariant under the witness (the witness is
   real);
2. the patched model does not (the patch is the control);
3. the guard evaluates **false** for the witness actor and **true** once the slot
   holds that actor — an unreadable or vacuous guard would otherwise revert the
   operation for everyone, which looks exactly like a fix;
4. the patched operation still **completes** for the slot's holder, so the
   difference is the guard and not some other revert.

A debit patch is checked differently, because it is a write and not a
precondition:

1. the target still violates the invariant under the witness;
2. the patched model does not;
3. the operation does **not** already write the liability — the defect is the
   absent write, and a copy that adds a second one is a different program;
4. the patched operation still completes for the witness actor wherever the
   unpatched one did. The pristine state may not be able to run the operation at
   all (a withdrawal needs a deposit first), so the comparison is patched against
   unpatched from the same state, and whether the witness is actually rejected is
   the differential's job.

Fact 3 exists because the executor fails closed: a guard node it cannot evaluate
makes the operation revert. The differential alone cannot tell that apart from a
real fix, so the guard's grammar and satisfiability are checked directly.

## Honest limits

- The rendered patch is not a proposed commit. `--write-control` produces a
  *control* a PoC can run, with the derived precondition inserted and every
  declaration suffixed `Control`; it is not the fix an auditor should apply, and
  it is never a finding.
- Only the authorization and solvency families are derivable. Conservation,
  ordering and rounding violations are refused with their reason.
- The debit is a zeroing write. A defect that needs a *partial* debit (pay out
  half and leave half) is not expressed, and the patch says which operation it
  patched rather than pretending to know the intended arithmetic.
- The control is not bound to a deployment. `PROVEN` here is a statement about
  the model; a payable claim still needs `blackheart deployment bind` and a PoC
  on both the target and the patched twin.

## The patch as a control the PoC runs

`blackheart patch --source PATH --write-control DIR` renders a proven patch into
the target's own source:

```
$ blackheart patch --source tests/fixtures/solvency --contract VulnerableBank \
    --depth 4 --max-sequences 1000000 --write-control /tmp/ctl
PROVEN: the witness reproduces on the target and the patched model rejects it
  VulnerableBank.withdraw: balanceOf[msg.sender] = 0
  control source: tests/fixtures/solvency/Solvency.sol:55 (balanceOf[msg.sender] = 0;)
  control tree: /tmp/ctl
```

The statement is the model's own condition, so the guard and the debit stay the
same expression the proof used. It is inserted at the top of the operation's
body, located by a brace scan that skips strings and comments, with the
surface's declaration line choosing the overload. Every declaration in the copy
is suffixed `Control`, so the control deploys beside the target instead of
replacing it; a file that mentions a declared name inside a string literal
refuses the rename rather than guessing. Every other file is copied unchanged.

The pipeline then runs the derived control as the guarded twin:

```
$ blackheart pipeline --source tests/fixtures/solvency --contract VulnerableBank \
    --control-source /tmp/ctl --control-contract VulnerableBankControl --poc
  poc       PASS  test_protocol_witness ran and its assertion held; the guarded
                  twin rejected it (test_control_rejects failed as required)
  poc-control FAIL  the guarded control rejected the witness (its invariant
                  held), so the PoC is specific to the vulnerable target
```

`FAIL` on the control is the best answer: the control's invariant holds, so the
assertion cannot pass, which is what makes the witness specific. The control's
invariant id carries the `Control` suffix, so the comparison is made against the
un-renamed id — the rename is ours, and a *different* contract with the same
shape is still refused.

### One command, no tree supplied by hand

`--derive-control` folds the two steps into the pipeline, so the chain closes
without an operator naming a control:

```
$ blackheart pipeline --source tests/fixtures/solvency --contract VulnerableBank \
    --patch --derive-control --no-auto-control --poc
  patch     PROVEN      the witness reproduces on the target and the patched model rejects it
  control   DERIVED     VulnerableBankControl is the target's own source with the proven patch applied
  control-derived RENDERED  balanceOf[msg.sender] = 0; at Solvency.sol:55 in VulnerableBankControl
  poc       PASS        test_protocol_witness ran and its assertion held; the guarded twin rejected it
  poc-control FAIL      the guarded control rejected the witness (its invariant held), so the PoC is specific to the vulnerable target
```

It fires only on `PROVEN`: a patch nobody proved is not a control, so nothing is
rendered. A guarded twin already in the tree still wins -- the stage reports
`SKIPPED` and names it, because an independent implementation of the same
interface is stronger evidence than a patched copy of the same code. The
provenance is carried into the result: the reason says the control was *derived
from the proven patch*, never that the operator supplied it.

Honest limit: the chain is measured on the fixture. A deployed target needs the
same witness on a fork, with the rendered control recorded as evidence.

Acceptance bar: `tests/test_patch.py`.
