# Manufacturing the guarded control

A witness is evidence of a bug only when a control does **not** exhibit it.
`blackheart/control.py` obtains that control from outside: a verified deployment
or a pinned patched commit. `blackheart patch` derives one from the certificate
itself, for the family where the missing control *is* a precondition.

```console
$ blackheart patch --source ./contracts --contract Access
PROVEN: the witness reproduces on the target and the patched model rejects it
  Access.setOwner: require(msg.sender == owner)
  because attacker calls Access.setOwner and writes owner without an owner check
  witness invariant: Access:authorization:owner
```

## What it derives, and what it refuses

For an `authorization:<slot>` violation, the operation the witness used that
writes `<slot>` is guarded with `require(msg.sender == <slot>)` — the check the
code was missing. The guard is built in the executor's own grammar
(`("bin", "==", ("sender",), ("id", slot))`), never a guessed string.

Every other violation is `NOT_APPLICABLE` with the reason. A missing debit, a
stale snapshot or a wrong rounding is a **code change**, and a guard would mask
the witness rather than control it. The route for those is the patched source
(`blackheart control`) or a PoC on both deployments.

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

Fact 3 exists because the executor fails closed: a guard node it cannot evaluate
makes the operation revert. The differential alone cannot tell that apart from a
real fix, so the guard's grammar and satisfiability are checked directly.

## Honest limits

- A model patch is not a source diff. It proves the witness is specific to a
  missing authorization check; it does not produce the commit, and it is never a
  finding.
- Only the authorization family is derivable. Conservation, solvency, ordering
  and rounding violations are refused with their reason.
- The control is not bound to a deployment. `PROVEN` here is a statement about
  the model; a payable claim still needs `blackheart deployment bind` and a PoC
  on both the target and the patched twin.

Acceptance bar: `tests/test_patch.py`.
