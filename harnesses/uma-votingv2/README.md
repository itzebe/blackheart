# UMA VotingV2 pending-stakes harness

This is a **hand-written** harness against the real UMA `VotingV2`, not a
generated one. It tests the suspected stale `pendingStakes` underflow.

```bash
bash fetch.sh
forge test -vv
```

`fetch.sh` vendors the pinned UMA commit
`f87253ab1c81a0627d5c5fac120633979167a384` and OpenZeppelin v4.9.6; nothing is
modified. The nine tests pass: `requestUnstake` resolves the round and applies
the slash before the stake moves, so the suspected underflow is not present.

This is a **negative on a real governance protocol**, not safety. The harness is
manual, not generated; a passing test is a bounded negative on this property at
this commit, never a statement that the protocol is safe.
