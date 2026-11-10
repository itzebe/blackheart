"""Self-test fixture for the stateful invariant harness.

This models a vault with a realistic accounting bug: unsolicited underlying is added
to the pool but never credited to any account, and a ``skim`` operation lets any
actor claim the unaccounted surplus. That breaks the accounting-consistency
invariant. The harness must find a failing sequence, minimise it, and reproduce it.

This fixture exists only to prove the engine works end to end. It is not a claim
about any real target.
"""

from __future__ import annotations

import copy

from blackheart.invariants import Invariant, StatefulHarness


class Vault:
    def __init__(self):
        self._actors = ["alice", "bob", "attacker"]
        self.balances = {a: 0 for a in self._actors}
        self.total = 0          # underlying actually held by the vault
        self.donated = 0        # unsolicited underlying (not credited to anyone)

    # --- harness protocol --------------------------------------------------
    def actors(self):
        return list(self._actors)

    def operations(self):
        return ["deposit", "withdraw", "donate", "skim"]

    def apply(self, op, actor):
        if op == "deposit":
            self.balances[actor] += 1
            self.total += 1
        elif op == "withdraw":
            if self.balances[actor] > 0:
                self.balances[actor] -= 1
                self.total -= 1
        elif op == "donate":
            # unsolicited transfer straight into the pool
            self.total += 1
            self.donated += 1
        elif op == "skim":
            surplus = self.total - sum(self.balances.values())
            if surplus > 0:
                self.balances[actor] += surplus
        return op

    def snapshot(self):
        return (copy.deepcopy(self.balances), self.total, self.donated)

    def restore(self, snap):
        self.balances, self.total, self.donated = snap

    # --- invariants --------------------------------------------------------
    def accounted(self):
        return self.total == sum(self.balances.values())


def build_model():
    return Vault()


def build_invariants():
    return [
        Invariant(
            "accounting-consistency",
            "tracked balances always equal the total underlying held",
            lambda m: None if m.accounted()
            else f"total={m.total} != sum(balances)={sum(m.balances.values())}",
        ),
    ]


if __name__ == "__main__":
    h = StatefulHarness(build_model(), build_invariants(), seed=1337)
    v = h.run(runs=400, steps=8)
    if v is None:
        print("no violation found")
    else:
        print(f"violation: {v.invariant} seed={v.seed}")
        print("sequence  :", " -> ".join(s.label() for s in v.sequence))
        print("minimised :", " -> ".join(s.label() for s in v.minimized))
        print("message   :", v.message)
