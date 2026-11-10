"""Template: a Python accounting model for the stateful invariant harness.

Copy this next to an engagement, replace the bodies with the target's real
accounting, and run:

    python3 -m pytest tests/ -v          # or drive it directly
    python3 INVARIANT_MODEL.py           # quick campaign

The model must expose the four protocol methods the harness needs:
``actors``, ``operations``, ``apply``, and ``snapshot``/``restore``.
"""

from __future__ import annotations

import copy

from blackheart.invariants import Invariant, StatefulHarness


class Model:
    def __init__(self):
        # Replace with the real accounting state.
        self.actors = ["alice", "bob", "attacker"]
        self.balance = {a: 0 for a in self.actors}

    # --- required protocol -------------------------------------------------
    def actors(self):
        return list(self.actors)

    def operations(self):
        return ["deposit", "withdraw", "transfer"]

    def apply(self, op, actor):
        # Replace with the real operation semantics.
        if op == "deposit":
            self.balance[actor] += 1
        elif op == "withdraw":
            self.balance[actor] = max(0, self.balance[actor] - 1)
        elif op == "transfer":
            other = next(a for a in self.actors if a != actor)
            if self.balance[actor] > 0:
                self.balance[actor] -= 1
                self.balance[other] += 1
        return op

    def snapshot(self):
        return copy.deepcopy(self.balance)

    def restore(self, snap):
        self.balance = snap

    # --- domain helpers ----------------------------------------------------
    def total(self):
        return sum(self.balance.values())

    def solvent(self):
        # Example invariant: the sum of balances never exceeds the real total.
        return self.total() <= 3


def build_model():
    return Model()


def build_invariants():
    return [
        Invariant(
            "conservation",
            "total tracked value never exceeds real value",
            lambda m: None if m.solvent() else f"total {m.total()} exceeds cap",
        ),
    ]


if __name__ == "__main__":
    h = StatefulHarness(build_model(), build_invariants(), seed=1337)
    violation = h.run(runs=400, steps=12)
    if violation is None:
        print("no violation found in 400 runs")
    else:
        print(h.render(violation) if hasattr(h, "render") else violation.to_dict())
        open("regression_test.py", "w").write(h.regression_test(violation))
        print("wrote regression_test.py")
