"""Inference hands every survivor to induction and reports the proved subset.

``infer`` is a Houdini elimination: a candidate survives when no explored state
falsifies it, which is consistency, not proof. ``prove_inferred`` feeds each
survivor to the induction check over the *same* exploration and reports the
subset whose reachable set closes and satisfies it -- a proof over the declared
alphabet, or ``UNKNOWN`` with the bound that stopped it, never a clean negative.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass

from blackheart.invariants.engine import InvariantSpec, OpSpec, PureState, Target
from blackheart.invariants.infer import prove_inferred


@dataclass
class CountState:
    count: int = 0


class BoundedCounter(Target, PureState):
    """A finite counter (the guard is the cap), so the reachable set closes."""

    name = "bounded-counter"
    CAP = 3

    def reset(self) -> CountState:
        return CountState()

    def ops(self) -> list[OpSpec]:
        return [OpSpec("inc", ["attacker"], {"by": [1]}),
                OpSpec("reset", ["attacker"], {})]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("cap", "count <= 3", lambda st: st.count <= self.CAP)]

    def snapshot(self, st: CountState) -> dict:
        return {"count": st.count}

    def step(self, st, op, actor, params):
        if op == "inc":
            st.count = min(st.count + int(params.get("by", 1)), self.CAP)
        else:
            st.count = 0


def test_a_survivor_is_proved_by_induction_over_the_same_exploration():
    proof = prove_inferred(BoundedCounter(), depth=3, max_states=2_000)
    assert "nonneg:count" in proof.proved
    assert proof.violated == ()
    assert proof.unknown == ()
    assert proof.closed
    assert "proved 1" in proof.line(), proof.line()


def test_a_survivor_whose_reachable_set_does_not_close_is_unknown_not_proved():
    class Endless(BoundedCounter):
        name = "endless-counter"

        def ops(self) -> list[OpSpec]:
            return [OpSpec("inc", ["attacker"], {"by": [1, 2, 3, 4, 5]})]

        def step(self, st, op, actor, params):
            st.count += int(params.get("by", 1))  # no cap: the set never closes

    proof = prove_inferred(Endless(), depth=2, max_states=6)
    assert proof.proved == ()
    assert proof.unknown, proof.to_dict()
    reason = " ".join(r for _, r in proof.unknown)
    assert "did not close" in reason or "state bound" in reason, reason
    assert not proof.closed


def test_the_json_carries_proved_and_unproved_separately():
    proof = prove_inferred(BoundedCounter(), depth=3, max_states=2_000)
    payload = proof.to_dict()
    assert "nonneg:count" in payload["proved"]
    for row in payload["unknown"]:
        assert set(row) == {"invariant", "reason"}


def test_the_cli_prints_the_proved_subset_and_exits_zero():
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "infer",
         "--target", "erc20-zero-burn-guarded", "--prove", "--depth", "2",
         "--json"],
        capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr[-400:]
    payload = json.loads(proc.stdout)
    assert payload["proved"], payload
    assert payload["unknown"] == []


def test_the_cli_exits_two_when_a_survivor_cannot_be_proved():
    proc = subprocess.run(
        [sys.executable, "-m", "blackheart", "assure", "infer",
         "--target", "monotonic-counter-reset", "--prove", "--depth", "2"],
        capture_output=True, text=True, timeout=120)
    assert proc.returncode == 2, (proc.returncode, proc.stderr[-300:])
    assert "not a proof" in proc.stdout
