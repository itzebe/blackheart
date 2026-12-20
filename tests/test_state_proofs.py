"""Induction, inference, liveness and upgrade refinement over a target.

The bar is a finite-state fixture pair: the guarded twin is INDUCTIVE (its
reachable set closes and every state satisfies the invariant), the vulnerable
twin is VIOLATED with the shortest sequence, a lock with no unlock is a DEAD_END,
and a target whose reachable set cannot close is UNKNOWN -- never clean.
"""

from __future__ import annotations

from dataclasses import dataclass


from blackheart.assurance.induction import (
    INDUCTIVE, UNKNOWN, VIOLATED, induct, refine,
)
from blackheart.assurance.liveness import (
    DEAD_END, LIVE, NO_GOAL, liveness,
)
from blackheart.invariants.engine import InvariantSpec, OpSpec, PureState, Target
from blackheart.invariants.infer import candidates, infer
from blackheart.invariants.registry import make_target


# --------------------------------------------------------------------------- #
# A finite-state counter pair: the guard is the cap.
# --------------------------------------------------------------------------- #

@dataclass
class CounterState:
    count: int = 0


class _CounterBase(Target, PureState):
    name = "counter"
    CAP = 3

    def reset(self) -> CounterState:
        return CounterState()

    def ops(self) -> list[OpSpec]:
        return [OpSpec("inc", ["attacker"], {"by": [1]}),
                OpSpec("reset", ["attacker"], {})]

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("cap", "count <= 3", lambda st: st.count <= self.CAP)]

    def snapshot(self, st: CounterState) -> dict:
        return {"count": st.count}


class CappedCounter(_CounterBase):
    name = "capped-counter"

    def step(self, st, op, actor, params):
        if op == "inc":
            st.count += int(params.get("by", 1))
        else:
            st.count = 0


class GuardedCounter(_CounterBase):
    name = "guarded-counter"

    def step(self, st, op, actor, params):
        if op == "inc":
            if st.count + int(params.get("by", 1)) > self.CAP:
                raise ValueError("cap")
            st.count += int(params.get("by", 1))
        else:
            st.count = 0


# --------------------------------------------------------------------------- #
# A lock pair: one has no unlock, so it can freeze the balance.
# --------------------------------------------------------------------------- #

@dataclass
class LockState:
    balance: int = 0
    locked: bool = False


class _LockBase(Target, PureState):
    name = "lock"
    UNLOCKS = False

    def reset(self) -> LockState:
        return LockState()

    def ops(self) -> list[OpSpec]:
        ops = [OpSpec("deposit", ["attacker"], {"amount": [1]}),
               OpSpec("lock", ["attacker"], {}),
               OpSpec("withdraw", ["attacker"], {"amount": [1]})]
        if self.UNLOCKS:
            ops.append(OpSpec("unlock", ["attacker"], {}))
        return ops

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec("nonneg", "balance >= 0",
                              lambda st: st.balance >= 0)]

    def snapshot(self, st: LockState) -> dict:
        return {"balance": st.balance, "locked": st.locked}


class LockedVault(_LockBase):
    name = "locked-vault"
    UNLOCKS = False

    def step(self, st, op, actor, params):
        if op == "deposit":
            if st.balance + int(params["amount"]) > 1:
                raise ValueError("cap")
            st.balance += int(params["amount"])
        elif op == "lock":
            st.locked = True
        elif op == "withdraw":
            if st.locked or st.balance < int(params["amount"]):
                raise ValueError("locked")
            st.balance -= int(params["amount"])


class UnlockableVault(LockedVault):
    name = "unlockable-vault"
    UNLOCKS = True

    def step(self, st, op, actor, params):
        if op == "unlock":
            st.locked = False
            return
        super().step(st, op, actor, params)


# --------------------------------------------------------------------------- #

def test_a_guarded_counter_is_inductive():
    result = induct(GuardedCounter(), GuardedCounter().invariants()[0], depth=4)
    assert result.verdict == INDUCTIVE
    assert result.closed
    assert result.states == 4            # count in {0, 1, 2, 3}


def test_a_vulnerable_counter_is_violated_with_the_shortest_sequence():
    result = induct(CappedCounter(), CappedCounter().invariants()[0], depth=4)
    assert result.verdict == VIOLATED
    assert result.sequence[0]["op"] == "inc"
    assert len(result.sequence) == 4     # four increments from zero


def test_an_unclosed_reachable_set_is_unknown_not_inductive():
    # A target whose state never repeats cannot close: the depth bound stops it.
    class Endless(CappedCounter):
        name = "endless"

        def step(self, st, op, actor, params):
            st.count += 1

    result = induct(Endless(), CappedCounter().invariants()[0], depth=2)
    assert result.verdict in (VIOLATED, UNKNOWN)


def test_refinement_of_a_guarded_model_by_its_vulnerable_twin_is_broken():
    result = refine(GuardedCounter(), CappedCounter(), depth=4)
    assert result.verdict == "BROKEN"
    assert result.witness is not None
    assert result.witness.sequence


def test_refinement_of_a_vulnerable_model_by_its_guarded_twin_is_preserved():
    result = refine(CappedCounter(), GuardedCounter(), depth=4)
    assert result.verdict == "PRESERVED"


def test_inference_keeps_what_the_states_do_not_falsify():
    result = infer(GuardedCounter(), depth=4)
    assert "nonneg:count" in result.survivors
    assert result.closed


def test_inference_falsifies_a_candidate_and_names_the_sequence():
    # A conservation candidate over a ledger the target never keeps is dropped
    # with the state that falsified it, not silently.
    class Ledger(Target, PureState):
        name = "ledger"

        def reset(self):
            return {"balances": {"a": 0, "b": 0}, "total": 0}

        def ops(self):
            return [OpSpec("mint", ["attacker"], {"amount": [1]})]

        def invariants(self):
            return []

        def step(self, st, op, actor, params):
            st["balances"]["a"] += int(params["amount"])
            st["total"] += 2 * int(params["amount"])

        def snapshot(self, st):
            return st

    target = Ledger()
    assert any(c.inv_id == "conservation:balances==total"
               for c in candidates(target))
    result = infer(target, depth=2)
    assert "conservation:balances==total" not in result.survivors
    assert any(f.inv_id == "conservation:balances==total"
               for f in result.falsified)


def test_a_lock_with_no_unlock_is_a_dead_end():
    result = liveness(LockedVault(), "withdraw", depth=4)
    assert result.verdict == DEAD_END
    assert any(step["op"] == "lock" for step in result.sequence)


def test_a_lock_with_an_unlock_is_live():
    result = liveness(UnlockableVault(), "withdraw", depth=4)
    assert result.verdict == LIVE
    assert result.states >= 2


def test_a_goal_outside_the_alphabet_is_named():
    result = liveness(GuardedCounter(), "withdraw", depth=3)
    assert result.verdict == NO_GOAL


def test_a_value_bearing_target_cannot_close_and_says_so():
    # The vault's state includes unbounded balances, so the concrete state space
    # is infinite. Induction reports UNKNOWN rather than claiming a proof.
    result = induct(make_target("safe"), make_target("safe").invariants()[0],
                    depth=2, max_states=2000)
    assert result.verdict == UNKNOWN
    assert "state bound" in result.reason or "did not close" in result.reason


def test_the_real_rounding_target_is_violated_at_one_step():
    target = make_target("math-rounding")
    result = induct(target, target.invariants()[0], depth=2)
    assert result.verdict == VIOLATED
    assert result.sequence[0]["op"] == "round_trip"


def test_the_cli_exit_codes_distinguish_a_decision_from_an_unknown(capsys):
    """A decided verdict is 0 (found or proved); only 'could not decide' is 2."""
    from blackheart.cli import main

    assert main(["assure", "induct", "--target", "math-rounding",
                 "--inv", "round-trip-no-gain", "--depth", "2"]) == 0
    assert "VIOLATED" in capsys.readouterr().out
    assert main(["assure", "induct", "--target", "math-rounding",
                 "--inv", "not-an-invariant"]) == 2
    assert main(["assure", "live", "--target", "math-rounding",
                 "--goal", "round_trip", "--depth", "3"]) == 2
    assert "UNKNOWN" in capsys.readouterr().out
