"""A clean search over a model that never moved is not a clean result.

The benchmark's Euler case is the one that exposed this: every state-changing
operation on ``EToken`` binds its storage pointer from ``CALLER()``, an
assembly helper the model reads as an opaque scalar, so each call failed and
the depth-2 search "found nothing". ``NO_VIOLATION`` there was a statement
about the model, not the contract, and the scorecard read it as a false clean.
"""

from __future__ import annotations

from dataclasses import dataclass

from blackheart.pipeline import _model_never_moved


@dataclass
class _Op:
    name: str
    actors: tuple[str, ...]
    param_domain: dict


class _Target:
    """A target whose single operation either moves state or does not."""

    def __init__(self, moves: bool) -> None:
        self.moves = moves
        self._state = {"x": 0}
        self.guard_hits: dict | None = None

    def ops(self):
        return [_Op("set", ("attacker",), {"v": [1, 2]})]

    def state_changing_ops(self):
        return frozenset({"set"})

    def reset(self):
        self._state = {"x": 0}
        return self._state

    def snapshot(self, state):
        return dict(state)

    def step(self, state, op, actor, params):
        if self.moves:
            state["x"] = params.get("v", 0)
        return True


def test_a_model_that_cannot_move_state_is_named_as_the_reason():
    reason = _model_never_moved(_Target(moves=False))
    assert "no state-changing operation in the model could apply" in reason


def test_a_guard_refusal_is_a_modelled_revert_not_inertness():
    """An operation the attacker is refused was exercised, not missing."""

    class _Guarded(_Target):
        def step(self, state, op, actor, params):
            self.guard_hits = {op: {0: {False}}}
            return False

    assert _model_never_moved(_Guarded(moves=False)) == ""


def test_a_model_that_moves_state_does_not_block_a_clean_verdict():
    assert _model_never_moved(_Target(moves=True)) == ""
