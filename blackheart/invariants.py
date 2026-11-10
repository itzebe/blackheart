"""Stateful invariant-breaking engine.

This is the priority capability. Instead of checking whether individual functions
return expected values, it defines properties that must hold across *arbitrary*
sequences of operations, then drives random adversarial sequences through a model
and reports the first sequence that breaks a property.

When an invariant fails the engine:

1. saves the seed,
2. saves the exact sequence,
3. minimises the sequence (delta-debugging),
4. reproduces the failure deterministically,
5. reports whether an attacker can reach it,
6. records the impact,
7. writes a regression test.

A failed run is *not* a vulnerability; it is a hypothesis that still has to pass the
finding gates in :mod:`blackheart.findings`.

The engine is model-agnostic. A :class:`Model` exposes named operations over a set
of actors; the harness only needs ``snapshot``/``restore`` to replay sequences.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field, asdict
from typing import Callable, Optional, Protocol, Sequence


# --- model protocol ---------------------------------------------------------

class Model(Protocol):
    def actors(self) -> list[str]: ...
    def operations(self) -> list[str]: ...
    def apply(self, op: str, actor: str) -> str: ...
    def snapshot(self) -> object: ...
    def restore(self, snap: object) -> None: ...


@dataclass
class Invariant:
    name: str
    description: str
    #: returns a violation message if broken, or None if it holds
    check: Callable[[object], Optional[str]]

    def holds(self, model: object) -> Optional[str]:
        return self.check(model)


@dataclass
class Step:
    op: str
    actor: str

    def label(self) -> str:
        return f"{self.actor}:{self.op}"


@dataclass
class Violation:
    invariant: str
    seed: int
    sequence: list[Step]
    minimized: list[Step]
    message: str
    reachable: bool = False
    impact: str = ""
    regression: str = ""

    def to_dict(self) -> dict:
        return {
            "invariant": self.invariant,
            "seed": self.seed,
            "sequence": [s.label() for s in self.sequence],
            "minimized": [s.label() for s in self.minimized],
            "message": self.message,
            "reachable": self.reachable,
            "impact": self.impact,
            "regression": self.regression,
        }


# --- harness ----------------------------------------------------------------

class StatefulHarness:
    """Drives random operation sequences and searches for invariant violations."""

    def __init__(self, model: Model, invariants: list[Invariant],
                 seed: Optional[int] = None):
        self.model = model
        self.invariants = invariants
        self.seed = seed if seed is not None else random.randrange(2**32)

    def _sequence(self, rng: random.Random, length: int) -> list[Step]:
        ops = self.model.operations()
        actors = self.model.actors()
        return [Step(rng.choice(ops), rng.choice(actors)) for _ in range(length)]

    def _replay(self, sequence: list[Step]) -> Optional[Violation]:
        """Replay a fixed sequence from a fresh state; return the first violation."""
        snap = self.model.snapshot()
        try:
            for i, step in enumerate(sequence):
                self.model.apply(step.op, step.actor)
                for inv in self.invariants:
                    msg = inv.holds(self.model)
                    if msg:
                        return Violation(inv.name, self.seed, sequence, sequence, msg)
        finally:
            self.model.restore(snap)
        return None

    def run(self, runs: int = 200, steps: int = 12,
            length_schedule: Optional[Sequence[int]] = None) -> Optional[Violation]:
        """Random search. Returns the first violation found, already minimised."""
        rng = random.Random(self.seed)
        for i in range(runs):
            length = length_schedule[i % len(length_schedule)] if length_schedule else steps
            seq = self._sequence(rng, length)
            v = self._replay(seq)
            if v:
                v.seed = self.seed
                v.minimized = self.minimize(v.sequence)
                return v
        return None

    def minimize(self, sequence: list[Step]) -> list[Step]:
        """Delta-debug a failing sequence to the smallest one that still fails.

        Greedy removal, then greedy truncation. Deterministic for a fixed sequence.
        """
        current = list(sequence)

        # 1. greedy removal of individual steps
        changed = True
        while changed and len(current) > 1:
            changed = False
            for i in range(len(current)):
                candidate = current[:i] + current[i + 1:]
                if candidate and self._replay(candidate):
                    current = candidate
                    changed = True
                    break

        # 2. greedy prefix truncation (keep the shortest failing prefix)
        for end in range(1, len(current) + 1):
            prefix = current[:end]
            if self._replay(prefix):
                current = prefix
                break

        return current

    def reproduce(self, sequence: list[Step]) -> Optional[Violation]:
        """Deterministically reproduce a violation from an explicit sequence."""
        return self._replay(sequence)

    def regression_test(self, violation: Violation, module: str = "harness") -> str:
        """Emit a self-contained regression test that reproduces the violation."""
        labels = ",\n        ".join(
            f'("{s.op}", "{s.actor}")' for s in violation.minimized
        )
        return (
            '"""Regression test for invariant violation '
            f'{violation.invariant} (seed {violation.seed}).\n\n'
            f"Minimised sequence: {' -> '.join(s.label() for s in violation.minimized)}\n"
            '"""\n'
            f"from {module} import build_model, build_invariants\n"
            "from blackheart.invariants import StatefulHarness, Step\n\n\n"
            "def test_invariant_violation_is_reproducible():\n"
            "    model = build_model()\n"
            "    harness = StatefulHarness(model, build_invariants())\n"
            "    sequence = [\n"
            f"        {labels},\n"
            "    ]\n"
            "    steps = [Step(op, actor) for op, actor in sequence]\n"
            "    violation = harness.reproduce(steps)\n"
            "    assert violation is not None, 'expected the invariant to still fail'\n"
            f"    assert violation.invariant == {violation.invariant!r}\n"
        )


def render(violation: Optional[Violation]) -> str:
    if violation is None:
        return "No invariant violation found."
    lines = [
        f"INVARIANT BROKEN: {violation.invariant}",
        f"  seed       : {violation.seed}",
        f"  message    : {violation.message}",
        f"  sequence   : {' -> '.join(s.label() for s in violation.sequence)}",
        f"  minimised  : {' -> '.join(s.label() for s in violation.minimized)}",
        f"  reachable  : {violation.reachable}",
        f"  impact     : {violation.impact or '(unassessed)'}",
    ]
    return "\n".join(lines)


def to_json(violation: Optional[Violation]) -> str:
    return json.dumps(violation.to_dict() if violation else {"violation": None}, indent=2)
