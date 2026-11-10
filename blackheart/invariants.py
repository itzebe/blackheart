"""Stateful invariant-breaking engine.

This is a priority capability (Section 2D). The engine drives a *system under test*
through random operation sequences with adversarial actors, checking a set of
security invariants after every operation. When an invariant fails it:

1. saves the seed,
2. saves the exact sequence,
3. minimises the failing sequence (delta debugging on the op list),
4. reproduces the failure deterministically from the minimised sequence,
5. records whether the failure is reachable by an attacker,
6. captures the actual impact,
7. emits a regression test (as source text).

A failed invariant is *not* a vulnerability on its own — it is a counterexample that
must pass the finding quality gates and independent verification.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from .models import InvariantViolation

# An invariant is a pure predicate over system state that must always hold.
Invariant = Callable[[Any], bool]


class SystemUnderTest(Protocol):
    """Minimal protocol a fuzzable system must implement.

    ``operations`` returns the list of operation names. ``apply`` executes one
    operation for one actor and returns a result dict (or raises). ``state`` returns
    a snapshot suitable for the invariants. ``clone`` returns an independent copy so
    that minimisation can replay without mutating the original.
    """

    def operations(self) -> list[str]: ...
    def apply(self, op: str, actor: str, args: dict[str, Any]) -> Any: ...
    def state(self) -> Any: ...
    def clone(self) -> "SystemUnderTest": ...


@dataclass
class Op:
    op: str
    actor: str
    args: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"op": self.op, "actor": self.actor, "args": self.args}

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "Op":
        return Op(op=d["op"], actor=d["actor"], args=dict(d.get("args", {})))


@dataclass
class InvariantSpec:
    name: str
    predicate: Invariant
    description: str = ""


class FuzzEngine:
    def __init__(
        self,
        system_factory: Callable[[], SystemUnderTest],
        invariants: list[InvariantSpec],
        actors: list[str] | None = None,
        arg_generators: dict[str, Callable[[random.Random], dict[str, Any]]] | None = None,
    ):
        self.system_factory = system_factory
        self.invariants = invariants
        self.actors = actors or ["attacker", "victim"]
        self.arg_generators = arg_generators or {}

    # -- single run --------------------------------------------------------
    def run_sequence(
        self, sequence: list[Op], stop_on_violation: bool = True
    ) -> tuple[list[InvariantViolation], Any]:
        system = self.system_factory()
        violations: list[InvariantViolation] = []
        prefix: list[dict[str, Any]] = []
        for op in sequence:
            prefix.append(op.to_dict())
            try:
                system.apply(op.op, op.actor, op.args)
            except Exception:  # noqa: BLE001 - rejected ops are expected inputs
                pass
            state = system.state()
            for inv in self.invariants:
                try:
                    ok = inv.predicate(state)
                except Exception as exc:  # noqa: BLE001 - a broken predicate is a harness bug
                    violations.append(
                        InvariantViolation(
                            invariant=inv.name,
                            seed=-1,
                            sequence=list(prefix),
                            message=f"invariant predicate raised: {type(exc).__name__}: {exc}",
                        )
                    )
                    continue
                if not ok:
                    violations.append(
                        InvariantViolation(
                            invariant=inv.name,
                            seed=-1,
                            sequence=list(prefix),
                            message=f"invariant {inv.name!r} violated after {op.op} by {op.actor}",
                        )
                    )
                    if stop_on_violation:
                        return violations, state
        return violations, system.state()

    # -- fuzzing -----------------------------------------------------------
    def _random_op(self, rng: random.Random) -> Op:
        ops = self.system_factory().operations()
        op = rng.choice(ops)
        gen = self.arg_generators.get(op)
        args = gen(rng) if gen else {}
        actor = rng.choice(self.actors)
        return Op(op=op, actor=actor, args=args)

    def fuzz(
        self,
        runs: int = 400,
        steps: int = 30,
        seed: int = 0,
        max_counterexamples: int = 5,
    ) -> dict[str, Any]:
        """Run ``runs`` random sequences; return violations plus saved seeds/sequences."""
        found: list[InvariantViolation] = []
        for i in range(runs):
            run_seed = seed + i
            rng = random.Random(run_seed)
            sequence = [self._random_op(rng) for _ in range(steps)]
            violations, _ = self.run_sequence(sequence)
            if violations:
                for v in violations:
                    v.seed = run_seed
                found.append(violations[0])
                if len(found) >= max_counterexamples:
                    break
        return {
            "runs": runs,
            "steps": steps,
            "seed": seed,
            "violations_found": len(found),
            "counterexamples": [v.to_dict() for v in found],
        }

    # -- minimisation ------------------------------------------------------
    def minimize(self, sequence: list[Op], invariant_name: str) -> list[Op]:
        """Delta-debug the failing sequence to a minimal reproducing op list.

        Greedy chunk removal, then single-op removal, keeping any subsequence that
        still violates the named invariant.
        """
        def still_fails(seq: list[Op]) -> bool:
            violations, _ = self.run_sequence(seq)
            return any(v.invariant == invariant_name for v in violations)

        if not still_fails(sequence):
            return sequence

        current = list(sequence)
        chunk = max(1, len(current) // 2)
        while chunk >= 1:
            i = 0
            while i < len(current):
                candidate = current[:i] + current[i + chunk:]
                if candidate and still_fails(candidate):
                    current = candidate
                else:
                    i += chunk
            chunk //= 2
        return current

    # -- reproduce ---------------------------------------------------------
    def reproduce(self, sequence: list[Op], invariant_name: str) -> dict[str, Any]:
        violations, state = self.run_sequence(sequence)
        hit = [v for v in violations if v.invariant == invariant_name]
        return {
            "reproduced": bool(hit),
            "reproducible": bool(hit),
            "violations": [v.to_dict() for v in violations],
            "final_state": state,
        }

    @staticmethod
    def describe_impact(state: Any) -> str:
        """Summarise the concrete loss implied by the final state, if measurable.

        Generic over any state exposing ``contrib`` and ``redeemable(actor)``; returns
        an empty string when the loss cannot be quantified from state alone.
        """
        contrib = getattr(state, "contrib", None)
        redeemable = getattr(state, "redeemable", None)
        if not isinstance(contrib, dict) or not callable(redeemable):
            return ""
        shortfalls = []
        for actor, put_in in contrib.items():
            if put_in <= 0:
                continue
            shortfall = put_in - redeemable(actor)
            if shortfall > 0:
                shortfalls.append((actor, put_in, redeemable(actor), shortfall))
        if not shortfalls:
            return ""
        parts = [
            f"{actor} contributed {put_in} but can redeem {got} (loss {loss})"
            for actor, put_in, got, loss in shortfalls
        ]
        return "; ".join(parts)

    # -- regression test emission -----------------------------------------
    def emit_regression_test(self, sequence: list[Op], invariant_name: str) -> str:
        body = ",\n".join(
            f"    {json.dumps(op.to_dict())}" for op in sequence
        )
        return (
            f"def test_regression_{invariant_name.replace('-', '_')}(harness):\n"
            f'    """Regression: {invariant_name} must not be violated by this sequence."""\n'
            f"    sequence = [\n{body}\n    ]\n"
            f"    harness.run_and_assert_holds(sequence, {invariant_name!r})\n"
        )

    # -- full pipeline -----------------------------------------------------
    def hunt(
        self,
        runs: int = 400,
        steps: int = 30,
        seed: int = 0,
        reachability: Callable[[list[Op], str], str] | None = None,
    ) -> dict[str, Any]:
        """Fuzz, then minimise + reproduce + classify every counterexample."""
        result = self.fuzz(runs=runs, steps=steps, seed=seed)
        enriched: list[dict[str, Any]] = []
        for ce in result["counterexamples"]:
            seq = [Op.from_dict(d) for d in ce["sequence"]]
            inv = ce["invariant"]
            minimized = self.minimize(seq, inv)
            repro = self.reproduce(minimized, inv)
            reach = reachability(minimized, inv) if reachability else "unknown"
            enriched.append(
                {
                    **ce,
                    "minimized_sequence": [op.to_dict() for op in minimized],
                    "minimized_length": len(minimized),
                    "reproduced": repro["reproduced"],
                    "reproducible": repro["reproducible"],
                    "impact": self.describe_impact(repro["final_state"]),
                    "reachable": reach,
                    "regression_test": self.emit_regression_test(minimized, inv),
                }
            )
        result["counterexamples"] = enriched
        return result
