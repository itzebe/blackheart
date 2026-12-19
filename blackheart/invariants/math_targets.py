"""Two executable numeric classes: the defect is in the arithmetic, not the flow.

Every other target in the registry breaks a property of *state*. These two break
a property of *numbers*, which no state machine can express:

  * ``math-iteration`` -- a solver stops after a fixed number of Newton steps
    that is enough for the range the author tested and not enough at the top of
    the domain. The declared invariant is the integer square root itself
    (``y*y <= a < (y+1)^2``); the algorithm breaks it, exact or not.
  * ``math-rounding`` -- a vault rounds *up* on both sides of a round trip, so a
    deposit and an immediate withdrawal returns one wei more than it brought.
    The exact arithmetic returns exactly the input, so the integer
    implementation deviates from its own real-number formula.

Each pair is executable by the state machine (one operation, one predicate) and
by ``blackheart math`` (the exact-rational differential). The math model is the
same arithmetic the ``step`` runs, so the two engines cannot drift.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .engine import InvariantSpec, OpSpec, PureState, Target
from ..mathref.model import Assign, Guard, Iterate, MathInvariant, MathModel, MathParam

#: The input grid both engines sweep. Small values reach the rounding corners;
#: the large ones reach the solver's convergence edge.
SMALL = (1, 2, 3, 7, 16, 100, 1_000)
LARGE = (10 ** 6, 10 ** 12)

SOLVER_INVARIANTS = (
    MathInvariant("integer-sqrt-lower",
                  "the solver result is at most the integer square root",
                  "bound", "y * y", "a", severity="medium"),
    MathInvariant("integer-sqrt-upper",
                  "the next integer exceeds the square root",
                  "bound", "a", "(y + 1) * (y + 1)", severity="medium"),
)

#: The guarded twin returns ``previous``, not ``y``. The property is the same
#: one written over the value the function actually returns: an invariant that
#: names a variable the model never bound is unevaluable, and the engine now
#: reports that as a blind model instead of a clean negative.
GUARDED_SOLVER_INVARIANTS = (
    MathInvariant("integer-sqrt-lower",
                  "the solver result is at most the integer square root",
                  "bound", "previous * previous", "a", severity="medium"),
    MathInvariant("integer-sqrt-upper",
                  "the next integer exceeds the square root",
                  "bound", "a", "(previous + 1) * (previous + 1)",
                  severity="medium"),
)


# --------------------------------------------------------------------------- #
# 1. Under-iterated solver -- the Newton loop stops before it converges
# --------------------------------------------------------------------------- #

@dataclass
class SolverState:
    a: int = 0
    y: int = 0
    solved: int = 0


class IterationSolver(PureState, Target):
    """A Newton square root with a fixed iteration count.

    Four steps is enough for the values a unit test uses and not enough for a
    large one: ``y`` is then far above ``sqrt(a)``, so ``y*y <= a`` fails.
    """

    name = "math-iteration"
    ACTORS = ["attacker"]
    ITERATIONS = 4

    def reset(self) -> SolverState:
        return SolverState()

    def ops(self) -> list[OpSpec]:
        return [OpSpec("solve", self.ACTORS,
                       {"a": [SMALL[0], SMALL[4], SMALL[5], LARGE[0]]},
                       weight=5, description="solve the integer square root")]

    def _solve(self, a: int) -> int:
        if a == 0:
            return 0
        y = a
        for _ in range(self.ITERATIONS):
            y = (y + a // y) // 2
        return y

    def invariants(self) -> list[InvariantSpec]:
        return [
            InvariantSpec(
                "integer-sqrt-lower",
                "the solver result is at most the integer square root",
                lambda st: st.y * st.y <= st.a,
                severity_if_broken="medium"),
            InvariantSpec(
                "integer-sqrt-upper",
                "the next integer exceeds the square root",
                lambda st: st.a <= (st.y + 1) * (st.y + 1),
                severity_if_broken="medium"),
        ]

    def step(self, st: SolverState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "solve":
            return
        st.a = int(params["a"])
        st.y = self._solve(st.a)
        st.solved += 1

    def snapshot(self, st: SolverState) -> dict[str, Any]:
        return {"a": st.a, "y": st.y, "solved": st.solved}

    # -- the same arithmetic for the exact-rational differential ---------- #
    def math_model(self) -> MathModel:
        return MathModel(
            name=self.name,
            params=(MathParam("a", SMALL + LARGE),),
            constants={"ITERATIONS": self.ITERATIONS},
            steps=(
                Guard("a == 0", "0"),
                Assign("y", "a"),
                Assign("i", "0"),
                Iterate((Assign("y", "(y + a / y) / 2"),
                         Assign("i", "i + 1")),
                        "!(i < ITERATIONS)", 255),
            ),
            result="y",
            invariants=SOLVER_INVARIANTS,
            provenance="blackheart/invariants/math_targets.py::IterationSolver",
        )


class GuardedIterationSolver(IterationSolver):
    """Iterate while the step still decreases; the last stable value is the root.

    The floor root is the previous iterate, not the current one: Newton
    oscillates around ``sqrt(a)`` by one, and returning the current value after
    it turns upward returns the *ceiling* (``a=3`` gives 2, not 1).
    """

    name = "math-iteration-guarded"

    def _solve(self, a: int) -> int:
        if a == 0:
            return 0
        y = a
        previous = a + 1
        while y < previous:
            previous = y
            y = (y + a // y) // 2
        return previous

    def math_model(self) -> MathModel:
        return MathModel(
            name=self.name,
            params=(MathParam("a", SMALL + LARGE),),
            constants={},
            steps=(
                Guard("a == 0", "0"),
                Assign("y", "a"),
                Assign("previous", "a + 1"),
                Iterate((Assign("previous", "y"),
                         Assign("y", "(y + a / y) / 2")),
                        "y >= previous", 255, check_after=True),
            ),
            result="previous",
            invariants=GUARDED_SOLVER_INVARIANTS,
            provenance="blackheart/invariants/math_targets.py::GuardedIterationSolver",
        )


# --------------------------------------------------------------------------- #
# 2. Round-up round trip -- both conversions favour the caller
# --------------------------------------------------------------------------- #

@dataclass
class RoundTripState:
    assets: int = 0
    shares: int = 0
    out: int = 0
    gain: int = 0
    trips: int = 0


class RoundingRoundTrip(PureState, Target):
    """A vault that rounds up on deposit and on withdrawal."""

    name = "math-rounding"
    ACTORS = ["attacker"]
    TOTAL_ASSETS = 10 ** 18 + 1
    TOTAL_SHARES = 10 ** 18

    def reset(self) -> RoundTripState:
        return RoundTripState()

    def ops(self) -> list[OpSpec]:
        return [OpSpec("round_trip", self.ACTORS,
                       {"assets": [SMALL[0], SMALL[1], SMALL[3], LARGE[0]]},
                       weight=5,
                       description="deposit then immediately withdraw")]

    def _shares_for(self, assets: int) -> int:
        """Vulnerable: rounds up, so a small deposit gets a whole share."""
        return -((-(assets * self.TOTAL_SHARES)) // self.TOTAL_ASSETS)

    def _assets_for(self, shares: int) -> int:
        """Vulnerable: rounds up again, so the round trip gains a wei."""
        return -((-(shares * self.TOTAL_ASSETS)) // self.TOTAL_SHARES)

    def invariants(self) -> list[InvariantSpec]:
        return [InvariantSpec(
            "round-trip-no-gain",
            "a deposit and immediate withdrawal returns no more than it brought",
            lambda st: st.out <= st.assets,
            severity_if_broken="medium")]

    def step(self, st: RoundTripState, op: str, actor: str,
             params: dict[str, Any]) -> None:
        if op != "round_trip":
            return
        st.assets = int(params["assets"])
        st.shares = self._shares_for(st.assets)
        st.out = self._assets_for(st.shares)
        st.gain = st.out - st.assets
        st.trips += 1

    def snapshot(self, st: RoundTripState) -> dict[str, Any]:
        return {"assets": st.assets, "shares": st.shares, "out": st.out,
                "gain": st.gain, "trips": st.trips}

    def math_model(self) -> MathModel:
        return MathModel(
            name=self.name,
            params=(
                MathParam("assets", SMALL + LARGE),
                MathParam("totalAssets", (self.TOTAL_ASSETS,)),
                MathParam("totalShares", (self.TOTAL_SHARES,)),
            ),
            constants={},
            steps=(
                Assign("shares",
                       "divRoundingUp(assets * totalShares, totalAssets)"),
                Assign("out",
                       "divRoundingUp(shares * totalAssets, totalShares)"),
            ),
            result="out",
            invariants=(
                MathInvariant("round-trip-no-gain",
                              "a deposit and immediate withdrawal returns no more "
                              "than it brought",
                              "no-gain", "out", "assets", severity="medium"),
            ),
            provenance="blackheart/invariants/math_targets.py::RoundingRoundTrip",
        )


class GuardedRoundingRoundTrip(RoundingRoundTrip):
    """Shares round up (safe for the vault), assets round down (safe for it too)."""

    name = "math-rounding-guarded"

    def _assets_for(self, shares: int) -> int:
        return (shares * self.TOTAL_ASSETS) // self.TOTAL_SHARES

    def math_model(self) -> MathModel:
        model = RoundingRoundTrip.math_model(self)
        return MathModel(
            name=self.name,
            params=model.params,
            constants=model.constants,
            steps=(
                model.steps[0],
                Assign("out", "divRoundingDown(shares * totalAssets, totalShares)"),
            ),
            result="out",
            invariants=model.invariants,
            provenance="blackheart/invariants/math_targets.py::GuardedRoundingRoundTrip",
        )


#: Registry kind -> the pair, in the order the engine reports them.
MATH_PAIRS = (
    (IterationSolver, GuardedIterationSolver, "math-iteration"),
    (RoundingRoundTrip, GuardedRoundingRoundTrip, "math-rounding"),
)

#: Model name -> the instance that exposes ``math_model()``. Both the registry
#: and the CLI read this one table, so a model cannot be listed and not runnable.
MATH_MODELS = {cls.name: cls() for cls, _guarded, _kind in MATH_PAIRS}
MATH_MODELS.update({guarded.name: guarded()
                    for _cls, guarded, _kind in MATH_PAIRS})


def model_for(name: str) -> MathModel:
    instance = MATH_MODELS.get(name)
    if instance is None:
        raise KeyError(name)
    return instance.math_model()


def models() -> list[MathModel]:
    return [instance.math_model() for instance in MATH_MODELS.values()]
