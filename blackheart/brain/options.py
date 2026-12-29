"""The engines the brain may choose between, and what each can actually do.

Every option is a thin, honest wrapper over a tested engine -- the brain adds no
search of its own. What it adds is *choice*: each option declares

* the attack classes it can falsify, so a class no option can express is visible;
* a feasibility rule read from the belief (an engine that cannot act is refused
  with its reason, never run "just in case");
* a declared cost and a prior, both printed beside every decision.

A verdict is the engine's own word, never upgraded here. ``CERTIFIED`` is the
certifier's counterexample; ``PLANNED`` is a candidate the planner found and
nothing has proved; ``LEAD`` is a relation or a metamorphic divergence that a
human still has to price.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .belief import Belief


@dataclass
class Context:
    """What a runner is handed: the model, the bounds, and its own call log."""

    target: Any
    belief: Belief
    depth: int = 3
    max_sequences: int = 200_000
    attempts_cap: int = 20_000
    #: Every option key that actually ran, in order. Tests assert on this to
    #: prove a refused or unaffordable engine was never invoked.
    calls: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Observation:
    option: str
    found: bool
    verdict: str
    detail: str = ""
    witness: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"option": self.option, "found": self.found,
                "verdict": self.verdict, "detail": self.detail,
                "witness": self.witness}


def _needs(target: int) -> Callable[[Belief], Optional[str]]:
    def check(belief: Belief) -> Optional[str]:
        if target == 1 and not belief.invariants:
            return "the model derived no invariant to break"
        if target >= 2 and belief.operations < 2:
            return (f"the model offers {belief.operations} operation(s); "
                    "a multi-step engine needs at least 2")
        return None
    return check


def _needs_value(belief: Belief) -> Optional[str]:
    if not belief.value_bearing:
        return "the model derives no value-bearing invariant (nothing to move)"
    if belief.operations < 2:
        return "the model offers fewer than 2 operations"
    return None


# --------------------------------------------------------------------------- #
# Runners. Each returns the engine's own verdict.
# --------------------------------------------------------------------------- #
def _run_certify(ctx: Context) -> Observation:
    from ..assurance.certify import CertifyConfig, certify

    cert = certify(ctx.target, CertifyConfig(
        max_depth=ctx.depth, max_sequences=ctx.max_sequences))
    if cert.violations:
        first = dict(cert.violations[0])
        return Observation("certify", True, "CERTIFIED",
                           f"{len(cert.violations)} counterexample(s) at depth "
                           f"{cert.max_depth}", first)
    if not cert.exhaustive:
        return Observation("certify", False, "INCOMPLETE",
                           f"truncated: {cert.truncated_reason or 'budget'}; "
                           f"covered to depth {cert.complete_to_depth}")
    if cert.unevaluable:
        return Observation("certify", False, "INCOMPLETE",
                           f"{len(cert.unevaluable)} invariant(s) could not be "
                           "evaluated, so the space was not certified")
    return Observation("certify", False, "NO_VIOLATION",
                       f"exhaustive to depth {cert.max_depth}, "
                       f"{cert.sequences_tested} sequences")


def _run_plan(ctx: Context) -> Observation:
    from ..discovery.planner import plan_to_violation

    plan = plan_to_violation(ctx.target, max_depth=ctx.depth + 2,
                             attempts_cap=ctx.attempts_cap)
    if not plan.found:
        return Observation("plan", False, "NO_PLAN",
                           plan.reason or "no path found within the bound")
    steps = [s.to_dict() for s in plan.steps]
    return Observation("plan", True, "PLANNED",
                       f"{len(plan.steps)} step candidate for {plan.invariant}",
                       {"invariant": plan.invariant, "steps": steps,
                        "assumptions": list(plan.assumptions)})


def _run_relations(ctx: Context) -> Observation:
    from ..relations.discover import discover

    report = discover(ctx.target, max_depth=min(ctx.depth, 3))
    if report.candidates:
        first = report.candidates[0].to_dict()
        return Observation("relations", True, "LEAD",
                           f"{len(report.candidates)} relation(s) broken "
                           f"beyond the declared invariants", first)
    status = "INCOMPLETE" if report.truncated else "NO_DIVERGENCE"
    return Observation("relations", False, status,
                       report.note or f"{len(report.verdicts)} relation(s) held")


def _run_metamorphic(ctx: Context) -> Observation:
    from ..metamorphic import run_metamorphic

    report = run_metamorphic(ctx.target)
    if report.leads:
        return Observation("metamorphic", True, "LEAD",
                           f"{len(report.leads)} relative divergence(s)",
                           report.leads[0].to_dict())
    return Observation("metamorphic", False, "NO_DIVERGENCE",
                       f"{report.plans_run} relation(s) run, none dominant")


def _run_flash(ctx: Context) -> Observation:
    from ..value.flash import PROFITABLE, flash_bundles

    report = flash_bundles(ctx.target, depth=max(ctx.depth, 3))
    if report.best is not None and report.status == PROFITABLE:
        return Observation("flash", True, "LEAD",
                           f"profitable bundle: {report.status}",
                           report.best.to_dict())
    return Observation("flash", False, report.status or "INFEASIBLE",
                       report.note or f"{report.scenarios} bundle(s) tried")


@dataclass(frozen=True)
class Option:
    key: str
    title: str
    classes: tuple[str, ...]
    cost: float
    prior: float
    needs: Callable[[Belief], Optional[str]]
    run: Callable[[Context], Observation]


OPTIONS: tuple[Option, ...] = (
    Option("certify", "bounded-exhaustive search over the declared alphabet",
           ("any modelled class",), 1.0, 0.55, _needs(1), _run_certify),
    Option("plan", "failure-directed planning to a gated violation",
           ("ordering", "gated lifecycle", "any modelled class"),
           1.5, 0.45, _needs(2), _run_plan),
    Option("relations", "state relations the invariants do not express",
           ("rounding", "monotonicity", "conservation", "liveness"),
           1.5, 0.30, _needs(2), _run_relations),
    Option("metamorphic", "relative divergence between two equal actions",
           ("rounding direction", "per-call payout", "first-mover bonus"),
           1.0, 0.25, _needs_value, _run_metamorphic),
    Option("flash", "an atomic capital-funded bundle that repays itself",
           ("oracle manipulation", "unbacked debt", "asset theft"),
           1.5, 0.25, _needs_value, _run_flash),
)


def by_key(key: str) -> Option:
    for option in OPTIONS:
        if option.key == key:
            return option
    raise KeyError(f"no brain option {key!r}; known: "
                   f"{', '.join(o.key for o in OPTIONS)}")


__all__ = ["Context", "Observation", "Option", "OPTIONS", "by_key"]
