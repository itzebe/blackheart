"""The engines the brain may choose between, and what each can actually do.

Every option is a thin, honest wrapper over a tested engine -- the brain adds no
search of its own. What it adds is *choice*: each option declares

* the attack classes it can falsify, so a class no option can express is visible;
* a feasibility rule read from the belief (an engine that cannot act is refused
  with its reason, never run "just in case");
* a declared cost and a prior, both printed beside every decision.

A verdict is the engine's own word, never upgraded here. ``CERTIFIED`` is the
certifier's (or the deep solver's replayed) counterexample; ``PLANNED`` is a
candidate the planner found and nothing has proved; ``LEAD`` is a relation, a
metamorphic divergence or a formulation that a human still has to price.

**Every falsifier is an option, and the instruments are named as instruments.**
The brain covers each engine that falsifies *a model* -- certify, plan, relations,
metamorphic, flash, formulate, bmc -- and refuses to pretend that the
meta-instruments (the bug factory, the apparatus registry, the class ledger) are
falsifiers. They are listed in :data:`NOT_OPTIONS` with the reason, so the
exclusion is a decision with an argument, not a silent gap.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .belief import Belief, family_of
from .priors import MEASURED, PROVENANCE, UNMEASURED


@dataclass
class Context:
    """What a runner is handed: the model, the bounds, and its own call log."""

    target: Any
    belief: Belief
    depth: int = 3
    max_sequences: int = 200_000
    attempts_cap: int = 20_000
    #: The deep solver is bounded in *seconds* as well as paths, because one
    #: option must not be able to spend the whole deliberation on its own.
    bmc_seconds: float = 60.0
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
    #: The engine's **own** priced ledger for the counterexample, when it produced
    #: one (the bounded certifier prices every witness with the universal value
    #: engine). Empty means the engine did not price it -- never that the impact is
    #: zero, and never a number the brain invented.
    impact: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"option": self.option, "found": self.found,
                "verdict": self.verdict, "detail": self.detail,
                "witness": self.witness, "impact": self.impact}


def _needs(target: int) -> Callable[[Belief], Optional[str]]:
    def check(belief: Belief) -> Optional[str]:
        if target == 1 and not belief.invariants:
            return "the model derived no invariant to break"
        if target >= 2 and belief.operations < 2:
            return (f"the model offers {belief.operations} operation(s); "
                    "a multi-step engine needs at least 2")
        return None
    return check


def _needs_bmc(belief: Belief) -> Optional[str]:
    from ..assurance.source_bmc import FAMILIES as BRIDGED

    if any(f in BRIDGED for f in map(family_of, belief.invariants)):
        return None
    return ("no invariant in a family the deep solver can express ("
            f"{', '.join(BRIDGED)}); it never guesses a relation")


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
        breached = str(first.get("invariant_id", ""))
        priced = next((dict(e) for e in cert.economic
                       if str(e.get("invariant_id", "")) == breached),
                      dict(cert.economic[0]) if cert.economic else {})
        return Observation("certify", True, "CERTIFIED",
                           f"{len(cert.violations)} counterexample(s) at depth "
                           f"{cert.max_depth}", first, priced)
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


def _run_formulate(ctx: Context) -> Observation:
    from ..formulate import formulate

    report = formulate(target=ctx.target, depth=ctx.depth,
                       budget=ctx.max_sequences)
    if report.found:
        first = report.found[0]
        engines = sorted({h.engine for h in report.found if h.engine})
        return Observation(
            "formulate", True, "LEAD",
            f"{len(report.found)} lever(s) falsified by "
            f"{', '.join(engines) or 'the model'}", first.to_dict())
    if report.untestable:
        return Observation(
            "formulate", False, "INCOMPLETE",
            f"{len(report.untestable)} untestable lead(s); a shape no model can "
            "run is a hand-off, not a negative")
    return Observation("formulate", False, "NO_DIVERGENCE",
                       f"{len(report.hypotheses)} hypothesis(es) held")


def _run_bmc(ctx: Context) -> Observation:
    from ..assurance.source_bmc import SAT, escalate

    result = escalate(ctx.target, depth=ctx.depth + 3,
                      max_paths=ctx.max_sequences,
                      time_budget=ctx.bmc_seconds)
    if result.verdict == SAT and result.witness:
        return Observation(
            "bmc", True, "CERTIFIED",
            f"replayed counterexample at depth {result.depth} "
            f"(solver {result.solver or 'declared'})", result.witness)
    return Observation("bmc", False, result.verdict or "UNKNOWN",
                       result.reason or "the symbolic search reached no decision")


@dataclass(frozen=True)
class Option:
    key: str
    title: str
    classes: tuple[str, ...]
    cost: float
    prior: float
    needs: Callable[[Belief], Optional[str]]
    run: Callable[[Context], Observation]


#: Engines that are deliberately **not** options, with the reason. An instrument
#: that measures the engine or the host is not a falsifier of the target, and a
#: lift needs a witness and a compiler before it can run at all. Keeping the list
#: here (and in ``docs/BRAIN.md``) means an exclusion is a decision, never a gap.
NOT_OPTIONS: dict[str, str] = {
    "lift": "`relations --execute` needs a broken relation and a compiler: it is "
            "the follow-up on a LEAD (the next action names it), not a bounded "
            "single engine call",
    "bugfactory": "creates bugs to measure the engine's own recall -- a "
                  "meta-instrument, not a falsifier of the target",
    "apparatus": "measures whether a technology family works on this host -- a "
                 "capability instrument",
    "scan": "rule flags over text carry no model, so nothing is falsified and "
            "nothing can be priced",
    "coverage": "the attack-class ledger declares which models exist; it does "
                "not run one",
    "taxonomy": "the same ledger, counted -- a meta-instrument",
    "aihunt": "needs two credentials, an operator plan and an authorization record; "
              "it is the instrument for the live AI classes, not a bounded model "
              "search -- the brain hands a live target to it instead of pricing it",
}


def _declared() -> tuple[Option, ...]:
    return (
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
        Option("formulate", "derived hypotheses over eight levers, each falsified",
               ("any modelled class", "authority", "ordering", "liveness"),
               2.0, 0.40, _needs(2), _run_formulate),
        Option("bmc", "deep SMT search over a bridged invariant, replayed",
               ("conservation", "authorization", "solvency", "arithmetic",
                "deep gated lifecycle"),
               2.0, 0.35, _needs_bmc, _run_bmc),
    )


def prior_for(key: str, declared: float) -> float:
    """The prior a decision uses: measured when the corpus has measured it."""
    return MEASURED.get(key, declared)


def prior_source(key: str) -> str:
    """Where this option's prior came from, in words a report can print."""
    if key in MEASURED:
        corpora = PROVENANCE.get("corpus", "the calibration corpus")
        legs = ("registry + source" if "source" in corpora else "registry")
        return (f"measured on runnable pair(s) of the {legs} corpus "
                f"({PROVENANCE.get('date', 'undated')})")
    if key in UNMEASURED:
        return f"declared -- unmeasured: {UNMEASURED[key]}"
    return "declared (the doctrine's own order)"


def prior_provenance() -> str:
    """One line a report can print: how many priors are measured, how many not."""
    measured = [o.key for o in _declared() if o.key in MEASURED]
    unmeasured = [o.key for o in _declared() if o.key in UNMEASURED]
    legs = ("registry + source" if "source" in PROVENANCE.get("corpus", "")
            else "registry")
    text = (f"priors: {len(measured)} measured on the {legs} corpus "
            f"({PROVENANCE.get('date', 'undated')})")
    if unmeasured:
        text += f", {len(unmeasured)} unmeasured ({', '.join(unmeasured)})"
    return text


OPTIONS: tuple[Option, ...] = tuple(
    Option(o.key, o.title, o.classes, o.cost, prior_for(o.key, o.prior),
           o.needs, o.run)
    for o in _declared()
)


def by_key(key: str) -> Option:
    for option in OPTIONS:
        if option.key == key:
            return option
    raise KeyError(f"no brain option {key!r}; known: "
                   f"{', '.join(o.key for o in OPTIONS)}")


__all__ = ["Context", "NOT_OPTIONS", "Observation", "Option", "OPTIONS",
           "by_key", "prior_for", "prior_provenance", "prior_source"]
