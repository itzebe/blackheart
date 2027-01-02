"""The deliberation: choose the next engine from the evidence, not from a script.

``drive`` runs a fixed sequence; ``hunt`` runs a fixed pipeline. This runs a
*decision*: it observes what the engine knows, scores every option it can
actually execute, runs the one with the highest expected value, records what that
was worth, and re-plans with the answer. It stops on a positive outcome, on the
budget, or when no option can act -- and a stop is never a clean result.

Three rules keep the decision honest:

* **A decision is priced, and the price is printed.** ``posterior x stake - cost``
  with the posterior's sample size beside it; nothing here reads a score that a
  human did not derive from a run.
* **An engine that cannot act is refused with its reason**, never invoked "just
  in case". A refusal leaves the engine's call log empty, which the tests assert.
* **The verdict is the engine's word.** ``CERTIFIED`` is a counterexample;
  ``PLANNED`` is a candidate; ``LEAD`` is a divergence or a relation a human still
  has to price. None of them is a finding, and the brain never upgrades one.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional

from ..pursuit import residual_for_status
from ..toolchain.enforce import RecordSource
from .belief import Belief, BeliefUnavailable
from .ledger import Outcome, OutcomeLedger
from .options import OPTIONS, Context, Option, prior_provenance

#: The only words this module returns. None of them is a clean target.
STATUSES = ("WITNESS", "CANDIDATE", "LEAD", "NO_WITNESS", "BUDGET",
            "EXHAUSTED", "BLOCKED")

#: What a positive outcome still needs, as the residual vocabulary's own words.
_RESIDUAL_WORD = {
    "WITNESS": "VERIFIED",       # a model witness needs a deployment binding
    "CANDIDATE": "UNVERIFIED",   # a plan needs certification
    "LEAD": "UNVERIFIED",        # a divergence needs pricing and a control
    "NO_WITNESS": "NO_VIOLATION",
    "BUDGET": "INCOMPLETE",
    "EXHAUSTED": "BLOCKED",
    "BLOCKED": "BLOCKED",
}


@dataclass(frozen=True)
class Decision:
    option: str
    ev: float
    posterior: float
    n: int
    cost: float
    reason: str
    #: The exposure weight the price used, so ``posterior * stake - cost`` can be
    #: re-derived from the record instead of trusted.
    stake: float = 1.0

    def to_dict(self) -> dict:
        return {"option": self.option, "ev": round(self.ev, 2),
                "posterior": round(self.posterior, 2), "n": self.n,
                "cost": self.cost, "stake": round(self.stake, 2),
                "reason": self.reason}


@dataclass
class BrainResult:
    source: str
    belief: dict = field(default_factory=dict)
    decisions: list[Decision] = field(default_factory=list)
    outcomes: list[dict] = field(default_factory=list)
    status: str = ""
    witness: dict = field(default_factory=dict)
    witness_option: str = ""
    #: The value engine's measured ledger for the witness, as the engine reported
    #: it. A ranking weight never substitutes for it, and it is never a decision:
    #: eligibility belongs to ``bounty gate``.
    impact: dict = field(default_factory=dict)
    residual: dict = field(default_factory=dict)
    next_action: dict = field(default_factory=dict)
    trace: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "source": self.source, "status": self.status, "belief": self.belief,
            "decisions": [d.to_dict() for d in self.decisions],
            "outcomes": self.outcomes, "witness": self.witness,
            "witness_option": self.witness_option, "impact": self.impact,
            "residual": self.residual,
            "next_action": self.next_action, "trace": self.trace,
        }

    def render(self) -> str:
        lines = [f"brain: {self.source}", f"status: {self.status}"]
        if self.belief:
            lines.append(
                f"belief: {self.belief.get('language', '')} "
                f"{self.belief.get('operations', 0)} op(s), "
                f"{len(self.belief.get('invariants', []))} invariant(s), "
                f"model {'complete' if self.belief.get('complete') else 'INCOMPLETE'}")
        if self.decisions:
            lines.append("decisions:")
            for d in self.decisions:
                lines.append(f"  {d.option:<12} {d.reason}")
        if self.outcomes:
            lines.append("outcomes:")
            for o in self.outcomes:
                lines.append(f"  {o['option']:<12} {o['verdict']:<14} {o['detail']}")
        if self.witness:
            text = str(self.witness)
            if len(text) > 300:
                text = text[:300] + " ..."
            # A LEAD carries the engine's evidence, but it is not a witness: that
            # word is reserved for a counterexample the engine certified.
            label = {"WITNESS": "witness", "LEAD": "lead"}.get(self.status,
                                                               "evidence")
            lines.append(f"{label} ({self.witness_option}): {text}")
        if self.impact:
            lines.append("impact: " + _impact_line(self.impact))
        if self.next_action:
            lines.append(f"next: {self.next_action.get('command', '')}")
            lines.append(f"      {self.next_action.get('reason', '')}")
            if self.next_action.get("then"):
                lines.append(f"then: {self.next_action['then']}")
        if self.residual:
            lines.append(f"residual: {self.residual.get('kind', '')} "
                         f"-- {self.residual.get('detail', '')}")
        return "\n".join(lines)


def _impact_line(impact: dict) -> str:
    """The engine's own numbers, in the operator's language.

    ``financial_impact_established is False`` is printed as such: a witness whose
    gain the value engine could not back is a lead about the model, and the line
    must not read like a payout.
    """
    def amount(key: str, sign: str = "") -> str:
        value = impact.get(key)
        if value is None:
            return "unknown"
        try:
            number = int(value)
        except (TypeError, ValueError):
            return str(value)
        return f"{sign if number else ''}{number:,}"

    line = (f"attacker {amount('attacker_profit')}, "
            f"victim {amount('victim_loss', '-')}, "
            f"protocol {amount('protocol_loss', '-')} "
            f"(the value engine's ledger)")
    if impact.get("financial_impact_established") is False:
        line += "; NO financial impact established (unbacked value is not a gain)"
    if impact.get("unbacked_liability"):
        line += "; an unpayable claim was written off (unbacked liability)"
    return line


def _next_action(status: str, source: str, option: str,
                 depth: int) -> dict:
    if status == "WITNESS":
        return {"command": f"blackheart pipeline --source {source} --poc",
                "reason": "a model witness is a lead until a Foundry test runs it",
                "then": ("blackheart bounty gate --record <candidate.json> "
                         "(an independent reviewer and the program's own policy "
                         "decide eligibility -- the brain never does)")}
    if status == "CANDIDATE":
        return {"command": f"blackheart assure certify --source {source} "
                           f"--depth {depth + 1}",
                "reason": "a plan is a candidate; certify the path before believing it"}
    if status == "LEAD":
        if option == "relations":
            return {"command": f"blackheart relations --source {source} --execute",
                    "reason": "lift the broken relation to the real source, then "
                              "price it; a relation is a lead until it runs there"}
        return {"command": f"blackheart value analyse --source {source}",
                "reason": "price the lead and prove a matched loss before it is a finding"}
    return {"command": f"blackheart brain think --source {source} "
                       f"--depth {depth + 1} --budget 5",
            "reason": "widen the bound; a miss inside the bound is not a proof"}


def think(source: str, *, contract: str = "", budget: int = 5, depth: int = 3,
          max_sequences: int = 200_000, attempts_cap: int = 20_000,
          ledger: Optional[OutcomeLedger] = None,
          allow: tuple[str, ...] = (),
          compatibility: "RecordSource" = None) -> BrainResult:
    """Observe, decide, act, learn -- until a positive outcome or the budget.

    ``compatibility`` is the engine boundary's own record (a path, a dict, or a
    ``CompatibilityRecord``). The brain is a composition layer, so it does not get
    an exemption: without a record -- and without an authority installed by the
    caller -- every engine it would run refuses, and the refusal is reported as
    the block it is, with the remedy.
    """
    result = BrainResult(source=source)
    led = ledger or OutcomeLedger()
    if _is_live_url(source):
        # A live product has no source model to believe. The brain does not
        # pretend otherwise: it hands the target to the cross-user instrument,
        # which is the one that can measure a product's accounts.
        result.status = "BLOCKED"
        result.trace.append("a live HTTP product has no source model; the "
                            "cross-user instrument measures it instead")
        result.residual = residual_for_status("BLOCKED").to_dict()
        result.next_action = {
            "command": "blackheart aihunt --classes",
            "reason": ("the payable AI classes are cross-user, so a live product is "
                       "measured by aihunt: two accounts, a plan, and the class the "
                       "plan can express"),
            "then": ("blackheart aihunt --plan plan.json --sessions sessions.json "
                     "--authorization record.json --candidate cand.json --policy "
                     "ai-vrp.json"),
        }
        return result
    try:
        from ..ingest.source_model import derive_model_target

        derived = derive_model_target(source, contract=contract)
        belief = Belief.observe(source, contract=contract, derived=derived)
    except BeliefUnavailable as exc:
        result.trace.append(f"BeliefUnavailable: {exc}")
        result.residual = residual_for_status("BLOCKED").to_dict()
        result.next_action = {"command": "blackheart model-gaps --source "
                                         f"{source}",
                              "reason": f"no model was derived: {exc}"}
        return result

    result.belief = belief.to_dict()
    if not belief.invariants:
        result.status = "EXHAUSTED"
        result.trace.append("the model derived no invariant, so no engine can "
                            "falsify one")
        result.residual = residual_for_status("BLOCKED").to_dict()
        result.next_action = {"command": f"blackheart brain invent --source {source}",
                              "reason": "no invariant expresses this surface; "
                                        "propose one"}
        return result

    target = derived.target
    component = str(getattr(target, "name", "") or
                    (belief.contracts[0] if belief.contracts else ""))
    ctx = Context(target=target, belief=belief, depth=depth,
                  max_sequences=max_sequences, attempts_cap=attempts_cap)
    from ..toolchain.enforce import (
        CompatibilityError, ExecutionTarget, execution_authority, guarded,
    )

    if compatibility is None and execution_authority() is None:
        result.status = "BLOCKED"
        result.trace.append("no compatibility record and no installed authority: "
                            "the engines refuse, so the brain does too")
        result.residual = residual_for_status("BLOCKED").to_dict()
        result.next_action = {
            "command": "blackheart brain think --compatibility record.json "
                       f"--source {source}",
            "reason": "identify the stack and verify a tool for it before any "
                      "engine runs (docs/SECURITY_TOOL_COMPATIBILITY.md)"}
        return result

    if compatibility is None:
        # An authority is already installed by the entry point (the suite's
        # fixture command, an outer pipeline). The engines it wraps enforce it on
        # every call, so the brain inherits it rather than re-deriving a record.
        _deliberate(ctx, belief, result, led,
                    pool_keys=set(allow) if allow else None,
                    budget=budget, stake=belief.exposure)
    else:
        identity = ExecutionTarget(name=component,
                                   repository=f"local:{_resolve(source)}",
                                   commit=belief.signature)
        try:
            with guarded(compatibility, identity, "brain", grants=(component,)):
                _deliberate(ctx, belief, result, led,
                            pool_keys=set(allow) if allow else None,
                            budget=budget, stake=belief.exposure)
        except CompatibilityError as exc:
            _blocked_by_gate(result, str(exc))
            return result
    result.trace.append(prior_provenance())
    result.residual = residual_for_status(
        _RESIDUAL_WORD.get(result.status, "UNVERIFIED"),
        notes=[o["detail"] for o in result.outcomes][:3]).to_dict()
    result.next_action = _next_action(result.status, source,
                                      result.witness_option, depth)
    return result


def _deliberate(ctx: Context, belief: Belief, result: BrainResult,
                led: OutcomeLedger, *, pool_keys: Optional[set[str]],
                budget: int, stake: float) -> None:
    pool = [o for o in OPTIONS if not pool_keys or o.key in pool_keys]
    # A target's exposure is a ranking weight, not a claim: it is read from the
    # value-bearing invariants the model derived and the asset families its reset
    # state holds (``Belief.exposure``), and it is printed beside every price.
    used: set[str] = set()

    while len(ctx.calls) < budget:
        scored: list[tuple[float, float, int, Option]] = []
        for option in pool:
            if option.key in used:
                continue
            refusal = option.needs(belief)
            if refusal:
                used.add(option.key)
                result.decisions.append(Decision(
                    option.key, 0.0, 0.0, 0, option.cost, f"refused: {refusal}",
                    stake))
                continue
            posterior, n = led.posterior(belief.signature, option.key, option.prior)
            ev = posterior * stake - option.cost
            scored.append((ev, posterior, n, option))
        if not scored:
            break
        ev, posterior, n, best = max(
            scored, key=lambda t: (t[0], -t[3].cost, t[3].prior, t[3].key))
        result.decisions.append(Decision(
            best.key, ev, posterior, n, best.cost,
            f"expected value {ev:.2f} = {posterior:.2f} x {stake:.1f} stake "
            f"- {best.cost:.1f} cost (n={n})", stake))
        used.add(best.key)
        ctx.calls.append(best.key)
        started = time.monotonic()
        observation = best.run(ctx)
        elapsed = time.monotonic() - started
        result.outcomes.append({**observation.to_dict(),
                                "seconds": round(elapsed, 3)})
        led.record(Outcome(belief.signature, best.key, observation.found,
                           observation.verdict, elapsed, observation.detail))
        if observation.found:
            result.status = {"CERTIFIED": "WITNESS", "PLANNED": "CANDIDATE",
                             "LEAD": "LEAD"}.get(observation.verdict, "LEAD")
            result.witness = observation.witness
            result.witness_option = best.key
            result.impact = observation.impact
            break

    if not result.status:
        result.status = ("BUDGET" if len(ctx.calls) >= budget
                         and len(used) < len(pool) else "NO_WITNESS"
                         ) if ctx.calls else "EXHAUSTED"
    result.trace.append(f"{len(ctx.calls)} engine call(s): "
                        f"{', '.join(ctx.calls) or 'none'}")


def _blocked_by_gate(result: BrainResult, message: str) -> None:
    result.trace.append(f"compatibility gate BLOCKED: {message}")
    result.status = "BLOCKED"
    result.residual = residual_for_status("BLOCKED").to_dict()
    result.next_action = {
        "command": "blackheart compat detect --root <target>",
        "reason": "identify the stack and verify a tool for it before any "
                  "engine runs (docs/SECURITY_TOOL_COMPATIBILITY.md)"}


def _is_live_url(source: str) -> bool:
    """A URL is a live product, not a tree a source model can be derived from."""
    return source.strip().lower().startswith(("http://", "https://"))


def _resolve(source: str) -> str:
    from pathlib import Path

    return str(Path(source).expanduser().resolve())


__all__ = ["BrainResult", "Decision", "STATUSES", "think"]
