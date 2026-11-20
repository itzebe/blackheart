"""Differential behaviour analysis: a difference is not a vulnerability.

Running a target under a mutated environment produces a *behaviour*. That
behaviour differs from the clean run in some way -- storage changed, a balance
moved, an external call fired, an event was emitted, a revert happened or did
not. The naive reading is "different means broken". That reading is wrong, and it
is how an assumption-breaking engine turns into a false-positive machine: a
fee-on-transfer token *should* change the credited amount; that is the token
working.

This module makes the difference explicit and then *judges* it against a stated
security property:

    Observation  -- a structured capture of one run (snapshot, effects, reverts)
    diff()       -- the structured difference between two observations
    classify()   -- is that difference a security-property violation, benign, or
                    unresolved?

The classification is deliberately conservative:

  * **VIOLATES_PROPERTY** only when the difference breaks a *declared* invariant
    that the clean run held. A property nothing declared is not "violated".
  * **BENIGN** when the difference is an expected consequence of the mutation and
    the invariant still holds (e.g. fee-on-transfer reduces the credit and the
    accounting stays consistent with what arrived).
  * **UNRESOLVED** otherwise -- the honest middle. It is neither a finding nor a
    clean bill of health, and it is reported as such.

Nothing here promotes a difference to a vulnerability. It produces the structured
evidence an independent verifier needs, and it never fills a gap with a guess.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from ..models import AttackStep

# --------------------------------------------------------------------------- #
# Observation
# --------------------------------------------------------------------------- #

@dataclass
class Observation:
    """One structured capture of a target run."""

    label: str
    final_snapshot: dict = field(default_factory=dict)
    per_step_snapshots: list[dict] = field(default_factory=list)
    violated: list[str] = field(default_factory=list)
    reverted_steps: list[int] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    executed_steps: int = 0

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "final_snapshot": dict(self.final_snapshot),
            "violated": list(self.violated),
            "reverted_steps": list(self.reverted_steps),
            "errors": list(self.errors),
            "executed_steps": self.executed_steps,
        }


def observe(target: Any, sequence: list[AttackStep], *, label: str = "run") -> Observation:
    """Run ``sequence`` on a fresh state and capture the structured behaviour.

    A step that raises is recorded as a revert, not a crash: a reverted step is
    *behaviour* (often the interesting kind) and must be visible to the diff.
    """
    obs = Observation(label=label)
    try:
        state = target.reset()
    except Exception as exc:  # noqa: BLE001 -- a target that cannot reset is an error
        obs.errors.append(f"reset failed: {type(exc).__name__}: {exc}")
        return obs
    invs = target.invariants()
    for i, step in enumerate(sequence):
        try:
            target.step(state, step.action, step.actor, dict(step.params))
        except Exception as exc:  # noqa: BLE001 -- a revert is behaviour
            obs.reverted_steps.append(i)
            obs.errors.append(f"step {i} ({step.action}) reverted: {type(exc).__name__}: {exc}")
            continue
        obs.executed_steps += 1
        try:
            snap = target.snapshot(state)
            if isinstance(snap, dict):
                obs.per_step_snapshots.append(snap)
        except Exception:  # noqa: BLE001 -- a snapshot failure is not a verdict
            pass
    try:
        final = target.snapshot(state)
        obs.final_snapshot = final if isinstance(final, dict) else {}
    except Exception:  # noqa: BLE001
        obs.final_snapshot = {}
    try:
        obs.violated = sorted({inv.inv_id for inv in invs if not inv.holds(state)})
    except Exception:  # noqa: BLE001
        obs.errors.append("invariant evaluation failed")
    return obs


# --------------------------------------------------------------------------- #
# Diff
# --------------------------------------------------------------------------- #

@dataclass
class Difference:
    """One structured difference between two observations."""

    field: str
    clean: Any
    mutated: Any
    kind: str          # "value" | "presence" | "violation" | "revert"

    def to_dict(self) -> dict:
        return {"field": self.field, "clean": self.clean,
                "mutated": self.mutated, "kind": self.kind}


def _flatten(snap: dict, prefix: str = "") -> dict[str, Any]:
    """Flatten nested snapshot dicts to dotted keys so a nested change is visible."""
    out: dict[str, Any] = {}
    for k, v in (snap or {}).items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten(v, key))
        else:
            out[key] = v
    return out


def diff(clean: Observation, mutated: Observation) -> list[Difference]:
    """The structured difference between a clean run and a mutated run."""
    diffs: list[Difference] = []
    cf, mf = _flatten(clean.final_snapshot), _flatten(mutated.final_snapshot)
    for key in sorted(set(cf) | set(mf)):
        if key not in cf:
            diffs.append(Difference(key, None, mf[key], "presence"))
        elif key not in mf:
            diffs.append(Difference(key, cf[key], None, "presence"))
        elif cf[key] != mf[key]:
            diffs.append(Difference(key, cf[key], mf[key], "value"))

    new_violations = sorted(set(mutated.violated) - set(clean.violated))
    for inv in new_violations:
        diffs.append(Difference(f"invariant:{inv}", False, True, "violation"))

    if clean.reverted_steps != mutated.reverted_steps:
        diffs.append(Difference("reverted_steps", list(clean.reverted_steps),
                                list(mutated.reverted_steps), "revert"))
    return diffs


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #

class Verdict(str, Enum):
    VIOLATES_PROPERTY = "violates-property"
    BENIGN = "benign"
    UNRESOLVED = "unresolved"
    NO_DIFFERENCE = "no-difference"


@dataclass
class Analysis:
    """The judged difference, with the property it was judged against."""

    invariant_id: str
    verdict: Verdict
    differences: list[Difference] = field(default_factory=list)
    property_statement: str = ""
    rationale: str = ""
    held_clean: Optional[bool] = None
    held_mutated: Optional[bool] = None

    def to_dict(self) -> dict:
        return {
            "invariant_id": self.invariant_id,
            "verdict": self.verdict.value,
            "property_statement": self.property_statement,
            "rationale": self.rationale,
            "held_clean": self.held_clean,
            "held_mutated": self.held_mutated,
            "differences": [d.to_dict() for d in self.differences],
        }


def classify(clean: Observation, mutated: Observation, *,
             invariant_id: str = "", property_statement: str = "") -> Analysis:
    """Judge a difference against a stated security property.

    The rule is narrow on purpose:

      * no difference at all                        -> NO_DIFFERENCE
      * the property held clean and breaks mutated  -> VIOLATES_PROPERTY
      * the property held in both runs              -> BENIGN (the difference did
        not touch the security property; e.g. a token fee that the accounting
        correctly absorbed)
      * the property already broken clean           -> UNRESOLVED (the clean run was
        never a valid baseline, so the mutation proves nothing)
    """
    diffs = diff(clean, mutated)
    inv = invariant_id or (mutated.violated[0] if mutated.violated else "")
    clean_broke = bool(inv) and inv in clean.violated
    mut_broke = bool(inv) and inv in mutated.violated

    if not diffs:
        return Analysis(inv, Verdict.NO_DIFFERENCE, [], property_statement,
                        "the mutated run is byte-identical to the clean run on every "
                        "observed field", held_clean=not clean_broke,
                        held_mutated=not mut_broke)
    if clean_broke:
        return Analysis(inv, Verdict.UNRESOLVED, diffs, property_statement,
                        f"the clean run ALREADY violates '{inv}', so it is not a valid "
                        f"baseline and the mutation proves nothing", held_clean=False,
                        held_mutated=not mut_broke)
    if mut_broke:
        return Analysis(inv, Verdict.VIOLATES_PROPERTY, diffs, property_statement,
                        f"the property '{inv}' holds clean and breaks under the mutation: "
                        f"{len(diffs)} observed difference(s)", held_clean=True,
                        held_mutated=False)
    # The property held in both runs: the difference is real but not a violation.
    return Analysis(inv, Verdict.BENIGN, diffs, property_statement,
                    f"the property '{inv}' holds under the mutation; {len(diffs)} "
                    f"difference(s) are an expected consequence, not a violation",
                    held_clean=True, held_mutated=True)


def analyse_pair(clean_target: Any, mutated_target: Any, sequence: list[AttackStep], *,
                 invariant_id: str = "", property_statement: str = "") -> Analysis:
    """Observe both targets on the same sequence and classify the difference."""
    clean = observe(clean_target, sequence, label="clean")
    mutated = observe(mutated_target, sequence, label="mutated")
    return classify(clean, mutated, invariant_id=invariant_id,
                    property_statement=property_statement)
