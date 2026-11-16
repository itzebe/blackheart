"""Adaptive, feedback-driven adversarial exploration (Mission 06, Phase B).

The Mission-06 diagnosis (``research/mission06/DIAGNOSIS.md``) found the guided
explorer's weakness is *not* its structural guidance -- it enumerates the right
operation orderings and actor substitutions -- but two things it never does:

  1. **Parameter-boundary variation.** Every step's parameters are fixed to a
     single default value (``_default_params`` picks ``max`` for value-like
     params). The classic boundary bugs (a 1-wei first deposit; a fee charged on
     the balance) need the *smallest* value, so the guided search can never reach
     them, while the random baseline occasionally does. That is the reproduced
     0.88 (guided) versus 0.94 (baseline) gap.

  2. **Execution feedback.** The candidate list is built once and iterated in a
     fixed order; nothing a sequence *reveals* changes what is tried next, and a
     prefix that makes progress is never extended.

This module closes both gaps without changing the existing engines. It reuses the
same ``Violation`` type, the same ``run_sequence``/``minimize`` minimiser, the
same ``_reachable_by_attacker`` reachability rule and the same independent
verifier. It is a *controller* around the existing machinery:

  * it deepens **iteratively** -- every candidate of length 1, then 2, ... over the
    target's operations x actors x boundary parameters -- so a shallow exploit is
    never starved by a longer, higher-ranked one;
  * it scores every pending candidate by how much *new* behaviour it would
    exercise (unreached actor/operation pairs, unreached operation adjacencies, a
    boundary value present), executes the best, folds the observed feedback back
    into the coverage set, and **re-ranks the pending list** -- so the order of
    what it tries next is a function of what it has already seen (a static
    ordering disguised as adaptive search would not do this).

Nothing here asserts a vulnerability: it returns sequences that broke a stated
invariant, for the independent verifier to judge.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any, Optional

from ..models import AttackStep
from .explore import (
    Violation,
    _Budget,
    _reachable_by_attacker,
    minimize,
)
from .model import SequenceTarget, violated

# --------------------------------------------------------------------------- #
# Parameter boundaries
# --------------------------------------------------------------------------- #

def _boundary_values(domain: list[Any]) -> list[Any]:
    """Boundary + canonical values for a parameter's declared domain.

    The declared min/max are always included; the canonical small values ``1`` and
    ``2`` are added because they are the boundary an off-by-one / rounding / fee
    bug lives on, and a declared domain may not list them.
    """
    numeric = [v for v in domain if isinstance(v, int) and not isinstance(v, bool)]
    if not numeric:
        return list(domain[:1]) if domain else [None]
    lo, hi = min(numeric), max(numeric)
    vals = [lo, hi]
    for c in (1, 2):
        if c not in vals:
            vals.append(c)
    return vals


def _assignments(op: Any, *, cap: int = 6) -> list[dict[str, Any]]:
    """A small, deterministic set of parameter assignments for one operation."""
    domain = getattr(op, "param_domain", {}) or {}
    if not domain:
        return [{}]
    keys = list(domain)
    value_lists = [_boundary_values(domain[k]) for k in keys]
    out: list[dict[str, Any]] = []
    for combo in itertools.product(*value_lists):
        out.append(dict(zip(keys, combo)))
        if len(out) >= cap:
            break
    return out or [{}]


def _key(seq: list[AttackStep]) -> tuple:
    return tuple((s.actor, s.action, tuple(sorted(s.params.items()))) for s in seq)


def _has_small(seq: list[AttackStep]) -> bool:
    return any(
        isinstance(v, int) and not isinstance(v, bool) and v <= 2
        for s in seq for v in s.params.values()
    )


# --------------------------------------------------------------------------- #
# Configuration + feedback records
# --------------------------------------------------------------------------- #

@dataclass
class AdaptiveConfig:
    """Budgets for the adaptive controller. Deterministic; no wall-clock use."""

    seed: int = 0
    max_steps: int = 4                 # cap on a single sequence's length
    max_sequences: int = 2000          # sequences executed before the budget ends
    minimize_budget: int = 400         # target re-runs allowed per minimisation
    max_failures_per_invariant: int = 3


@dataclass
class Feedback:
    """What one executed sequence revealed."""

    changed: bool = False              # did the final snapshot differ from reset?
    reverted: bool = False             # did any step raise (invalid transaction)?
    pairs: set = field(default_factory=set)        # (actor, operation) exercised
    adjacencies: set = field(default_factory=set)  # (op_i, op_{i+1}) transitions


@dataclass
class AdaptiveReport:
    target: str
    violations: list[Violation] = field(default_factory=list)
    sequences_tried: int = 0
    steps_evaluated: int = 0
    priority_divergences: int = 0      # selections that differed from the static order
    coverage_pairs: int = 0
    coverage_adjacencies: int = 0
    decisions: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "sequences_tried": self.sequences_tried,
            "steps_evaluated": self.steps_evaluated,
            "priority_divergences": self.priority_divergences,
            "coverage_pairs": self.coverage_pairs,
            "coverage_adjacencies": self.coverage_adjacencies,
            "violations": [v.to_dict() for v in self.violations],
            "decisions": list(self.decisions),
        }


# --------------------------------------------------------------------------- #
# The adaptive explorer
# --------------------------------------------------------------------------- #

class AdaptiveExplorer:
    """Feedback-driven sequence search over a target's operation space."""

    def __init__(self, target: SequenceTarget,
                 config: Optional[AdaptiveConfig] = None) -> None:
        self.target = target
        self.config = config or AdaptiveConfig()

    # -- scoring: a function of *current* coverage, so it changes as we learn -- #
    def _score(self, seq: list[AttackStep], cov_pairs: set, cov_adj: set) -> int:
        pairs = {(s.actor, s.action) for s in seq}
        new_pairs = len(pairs - cov_pairs)
        adj = {(seq[i].action, seq[i + 1].action) for i in range(len(seq) - 1)}
        new_adj = len(adj - cov_adj)
        actors = len({s.actor for s in seq})
        return 4 * new_pairs + 2 * new_adj + actors + (2 if _has_small(seq) else 0)

    def _execute(self, seq: list[AttackStep]) -> tuple[Any, list[str], Feedback]:
        state = self.target.reset()
        invs = self.target.invariants()
        before = self.target.snapshot(state)
        fb = Feedback()
        bad: set[str] = set()
        prev_op: Optional[str] = None
        for step in seq:
            try:
                self.target.step(state, step.action, step.actor, dict(step.params))
            except Exception:  # noqa: BLE001 -- an invalid step is feedback, not a crash
                fb.reverted = True
            fb.pairs.add((step.actor, step.action))
            if prev_op is not None:
                fb.adjacencies.add((prev_op, step.action))
            prev_op = step.action
            bad.update(violated(state, invs))
        fb.changed = self.target.snapshot(state) != before
        return state, sorted(bad), fb

    def _sequences_at_depth(self, depth: int) -> list[list[AttackStep]]:
        """All candidate sequences of exactly ``depth`` steps.

        Complete over the target's operations x actors x boundary parameters, so a
        shallow exploit is never missed. Ordered by a static, structure-based rank
        (cross-actor, ending on a sensitive operation, a boundary value present)
        so a budget-limited run reaches the high-value shapes first; the controller
        re-ranks this list against live coverage as it runs.
        """
        choices: list[tuple[str, str, dict]] = []
        for op in self.target.ops():
            for actor in (getattr(op, "actors", []) or []):
                for params in _assignments(op):
                    choices.append((op.name, actor, params))
        if not choices:
            return []
        seqs: list[list[AttackStep]] = []
        for combo in itertools.product(choices, repeat=depth):
            seq = [AttackStep(index=i, actor=a, action=n, params=dict(p))
                   for i, (n, a, p) in enumerate(combo)]
            seqs.append(seq)
        return seqs

    def _static_rank(self, seq: list[AttackStep]) -> tuple:
        """A fixed, coverage-independent preference: **higher is better**.

        Cross-actor sequences and ones carrying a boundary value are preferred, so
        a budget-limited run reaches the high-value shapes first. The sequence key
        makes the order total and deterministic.
        """
        actors = len({s.actor for s in seq})
        small = 1 if _has_small(seq) else 0
        return (actors, small, _key(seq))

    def explore(self, hypotheses: Optional[list] = None) -> AdaptiveReport:
        cfg = self.config
        report = AdaptiveReport(target=getattr(self.target, "name", "target"))

        tried: set[tuple] = set()
        seen_failures: set[tuple] = set()
        per_invariant: dict[str, int] = {}
        cov_pairs: set = set()
        cov_adj: set = set()

        def record(seq: list[AttackStep], bad: list[str], fb: Feedback) -> None:
            for inv_id in bad:
                if per_invariant.get(inv_id, 0) >= cfg.max_failures_per_invariant:
                    continue
                fkey = (inv_id, tuple((s.actor, s.action) for s in seq))
                if fkey in seen_failures:
                    continue
                seen_failures.add(fkey)
                budget = _Budget(cfg.minimize_budget)
                minimal = minimize(self.target, seq, inv_id, budget)
                _, min_bad, _ = self._execute(minimal)
                if inv_id not in min_bad:
                    continue
                per_invariant[inv_id] = per_invariant.get(inv_id, 0) + 1
                min_state, _, _ = self._execute(minimal)
                report.violations.append(Violation(
                    invariant_id=inv_id,
                    sequence=seq,
                    minimal_sequence=minimal,
                    seed=cfg.seed,
                    actor_roles=[s.actor for s in minimal],
                    observed=self.target.snapshot(min_state),
                    reproducible=True,
                    reachable_by_attacker=_reachable_by_attacker(minimal),
                    steps_evaluated=report.steps_evaluated,
                ))

        # Iterative deepening: complete at each depth (so the shallowest exploit is
        # always reachable), with the pending order re-ranked against live
        # coverage whenever execution reveals new behaviour (so feedback changes
        # what is tried next).
        for depth in range(1, cfg.max_steps + 1):
            if report.sequences_tried >= cfg.max_sequences:
                break
            pool = self._sequences_at_depth(depth)
            remaining = [s for s in pool if _key(s) not in tried]
            if not remaining:
                continue
            # The static order is fixed for the depth; a pointer over it tells us
            # what a non-adaptive search would pick next, cheaply. Best first.
            static_order = sorted(remaining, key=self._static_rank, reverse=True)
            remaining_keys = {_key(s) for s in remaining}
            sp = 0

            def static_next(_order=static_order, _keys=remaining_keys) -> tuple:
                nonlocal sp
                while sp < len(_order) and _key(_order[sp]) not in _keys:
                    sp += 1
                return _key(_order[sp]) if sp < len(_order) else ()

            remaining.sort(key=lambda s: (self._score(s, cov_pairs, cov_adj),
                                          self._static_rank(s)))
            dirty = False
            while remaining and report.sequences_tried < cfg.max_sequences:
                if dirty:
                    remaining.sort(key=lambda s: (self._score(s, cov_pairs, cov_adj),
                                                  self._static_rank(s)))
                    dirty = False
                # The static pick among what is still pending, versus the adaptive
                # pick. When they differ, coverage feedback changed the decision.
                static_key = static_next()
                seq = remaining.pop()
                key = _key(seq)
                remaining_keys.discard(key)
                if key in tried:
                    continue
                tried.add(key)

                if static_key != key:
                    report.priority_divergences += 1

                report.sequences_tried += 1
                report.steps_evaluated += len(seq)
                _state, bad, fb = self._execute(seq)
                new_pairs = fb.pairs - cov_pairs
                new_adj = fb.adjacencies - cov_adj
                cov_pairs |= fb.pairs
                cov_adj |= fb.adjacencies
                report.coverage_pairs = len(cov_pairs)
                report.coverage_adjacencies = len(cov_adj)
                report.decisions.append({
                    "depth": depth,
                    "seq": [s.to_dict() for s in seq],
                    "score": self._score(seq, cov_pairs, cov_adj),
                    "changed": fb.changed,
                    "reverted": fb.reverted,
                    "new_pairs": len(new_pairs),
                    "new_adjacencies": len(new_adj),
                })
                if new_pairs or new_adj:
                    dirty = True
                record(seq, bad, fb)

        return report


def discover_adaptive(target: SequenceTarget, *,
                      cfg: Optional[AdaptiveConfig] = None) -> AdaptiveReport:
    """Convenience entry point mirroring ``discovery.search.discover``."""
    return AdaptiveExplorer(target, cfg).explore()
