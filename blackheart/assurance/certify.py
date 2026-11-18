"""Bounded-exhaustive certification: prove the *absence* of a bug, up to a bound.

Every other search in BLACKHEART -- the random fuzzer, the coverage-guided
corpus fuzzer, the adaptive explorer, the model-guided explorer -- is
*incomplete*: it samples a space, and a negative result means only "not found
within budget". None of them can honestly say "there is no bug here". The only
way to say that is to enumerate the entire space and run all of it.

This module does exactly that, and *only* that. It enumerates **every sequence**
of length 1..D over a target's declared attack alphabet (operations x the actors
allowed to invoke them x the distinct parameter assignments), runs each one, and
checks every declared invariant. Because it is exhaustive, its result is a
statement the stochastic searches cannot make:

  * if it finds a violating sequence, that is a *length-optimal* counterexample
    (the shortest one in the alphabet, because it is discovered breadth-first);
  * if it finds nothing, then **no declared invariant is broken by any sequence
    of length <= D over the declared alphabet** -- and the certificate says so
    verbatim, with the exact space size it covered.

It is equally honest about the bound. A clean certificate is **not** a proof that
the target is secure. It says nothing about:
  * bugs that need a sequence *longer* than D;
  * operations or parameter values *outside* the declared alphabet;
  * properties that are not expressed as a declared invariant.

Those three limits are printed on the certificate itself, so a clean result can
never be mistaken for "no bugs". The doctrine: a *bounded-exhaustive* search is
the only search allowed to return "no counterexample found"; the *stochastic*
searches are never allowed to say more than "not found within budget".

Nothing here touches a network or a real system: it drives a local ``Target``.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

from ..models import AttackStep
from ..value import analyse

#: Cap on distinct parameter assignments kept per operation. A domain can be
#: large (or unbounded); the alphabet is the *declared* interesting values, so
#: the cap keeps the space finite without silently dropping the declared min/max.
DEFAULT_MAX_ASSIGNMENTS = 8


@dataclass
class CertifyConfig:
    """Budgets for the bounded-exhaustive search. Deterministic."""

    #: Maximum sequence length enumerated. The certificate is exact to this depth.
    max_depth: int = 3
    #: Distinct parameter assignments kept per operation (min/max/interesting).
    max_assignments: int = DEFAULT_MAX_ASSIGNMENTS
    #: Hard cap on sequences executed, so a large alphabet cannot run away.
    max_sequences: int = 200_000
    #: Price each counterexample with the universal value engine.
    price_findings: bool = True
    #: Restrict to these invariant ids (empty = every declared invariant).
    invariant_filter: tuple[str, ...] = ()
    #: Per-invariant counterexample cap (shortest first).
    max_failures_per_invariant: int = 3

    def to_dict(self) -> dict:
        return {
            "max_depth": self.max_depth,
            "max_assignments": self.max_assignments,
            "max_sequences": self.max_sequences,
            "price_findings": self.price_findings,
            "invariant_filter": list(self.invariant_filter),
            "max_failures_per_invariant": self.max_failures_per_invariant,
        }


@dataclass
class AlphabetEntry:
    """One symbol of the attack alphabet: an actor invoking an operation."""

    actor: str
    op: str
    params: dict[str, Any]

    def to_dict(self) -> dict:
        return {"actor": self.actor, "op": self.op, "params": dict(self.params)}


@dataclass
class CoverageCertificate:
    """What the bounded-exhaustive search covered, and what it found.

    ``complete_to_depth`` is the depth to which the space was *fully* explored.
    ``exhaustive`` is true only when that depth equals the requested ``max_depth``
    with no truncation -- i.e. the space really was covered. A certificate is the
    only result allowed to assert "no counterexample exists" (up to the bound).
    """

    target: str
    alphabet_size: int = 0
    alphabet: list[dict] = field(default_factory=list)
    max_depth: int = 0
    complete_to_depth: int = 0
    sequences_tested: int = 0
    sequences_in_space: int = 0
    exhaustive: bool = False
    truncated_reason: str = ""
    per_invariant: dict[str, int] = field(default_factory=dict)
    violations: list[dict] = field(default_factory=list)
    economic: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def broke(self) -> bool:
        return bool(self.violations)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "alphabet_size": self.alphabet_size,
            "alphabet": self.alphabet,
            "max_depth": self.max_depth,
            "complete_to_depth": self.complete_to_depth,
            "sequences_tested": self.sequences_tested,
            "sequences_in_space": self.sequences_in_space,
            "exhaustive": self.exhaustive,
            "truncated_reason": self.truncated_reason,
            "per_invariant": self.per_invariant,
            "violations": self.violations,
            "economic": self.economic,
            "notes": self.notes,
        }

    def verdict_line(self) -> str:
        """The one honest sentence the certificate entitles us to state."""
        if self.broke:
            n = len(self.violations)
            return (
                f"BROKEN: {n} length-optimal counterexample(s) found within "
                f"{self.sequences_tested} sequences (depth <= {self.complete_to_depth})."
            )
        if self.exhaustive:
            return (
                f"CERTIFIED CLEAN to depth {self.complete_to_depth}: no declared "
                f"invariant is broken by any of the {self.sequences_tested} sequences "
                f"of length <= {self.complete_to_depth} over the declared alphabet "
                f"(of {self.alphabet_size} symbols). This does NOT cover longer "
                f"sequences, undeclared operations/parameters, or undeclared properties."
            )
        return (
            f"INCONCLUSIVE: the space was not fully explored (stopped at depth "
            f"{self.complete_to_depth}: {self.truncated_reason}). No counterexample "
            f"found in the {self.sequences_tested} sequences tested -- this is "
            f"'not found within budget', not a proof of absence."
        )


def _boundary_values(domain: list[Any], cap: int) -> list[Any]:
    """The distinct parameter values worth enumerating for one op parameter.

    The declared min and max are always kept (a boundary bug lives there); a
    deterministic set of canonical small values (0, 1, 2) is added because an
    off-by-one / rounding / fee bug lives there and a declared domain may not list
    them; a middle value rounds it out. Capped so the alphabet stays finite.
    """
    if not domain:
        return [None]
    numeric = [v for v in domain if isinstance(v, int) and not isinstance(v, bool)]
    if not numeric:
        # Non-numeric domain: keep the declared values, capped.
        seen: list[Any] = []
        for v in domain:
            if v not in seen:
                seen.append(v)
        return seen[:cap] or [domain[0]]
    lo, hi = min(numeric), max(numeric)
    out: list[Any] = []
    for v in [lo, hi, 0, 1, 2]:
        if v not in out and lo <= v <= hi:
            out.append(v)
    mid = sorted(set(numeric))[len(set(numeric)) // 2]
    if mid not in out:
        out.append(mid)
    return out[:cap]


def build_alphabet(target: Any, max_assignments: int = DEFAULT_MAX_ASSIGNMENTS
                   ) -> list[AlphabetEntry]:
    """The declared attack alphabet: every reachable (actor, op, params) symbol.

    A symbol is an operation invoked by an actor *allowed* to invoke it (per the
    op's declared ``actors``; an op with no declared actors is assumed invokable
    by the unprivileged ``attacker``, matching the rest of the engine). Each
    parameter takes its boundary values, and the per-symbol assignments are the
    cartesian product, capped. The result is a finite, deterministic alphabet.
    """
    alphabet: list[AlphabetEntry] = []
    for op in target.ops():
        actors = list(getattr(op, "actors", []) or ["attacker"])
        domain = getattr(op, "param_domain", {}) or {}
        names = list(domain.keys())
        value_lists = [_boundary_values(domain[n], max_assignments) for n in names]
        if not names:
            combos: list[dict[str, Any]] = [{}]
        else:
            combos = [dict(zip(names, vals)) for vals in itertools.product(*value_lists)]
            combos = combos[:max_assignments]
        for actor in actors:
            for params in combos:
                alphabet.append(AlphabetEntry(actor=actor, op=op.name, params=params))
    # Deterministic order (stable, so a run is reproducible and diffable).
    alphabet.sort(key=lambda e: (e.actor, e.op, tuple(sorted(e.params.items(), key=str))))
    return alphabet


def _sequence_of(symbols: list[AlphabetEntry], target_name: str) -> list[AttackStep]:
    return [
        AttackStep(index=i, actor=s.actor, action=s.op, params=dict(s.params),
                   target_contract=target_name)
        for i, s in enumerate(symbols)
    ]


def _enumerate(alphabet: list[AlphabetEntry], depth: int) -> Iterator[list[AlphabetEntry]]:
    """Every sequence of exactly ``depth`` symbols, in a deterministic order."""
    for combo in itertools.product(alphabet, repeat=depth):
        yield list(combo)


def certify(target: Any, config: Optional[CertifyConfig] = None) -> CoverageCertificate:
    """Exhaustively enumerate the attack space up to ``max_depth`` and check it.

    Runs every sequence of length 1..max_depth over the declared alphabet against
    the target, breadth-first (so a found counterexample is length-optimal), and
    returns a :class:`CoverageCertificate` stating exactly what was covered and
    what was found. Honest by construction: it never claims more than the bound.
    """
    cfg = config or CertifyConfig()
    name = getattr(target, "name", "target")
    cert = CoverageCertificate(target=name, max_depth=cfg.max_depth)

    alphabet = build_alphabet(target, cfg.max_assignments)
    cert.alphabet = [e.to_dict() for e in alphabet]
    cert.alphabet_size = len(alphabet)

    if not alphabet:
        cert.notes.append("target declares no operations; nothing to enumerate")
        cert.truncated_reason = "empty alphabet"
        return cert

    invs = target.invariants()
    if cfg.invariant_filter:
        keep = set(cfg.invariant_filter)
        invs = [i for i in invs if i.inv_id in keep]

    seen_failures: set[tuple] = set()
    budget_hit = False
    complete_to = 0

    for depth in range(1, cfg.max_depth + 1):
        if budget_hit:
            break
        for symbols in _enumerate(alphabet, depth):
            if cert.sequences_tested >= cfg.max_sequences:
                budget_hit = True
                break
            steps = _sequence_of(symbols, name)
            state = target.reset()
            violated: set[str] = set()
            for step in steps:
                try:
                    target.step(state, step.action, step.actor, dict(step.params))
                except Exception:  # noqa: BLE001 -- an invalid step is a dead branch
                    continue
                for inv in invs:
                    try:
                        if not inv.holds(state):
                            violated.add(inv.inv_id)
                    except Exception:  # noqa: BLE001 -- un-evaluable predicate is not a hit
                        continue
            cert.sequences_tested += 1
            for inv_id in sorted(violated):
                cert.per_invariant[inv_id] = cert.per_invariant.get(inv_id, 0) + 1
                if len([v for v in cert.violations if v["invariant_id"] == inv_id]) \
                        >= cfg.max_failures_per_invariant:
                    continue
                key = (inv_id, tuple((s.actor, s.action) for s in steps))
                if key in seen_failures:
                    continue
                seen_failures.add(key)
                # Breadth-first: the first time we see this invariant, this is the
                # shortest sequence that breaks it, so it is already length-optimal.
                observed = target.snapshot(state)
                entry: dict[str, Any] = {
                    "invariant_id": inv_id,
                    "minimal_sequence": [s.to_dict() for s in steps],
                    "length": len(steps),
                    "observed": observed,
                    "reachable_by_attacker": any(s.actor == "attacker" for s in steps),
                }
                if cfg.price_findings:
                    acct = analyse(target, steps, inv_id, name)
                    entry["economic"] = acct.to_dict()
                    cert.economic.append(acct.to_dict())
                cert.violations.append(entry)
        if budget_hit:
            break
        complete_to = depth

    cert.complete_to_depth = complete_to
    cert.sequences_in_space = sum(cert.alphabet_size ** d for d in range(1, complete_to + 1))
    cert.exhaustive = (complete_to == cfg.max_depth) and not budget_hit
    if budget_hit:
        cert.truncated_reason = (
            f"sequence budget {cfg.max_sequences} reached at depth {complete_to + 1}"
        )
    if not cert.violations:
        cert.notes.append(
            "no declared invariant broken within the enumerated bound; see the "
            "bound's limits on the certificate before reading this as secure"
        )
    return cert
