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

Two enumeration methods, chosen automatically and reported on the certificate:

  * **state-dedup** -- for a target that declares a self-contained state
    (``state_is_isolated``), the *state space* is explored breadth-first and a
    state already reached is never re-expanded, because the target's future
    depends only on its state. This is sound (a violation is a function of state)
    and it collapses the sequence explosion, so a deeper bound is affordable. If
    the reachable state space closes before the depth bound, the certificate is
    then complete for **every** sequence length, not merely the bound.
  * **sequences** -- for any other target (a real-runtime adapter with external
    effects), every sequence is enumerated in full. This is the reference
    semantics the state-dedup path is asserted equal to.

It is equally honest about the bound. A clean certificate is **not** a proof that
the target is secure. It says nothing about:
  * bugs that need a sequence *longer* than D (unless the state space closed);
  * operations or parameter values *outside* the declared alphabet;
  * properties that are not expressed as a declared invariant.

Those three limits are printed on the certificate itself, so a clean result can
never be mistaken for "no bugs". The doctrine: a *bounded-exhaustive* search is
the only search allowed to return "no counterexample found"; the *stochastic*
searches are never allowed to say more than "not found within budget".

Nothing here touches a network or a real system: it drives a local ``Target``.
"""

from __future__ import annotations

import copy
import dataclasses
import itertools
import os
import time
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional

from ..invariants.engine import attacker_reachable, partition
from ..models import AttackStep
from .checkpoint import CertifyCheckpoint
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
    #: Restrict the alphabet to these actors (empty = every actor). A
    #: one-transaction actor passes ``("attacker",)``: it can compose only its own
    #: operations, because another actor's top-level call is a separate
    #: transaction.
    actor_filter: tuple[str, ...] = ()
    #: The adversary ``reachable_by_attacker`` is computed against. The filter
    #: above restricts the alphabet; this names the actor the restriction is for,
    #: so a model whose unprivileged role is ``liquidator`` is labelled reachable.
    actor: str = "attacker"
    #: Per-invariant counterexample cap (shortest first).
    max_failures_per_invariant: int = 3
    #: Wall-clock cap in seconds (0 = none). A truncated search is reported with
    #: its reason, never as a clean certificate; the clock is checked every 256
    #: sequences so the bound is not a per-sequence syscall.
    time_budget: float = 0.0
    #: Cap on distinct states held by the state-dedup search (0 = none). The
    #: frontier keeps a deep copy of every new state, so a composition with a wide
    #: alphabet can exhaust the host's memory long before the sequence budget: the
    #: run then dies with no verdict at all, which is the one outcome a bound must
    #: never produce. Reaching it is a truncation with the reason named.
    max_states: int = 0
    #: When set, reuse a certificate whose fingerprint matches. Not a search
    #: budget, so it is deliberately absent from :meth:`to_dict`.
    cache_dir: str = ""
    #: When set, write a resumable checkpoint after every sequence and resume
    #: from it on the next run. Only the deterministic sequence path is
    #: checkpointed; the state-dedup path restarts.
    checkpoint_dir: str = ""

    def to_dict(self) -> dict:
        return {
            "max_depth": self.max_depth,
            "max_assignments": self.max_assignments,
            "max_sequences": self.max_sequences,
            "price_findings": self.price_findings,
            "invariant_filter": list(self.invariant_filter),
            "actor_filter": list(self.actor_filter),
            "actor": self.actor,
            "max_failures_per_invariant": self.max_failures_per_invariant,
            "time_budget": self.time_budget,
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
    #: ``"state-dedup"`` when the target declared isolated state and the *state*
    #: space was explored (``sequences_tested`` then counts step-executions, and
    #: ``states_reached`` the distinct states); ``"sequences"`` when every sequence
    #: was enumerated in full (``sequences_tested`` counts sequences).
    method: str = "sequences"
    states_reached: int = 0
    #: True when the reachable state space closed before the depth bound, so the
    #: result is complete for *every* sequence length, not merely the bound.
    complete_for_all_depths: bool = False
    per_invariant: dict[str, int] = field(default_factory=dict)
    #: Invariants whose predicate raised on a reached state. Non-empty voids the
    #: completeness claim: the space was enumerated, but some invariant could not
    #: be evaluated over it, so "no counterexample exists" was never established.
    unevaluable: list[str] = field(default_factory=list)
    violations: list[dict] = field(default_factory=list)
    #: Invariants the *initial* state violates. A zero-step "sequence" is not an
    #: attacker action, so it is recorded here and never as a counterexample:
    #: the model's initial state may not be the deployed state (a constructor
    #: allocation the model does not apply), and a deployment that starts broken
    #: is not the unprivileged attacker's finding.
    initial_violations: list[dict] = field(default_factory=list)
    economic: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: The source/model coverage ledger. ``complete=False`` means the alphabet
    #: itself is incomplete, so a clean search is not a clean target.
    model_coverage: dict = field(default_factory=dict)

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
            "method": self.method,
            "states_reached": self.states_reached,
            "complete_for_all_depths": self.complete_for_all_depths,
            "per_invariant": self.per_invariant,
            "unevaluable": list(self.unevaluable),
            "violations": self.violations,
            "initial_violations": self.initial_violations,
            "economic": self.economic,
            "notes": self.notes,
            "model_coverage": dict(self.model_coverage),
        }

    @classmethod
    def from_dict(cls, payload: dict) -> "CoverageCertificate":
        """Rebuild a certificate stored by :meth:`to_dict` (unknown keys ignored)."""
        names = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in payload.items() if k in names})

    def verdict_line(self) -> str:
        """The one honest sentence the certificate entitles us to state."""
        if self.broke:
            n = len(self.violations)
            return (
                f"BROKEN: {n} length-optimal counterexample(s) found within "
                f"{self.sequences_tested} sequences (depth <= {self.complete_to_depth})."
            )
        if self.initial_violations:
            names = ", ".join(v["invariant_id"] for v in self.initial_violations)
            return (
                f"INITIAL STATE: {len(self.initial_violations)} declared "
                f"invariant(s) are violated before any attacker step ({names}). "
                "A zero-step violation is not an attacker action, and the model's "
                "initial state may not be the deployed state. This is not a clean "
                "result."
            )
        if self.unevaluable:
            return (
                f"INCOMPLETE: the space was enumerated to depth "
                f"{self.complete_to_depth}, but {len(self.unevaluable)} declared "
                f"invariant(s) could not be evaluated on reached states "
                f"({', '.join(self.unevaluable)}). No completeness claim is made "
                f"for them -- this is 'could not tell', not 'clean'."
            )
        if self.model_coverage and not self.model_coverage.get("complete", True):
            gaps = self.model_coverage.get("gaps") or []
            first = gaps[0] if gaps else {}
            where = f"{first.get('path', '')}:{first.get('line', '')}"
            what = (first.get("statement") or first.get("callee_op")
                    or first.get("name") or "unknown")
            stopped = ("the search exhausted its bound"
                       if self.exhaustive else
                       "the search stopped without a counterexample")
            constructs = self.model_coverage.get("gap_summary") or []
            next_to_model = ""
            if constructs:
                next_to_model = " Next to model: " + ", ".join(
                    f"{row.get('gaps', 0)}x {row.get('construct', '')}"
                    for row in constructs[:3]) + "."
            return (
                f"INCOMPLETE MODEL COVERAGE: {stopped}, but "
                f"{len(gaps)} reachable item(s) are outside the model; first at "
                f"{where} ({first.get('kind', 'gap')}: {what}).{next_to_model} "
                f"A clean search is not a clean target -- model the gap before "
                f"trusting a negative."
            )
        if self.exhaustive:
            if self.complete_for_all_depths:
                return (
                    f"CERTIFIED CLEAN for ALL sequence lengths: no declared invariant "
                    f"is broken by any reachable sequence, over the declared alphabet "
                    f"of {self.alphabet_size} symbols (the reachable state space "
                    f"closed at {self.states_reached} distinct states). This does NOT "
                    f"cover undeclared operations/parameters or undeclared properties."
                )
            return (
                f"CERTIFIED CLEAN to depth {self.complete_to_depth}: no declared "
                f"invariant is broken by any of the {self.sequences_in_space} sequences "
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


def _freeze(value: Any) -> Any:
    """A hashable, order-stable image of a parameter value.

    An array parameter (``enterMarkets(address[])``) takes a list as its value,
    so a tuple of values is not hashable and deduplicating assignments crashed on
    any contract with one. Freezing keeps the dedupe exact for the scalars the
    domain normally holds and still works for the containers.
    """
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, dict):
        return tuple(sorted((str(k), _freeze(v)) for k, v in value.items()))
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze(v) for v in value)
    return value


def _cap_assignments(names: list[str], value_lists: list[list[Any]],
                     cap: int) -> list[dict[str, Any]]:
    """At most ``cap`` assignments that still cover every value of every parameter.

    Taking a lexicographic prefix of the cartesian product silently drops later
    values -- and an address-typed domain puts the contract names first, so the
    ``attacker`` value (the one that matters) never appeared in the alphabet and
    an attacker-funded sequence was unreachable. A round-robin over the values
    keeps a covering set: every declared value appears at least once while the
    alphabet stays finite.
    """
    if not names:
        return [{}]
    out: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    width = max(len(values) for values in value_lists)
    step = 0
    while len(out) < cap and step < cap * width:
        combo = tuple(values[step % len(values)]
                      for values in value_lists)
        key = tuple(_freeze(v) for v in combo)
        if key not in seen:
            seen.add(key)
            out.append(dict(zip(names, combo)))
        step += 1
    return out


_INPUT_DIMENSIONS = ("__value__", "__block_timestamp__", "__deploy__",
                     "__fork_cond_")


def _input_cross(names: list[str], value_lists: list[list[Any]],
                 actor: str) -> list[dict[str, Any]]:
    """Open a gate that is a relation among the model's own inputs.

    The diagonal covering set pins every other parameter to its minimum, so a
    guard like ``require(now < deadline && msg.value > 0)`` -- a value, a clock
    reading and a deployment value together -- is never satisfiable and the
    operation reads as unreachable. The input dimensions (``__value__``,
    ``__block_timestamp__``, ``__deploy__*``, ``__fork_cond_*``) are crossed at
    their opening corner first: the largest declared value of each, with the
    actor in every address parameter, and once with the other parameters at
    their minimum.
    """
    dims = {i for i, name in enumerate(names) if name.startswith(_INPUT_DIMENSIONS)}
    if len(dims) < 2:
        return []

    def numbers(values: list[Any]) -> list[int]:
        return [v for v in values if isinstance(v, int) and not isinstance(v, bool)]

    def extreme(name: str, values: list[Any], high: bool) -> Any:
        pool = numbers(values)
        if not pool:
            return values[-1] if high else values[0]
        if high:
            return max(pool)
        positives = [v for v in pool if v > 0]
        # A value the gate tests against zero (``msg.value > 0``) must stay
        # positive at the low corner, or the corner closes the gate it opens.
        return min(positives) if name == "__value__" and positives else min(pool)

    # A guard relates the clock to a deployment value in one direction or the
    # other, so both corners are offered: the deadline ahead of the clock and the
    # clock past the deadline. Everything else at its minimum.
    corners: list[dict[str, Any]] = []
    for deploy_high in (True, False):
        combo: dict[str, Any] = {}
        for i, (name, values) in enumerate(zip(names, value_lists)):
            if i in dims:
                high = deploy_high if not name.startswith("__block_timestamp__") \
                    else not deploy_high
                if name.startswith("__value__"):
                    high = True
                combo[name] = extreme(name, values, high)
            elif actor in values:
                combo[name] = actor
            else:
                combo[name] = extreme(name, values, False)
        corners.append(combo)
    return corners


def _self_directed(names: list[str], value_lists: list[list[Any]],
                   actor: str) -> Optional[dict[str, Any]]:
    """One assignment where the actor acts on itself with the smallest amount.

    The covering set only ever produces *diagonal* tuples (index i of every
    parameter), so ``(recipient, amount)`` is always paired arbitrarily: on the
    canonical re-entrancy target the alphabet held ``(to=attacker, value=100)``
    and ``(to=victim, value=1)`` but never ``(to=attacker, value=1)``. The single
    most common attack shape -- deposit to yourself, then exploit -- was therefore
    unreachable, and the only witnesses the certifier could report had *another*
    account doing the withdrawing.

    A parameter whose domain names the actors is an address; it is set to the
    acting account, and every other parameter takes its smallest positive value.
    """
    combo: dict[str, Any] = {}
    addressed = False
    for name, values in zip(names, value_lists):
        if actor in values:
            combo[name] = actor
            addressed = True
            continue
        positives = [v for v in values if isinstance(v, int) and not isinstance(v, bool) and v > 0]
        combo[name] = min(positives) if positives else values[0]
    return combo if addressed else None


def _actor_min_probe(names: list[str], value_lists: list[list[Any]],
                     actor: str) -> Optional[dict[str, Any]]:
    """The acting account with every other input at its minimum.

    ``_self_directed`` sets every numeric parameter to its smallest *positive*
    value, so on a 28-parameter operation it drives ``subAccountId`` to 1 and a
    bounded helper-fork input to its non-zero branch -- and the exploit needs
    ``subAccountId=0`` and the fork's zero branch. This probe keeps the actor in
    every address parameter, sets the amount-like parameter to the smallest
    positive value (so a value-moving step actually moves value), and leaves
    every other parameter at its minimum, which is the shape an attacker uses
    against a configured market (Euler's ``donateToReserves(subAccountId=0)``).
    """
    amount_names = {"amount", "value", "assets", "shares", "wad", "amt", "fee",
                    "deposit", "tokens", "quantity", "qty", "assetsamount"}
    combo: dict[str, Any] = {}
    addressed = False
    for name, values in zip(names, value_lists):
        if actor in values:
            combo[name] = actor
            addressed = True
            continue
        lowered = name.lower()
        is_amount = (lowered in amount_names or lowered.endswith("amount")
                     or lowered.endswith("value"))
        if is_amount:
            positives = [v for v in values
                         if isinstance(v, int) and not isinstance(v, bool) and v > 0]
            combo[name] = min(positives) if positives else values[0]
        else:
            combo[name] = values[0]
    return combo if addressed else None


def _value_directed(names: list[str], value_lists: list[list[Any]],
                    actor: str, actors: frozenset[str]) -> list[dict[str, Any]]:
    """One assignment per *contract* pointer value, other parameters minimal.

    The covering set pairs parameters diagonally, so a pointer parameter's values
    are paired arbitrarily with the amounts: on a flash-loan target the alphabet
    held ``(receiver=victim, amount=0)`` and ``(receiver=NaiveReceiver, amount=2)``
    but never ``(receiver=NaiveReceiver, amount=0)``, so the zero-amount probe of
    the contract that is actually drained was unreachable and the drain was never
    found. A pointer parameter is a *target* choice, not a quantity, so each of
    the contracts it can name is exercised once with the smallest amount.

    Actor values are skipped: ``_self_directed`` covers the acting account and
    the round-robin covers the others, so probing them only inflates the
    alphabet -- which is what the search budget pays for.
    """
    out: list[dict[str, Any]] = []
    for name, values in zip(names, value_lists):
        probes = [v for v in values
                  if isinstance(v, str) and v not in actors]
        for value in probes:
            combo: dict[str, Any] = {}
            for other_name, other_values in zip(names, value_lists):
                if other_name == name:
                    combo[name] = value
                    continue
                numeric = [v for v in other_values
                           if isinstance(v, int) and not isinstance(v, bool)]
                combo[other_name] = min(numeric) if numeric else other_values[0]
            out.append(combo)
    return out


def build_alphabet(target: Any, max_assignments: int = DEFAULT_MAX_ASSIGNMENTS,
                   *, actor_filter: tuple[str, ...] = ()
                   ) -> list[AlphabetEntry]:
    """The declared attack alphabet: every reachable (actor, op, params) symbol.

    A symbol is an operation invoked by an actor *allowed* to invoke it (per the
    op's declared ``actors``; an op with no declared actors is assumed invokable
    by the unprivileged ``attacker``, matching the rest of the engine). Each
    parameter takes its boundary values, and the per-symbol assignments are a
    covering set of the cartesian product, capped, plus one assignment where the
    actor acts on itself with the smallest amount (the deposit-to-self shape every
    value-handling exploit needs). The result is a finite, deterministic alphabet.

    ``actor_filter`` (empty = every actor) keeps only symbols whose actor is in
    the set. It is how a one-transaction adversary is modelled: it can compose
    only its own operations, so it passes ``("attacker",)`` and never sees another
    actor's top-level call -- which is a separate transaction.
    """
    ranked: list[tuple[int, AlphabetEntry]] = []
    keep_actors = set(actor_filter)
    ops = target.ops()
    known_actors = frozenset(a for op in ops for a in (getattr(op, "actors", []) or []))
    for op in ops:
        actors = list(getattr(op, "actors", []) or ["attacker"])
        if keep_actors:
            actors = [a for a in actors if a in keep_actors]
        domain = getattr(op, "param_domain", {}) or {}
        names = list(domain.keys())
        value_lists = [_boundary_values(domain[n], max_assignments) for n in names]
        for actor in actors:
            directed = _self_directed(names, value_lists, actor)
            actor_min = _actor_min_probe(names, value_lists, actor)
            cross = _input_cross(names, value_lists, actor)
            probes = _value_directed(names, value_lists, actor, known_actors)
            combos = _cap_assignments(names, value_lists, max_assignments)
            # The probes are the assignments the diagonal cannot produce, so they
            # take the budget first and the diagonal fills what is left. Adding
            # them on top of a full covering set grew the alphabet by a third and
            # the search pays for every symbol at every depth.
            limit = (max_assignments + len(cross) + (1 if directed else 0)
                     + (1 if actor_min else 0))
            seen: set[tuple] = set()
            lead = (cross + ([actor_min] if actor_min else [])
                    + ([directed] if directed else []))
            # Rank 0: the value-directed probes (act on self, smallest amount).
            # Rank 1: the per-contract pointer probes. Rank 2: the diagonal
            # covering filler. A truncated search must spend its budget on the
            # shapes an exploit needs before the filler, so the order carries the
            # rank -- the set is unchanged, only the truncation order improves.
            ranked_params = ([(0, p) for p in lead]
                             + [(1, p) for p in probes]
                             + [(2, p) for p in combos])
            for rank, params in ranked_params:
                if len(seen) >= limit:
                    break
                key = tuple((k, _freeze(v)) for k, v in sorted(params.items()))
                if key in seen:
                    continue
                seen.add(key)
                ranked.append((rank, AlphabetEntry(actor=actor, op=op.name, params=params)))
    # Deterministic order, value-directed first (stable, so a run is reproducible
    # and diffable), then lexicographic so identical runs diff to nothing.
    ranked.sort(key=lambda pair: (
        pair[0], pair[1].actor, pair[1].op,
        tuple((k, repr(v)) for k, v in sorted(pair[1].params.items()))))
    return [entry for _rank, entry in ranked]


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


def _check(target: Any, state: Any, invs: list[Any]) -> tuple[set[str], set[str]]:
    """Split ``state`` into (violated, unevaluable) invariant ids.

    An unevaluable predicate is not a hit -- but it is not a pass either. The
    second set is carried to the certificate, which refuses its completeness
    claim while it is non-empty.
    """
    bad, unknown = partition(state, invs)
    return set(bad), set(unknown)


def _replay(target: Any, symbols: list[AlphabetEntry],
            invs: list[Any]) -> tuple[Any, set[str], set[str]]:
    """Run ``symbols`` from a fresh state; return the final state and violations.

    Checks every invariant after every step, so a violation that is transient (a
    state that breaks and then recovers) is still caught. This is the reference
    semantics the prefix-reuse fast path must reproduce exactly.
    """
    state = target.reset()
    bad: set[str] = set()
    unknown: set[str] = set()
    for s in symbols:
        try:
            target.step(state, s.op, s.actor, dict(s.params))
        except Exception:  # noqa: BLE001 -- an invalid step is a dead branch
            continue
        bad_step, unknown_step = _check(target, state, invs)
        bad |= bad_step
        unknown |= unknown_step
    return state, bad, unknown


def _supports_state_dedup(target: Any) -> bool:
    """True when the target declares a self-contained state, so dedup is sound.

    A target that opts in (via ``state_is_isolated``) reads and writes only its
    state argument, so the final state of a sequence is a pure function of the
    sequence -- which means a search that *deduplicates states* still reaches
    exactly the same set of states, and a violation (a function of state) is never
    lost. A real-runtime adapter never opts in, so it always enumerates sequences
    in full. Dedup is a pure optimisation: the differential test asserts the
    deduplicated and full-enumeration certificates are identical.
    """
    fn = getattr(target, "state_is_isolated", None)
    try:
        return bool(fn()) if callable(fn) else False
    except Exception:  # noqa: BLE001 -- a target that errors on the probe enumerates in full
        return False


def _state_key(state: Any) -> Any:
    """A hashable canonical key for a state value (dataclass/dict/list/scalar).

    Two structurally equal states hash identically, so the frontier collapses to
    the distinct states. Only ever used when the target declares isolated state.
    """
    if isinstance(state, bool) or state is None or isinstance(state, (int, str, float)):
        return state
    if dataclasses.is_dataclass(state) and not isinstance(state, type):
        return (type(state).__name__,
                tuple((f.name, _state_key(getattr(state, f.name))) for f in dataclasses.fields(state)))
    if isinstance(state, dict):
        return tuple(sorted((str(k), _state_key(v)) for k, v in state.items()))
    if isinstance(state, (list, tuple)):
        return tuple(_state_key(v) for v in state)
    return repr(state)


def certify(target: Any, config: Optional[CertifyConfig] = None) -> CoverageCertificate:
    """Exhaustively enumerate the attack space up to ``max_depth`` and check it.

    Runs every sequence of length 1..max_depth over the declared alphabet against
    the target, breadth-first (so a found counterexample is length-optimal), and
    returns a :class:`CoverageCertificate` stating exactly what was covered and
    what was found. Honest by construction: it never claims more than the bound.

    When the target declares isolated state, the *state space* is explored instead
    of the raw sequence space: a state already reached at a shorter or equal
    sequence length is never expanded again, because the target's future depends
    only on its state. This is sound (a violation is a function of state, so no
    violation is lost) and it is what makes a deeper bound affordable -- it is a
    pure optimisation, and the differential test asserts the certificate is
    identical to the full sequence enumeration.
    """
    cfg = config or CertifyConfig()
    name = getattr(target, "name", "target")

    cache = None
    cache_key = ""
    if cfg.cache_dir:
        from .incremental import CertificateCache, target_fingerprint

        cache = CertificateCache(cfg.cache_dir)
        cache_key = target_fingerprint(target, cfg)
        cached = cache.get(cache_key)
        if cached is not None:
            cert = CoverageCertificate.from_dict(cached)
            cert.notes.append(
                f"served from incremental cache (key {cache_key[:12]})")
            return cert

    cert = CoverageCertificate(target=name, max_depth=cfg.max_depth)
    try:
        from ..ingest.model_coverage import coverage_for_target

        cert.model_coverage = coverage_for_target(target).to_dict()
    except Exception:  # noqa: BLE001 -- a coverage failure must not fake completeness
        cert.model_coverage = {"available": False, "complete": False,
                               "gaps": [{"kind": "coverage_error",
                                         "reason": "model coverage could not be read"}],
                               "notes": ["model coverage could not be read"]}

    alphabet = build_alphabet(target, cfg.max_assignments,
                              actor_filter=cfg.actor_filter)
    cert.alphabet = [e.to_dict() for e in alphabet]
    cert.alphabet_size = len(alphabet)

    if not alphabet:
        cert.notes.append("target declares no operations; nothing to enumerate")
        cert.truncated_reason = "empty alphabet"
        if cache is not None:
            cache.put(cache_key, cert.to_dict())
        return cert

    invs = target.invariants()
    if cfg.invariant_filter:
        keep = set(cfg.invariant_filter)
        invs = [i for i in invs if i.inv_id in keep]

    # An invariant the *initial* state already violates is not a property of the
    # model: every later state stays broken, so every step would "break" it. The
    # model's initial state may not be the deployed state (a constructor
    # allocation it does not apply), and a deployment that starts broken is not
    # the unprivileged attacker's finding. Record it and leave it out of the
    # search.
    initial = target.reset()
    kept = []
    for inv in invs:
        try:
            ok = inv.evaluate(initial)
        except Exception:  # noqa: BLE001 -- an unevaluable claim is not a pass
            ok = None
        if ok is False:
            cert.initial_violations.append({
                "invariant_id": inv.inv_id,
                "minimal_sequence": [],
                "length": 0,
                "observed": target.snapshot(initial),
                "reachable_by_attacker": False,
            })
            cert.notes.append(
                f"the initial state violates {inv.inv_id}; recorded as an "
                "initial-state observation, not a counterexample")
        elif ok is None:
            cert.unevaluable.append(inv.inv_id)
        else:
            kept.append(inv)
    invs = kept

    if _supports_state_dedup(target):
        cert.method = "state-dedup"
        _certify_states(target, cert, cfg, alphabet, invs)
    else:
        cert.method = "sequences"
        _certify_sequences(target, cert, cfg, alphabet, invs)

    cert.sequences_in_space = sum(cert.alphabet_size ** d
                                  for d in range(1, cert.complete_to_depth + 1))
    cert.exhaustive = (cert.complete_to_depth == cfg.max_depth) and not cert.truncated_reason
    if cert.unevaluable:
        cert.notes.append(
            f"{len(cert.unevaluable)} invariant(s) could not be evaluated on reached "
            f"states ({', '.join(cert.unevaluable)}); the certificate makes no "
            f"completeness claim for them"
        )
    if not cert.violations:
        cert.notes.append(
            "no declared invariant broken within the enumerated bound; see the "
            "bound's limits on the certificate before reading this as secure"
        )
    if cache is not None:
        cache.put(cache_key, cert.to_dict())
    return cert


def _invs_of(target: Any, inv_id: str) -> list[Any]:
    return [spec for spec in target.invariants() if spec.inv_id == inv_id]


def _prefix_breaking(target: Any, symbols: list[AlphabetEntry],
                     inv_id: str) -> list[AlphabetEntry]:
    """The shortest prefix of ``symbols`` that still breaks ``inv_id``.

    A witness the certificate calls ``minimal_sequence`` has to be prefix-minimal.
    Breadth-first enumeration makes the *first* hit shortest; a later, longer
    witness for the same invariant carries steps that take no part in the
    mechanism, and reporting them makes a reader reason about operations the
    break does not need.
    """
    specs = _invs_of(target, inv_id)
    if not specs:
        return list(symbols)
    for length in range(1, len(symbols) + 1):
        _state, bad, _unknown = _replay(target, symbols[:length], specs)
        if inv_id in bad:
            return symbols[:length]
    return list(symbols)


def _record_violation(cert: CoverageCertificate, cfg: CertifyConfig, target: Any,
                      inv_id: str, symbols: list[AlphabetEntry], state: Any,
                      seen_failures: set[tuple], name: str) -> None:
    cert.per_invariant[inv_id] = cert.per_invariant.get(inv_id, 0) + 1
    if len([v for v in cert.violations if v["invariant_id"] == inv_id]) \
            >= cfg.max_failures_per_invariant:
        return
    if symbols:
        # `minimal_sequence` is a claim, so it is computed rather than assumed:
        # only the first hit per invariant is guaranteed shortest by enumeration.
        symbols = _prefix_breaking(target, symbols, inv_id)
        state, _bad, _unknown = _replay(target, symbols, _invs_of(target, inv_id))
    key = (inv_id, tuple((s.actor, s.op) for s in symbols))
    if key in seen_failures:
        return
    seen_failures.add(key)
    steps = _sequence_of(symbols, name)
    entry: dict[str, Any] = {
        "invariant_id": inv_id,
        "minimal_sequence": [s.to_dict() for s in steps],
        "length": len(steps),
        "observed": target.snapshot(state),
        "reachable_by_attacker": attacker_reachable(target, steps, cfg.actor),
    }
    if not steps:
        # A zero-step "sequence" is not an attacker action: the model's initial
        # state may not be the deployed state (a constructor allocation the model
        # does not apply), and a deployment that starts broken is not the
        # unprivileged attacker's finding.
        cert.initial_violations.append(entry)
        cert.notes.append(
            f"the initial state violates {inv_id}; recorded as an "
            "initial-state observation, not a counterexample")
        return
    if cfg.price_findings:
        acct = analyse(target, steps, inv_id, name)
        entry["economic"] = acct.to_dict()
        cert.economic.append(acct.to_dict())
    cert.violations.append(entry)


def _certify_states(target: Any, cert: CoverageCertificate, cfg: CertifyConfig,
                    alphabet: list[AlphabetEntry], invs: list[Any]) -> None:
    """Breadth-first exploration of the *state* space (isolated targets only).

    The frontier holds distinct states at the current depth; a state already seen
    at a shorter-or-equal length is never re-expanded, because the target's future
    depends only on its state. Each frontier entry carries the shortest symbol
    sequence that reaches it, so a found counterexample is length-optimal. The
    initial state is checked, so a depth-0 violation (a target that starts broken)
    is reported too.
    """
    name = getattr(target, "name", "target")
    seen_failures: set[tuple] = set()
    deadline = (time.monotonic() + cfg.time_budget) if cfg.time_budget > 0 else None
    start = target.reset()
    seen = {_state_key(start)}
    frontier: list[tuple[Any, list[AlphabetEntry]]] = [(start, [])]
    cert.states_reached = 1

    start_bad, start_unknown = _check(target, start, invs)
    for inv_id in sorted(start_unknown):
        if inv_id not in cert.unevaluable:
            cert.unevaluable.append(inv_id)
    for inv_id in sorted(start_bad):
        _record_violation(cert, cfg, target, inv_id, [], start, seen_failures, name)

    for depth in range(1, cfg.max_depth + 1):
        nxt: list[tuple[Any, list[AlphabetEntry]]] = []
        budget_hit = False
        for state, seq in frontier:
            for entry in alphabet:
                if (deadline is not None and cert.sequences_tested % 256 == 0
                        and time.monotonic() >= deadline):
                    cert.truncated_reason = (
                        f"time budget {cfg.time_budget}s reached at depth {depth} "
                        f"after {cert.sequences_tested} sequence(s)")
                    return
                if cert.sequences_tested >= cfg.max_sequences:
                    budget_hit = True
                    break
                child = copy.deepcopy(state)
                cert.sequences_tested += 1
                try:
                    target.step(child, entry.op, entry.actor, dict(entry.params))
                except Exception:  # noqa: BLE001 -- an invalid step is a dead branch
                    continue
                child_seq = seq + [entry]
                child_bad, child_unknown = _check(target, child, invs)
                for inv_id in sorted(child_unknown):
                    if inv_id not in cert.unevaluable:
                        cert.unevaluable.append(inv_id)
                for inv_id in sorted(child_bad):
                    _record_violation(cert, cfg, target, inv_id, child_seq, child,
                                      seen_failures, name)
                key = _state_key(child)
                if key in seen:
                    continue
                seen.add(key)
                cert.states_reached = len(seen)
                nxt.append((child, child_seq))
                if cfg.max_states and len(seen) >= cfg.max_states:
                    cert.truncated_reason = (
                        f"state bound {cfg.max_states} reached at depth {depth} "
                        f"after {cert.sequences_tested} sequence(s)")
                    return
            if budget_hit:
                break
        if budget_hit:
            cert.truncated_reason = (
                f"sequence budget {cfg.max_sequences} reached at depth {depth}")
            return
        frontier = nxt
        cert.complete_to_depth = depth
        if not frontier:
            # The reachable state space is closed before the depth bound: every
            # sequence of any length leads only to states already enumerated, so
            # the certificate is complete for *all* depths, not merely this one.
            cert.complete_to_depth = cfg.max_depth
            cert.complete_for_all_depths = True
            cert.notes.append(
                f"the reachable state space closed at depth {depth} "
                f"({len(seen)} distinct states); the result is complete for all "
                f"sequence lengths, not only the bound")
            return


def _certify_sequences(target: Any, cert: CoverageCertificate, cfg: CertifyConfig,
                       alphabet: list[AlphabetEntry], invs: list[Any]) -> None:
    """Full enumeration of every sequence of length 1..max_depth (the reference path).

    Used for any target that does not declare isolated state (a real-runtime
    adapter with external effects). It is the reference semantics the state-dedup
    fast path must reproduce exactly.
    """
    name = getattr(target, "name", "target")
    seen_failures: set[tuple] = set()
    deadline = (time.monotonic() + cfg.time_budget) if cfg.time_budget > 0 else None
    ckpt_path = (os.path.join(cfg.checkpoint_dir, "certify.checkpoint.json")
                 if cfg.checkpoint_dir else "")
    ckpt = CertifyCheckpoint.load(ckpt_path) if ckpt_path else None
    resume_depth = ckpt.depth if ckpt else 1
    resume_index = ckpt.index_in_depth if ckpt else 0
    if ckpt is not None:
        ckpt.apply_to(cert)
        cert.notes.append(
            f"resumed from checkpoint at depth {ckpt.depth}, sequence {ckpt.index_in_depth}")
    for depth in range(resume_depth, cfg.max_depth + 1):
        budget_hit = False
        for idx, symbols in enumerate(_enumerate(alphabet, depth)):
            if depth == resume_depth and idx < resume_index:
                continue
            if (deadline is not None and cert.sequences_tested % 256 == 0
                    and time.monotonic() >= deadline):
                cert.truncated_reason = (
                    f"time budget {cfg.time_budget}s reached at depth {depth} "
                    f"after {cert.sequences_tested} sequence(s)")
                return
            if cert.sequences_tested >= cfg.max_sequences:
                budget_hit = True
                break
            state, violated, unknown = _replay(target, symbols, invs)
            cert.sequences_tested += 1
            for inv_id in sorted(unknown):
                if inv_id not in cert.unevaluable:
                    cert.unevaluable.append(inv_id)
            for inv_id in sorted(violated):
                _record_violation(cert, cfg, target, inv_id, symbols, state,
                                  seen_failures, name)
            if ckpt_path:
                ckpt = ckpt or CertifyCheckpoint()
                ckpt.capture(cert, depth, idx + 1)
                ckpt.save(ckpt_path)
        if budget_hit:
            cert.truncated_reason = (
                f"sequence budget {cfg.max_sequences} reached at depth {depth}")
            return
        cert.complete_to_depth = depth


def certify_array_lengths(target: Any, config: Optional["CertifyConfig"] = None) -> Any:
    """Certify across every bounded state-array length (1..MAX_ARRAY).

    A loop over a state array is bounded to the seeded length, so a boundary that
    only manifests at a shorter array is invisible to a single run. Each length is
    searched; the first certificate with a counterexample is returned (its witness
    is real), else the last with a note. A target with no looped state array runs
    exactly once.
    """
    if not getattr(target, "_array_vars", None):
        return certify(target, config)
    from ..ingest.synthesize import MAX_ARRAY

    lengths = tuple(range(1, MAX_ARRAY + 1))
    fallback = None
    import copy

    for length in lengths:
        fresh = copy.deepcopy(target)
        fresh.array_length = length
        cert = certify(fresh, config)
        if cert.violations:
            return _with_note(cert, f"state arrays explored at length {length}")
        fallback = cert
    return _with_note(fallback, f"state arrays explored at lengths {list(lengths)}")


def _with_note(cert: Any, note: str) -> Any:
    import dataclasses

    if dataclasses.is_dataclass(cert) and not isinstance(cert, type):
        return dataclasses.replace(cert, notes=tuple(getattr(cert, "notes", ())) + (note,))
    return cert
