"""Adversary-conditioned search: the same target, searched as each profile would.

The campaign planner answers *which stages exist* for a capability set. It does
not change what the search explores. This module closes that gap: it derives a
search budget from the profile's **capital** and **patience**, runs the existing
bounded-exhaustive certifier at that budget, and replays every witness so the
result is reproducible rather than asserted.

The conditioning is deliberately narrow and honest:

* **A one-transaction actor composes only its own operations.** A flash-only,
  zero-dwell actor cannot hold a position while another actor acts, so its
  alphabet is restricted to its own symbols -- the profile's actor, named
  ``attacker`` by default but overridable with ``actor=``/``--actor`` for a model
  whose unprivileged role is called something else. It may still bundle
  several of those operations in one transaction -- a flash loan -- so its depth
  is a small bundle bound (3), not 1. An actor that can hold capital across blocks
  or wait (``organized``, ``state-grade``) may interleave other actors' top-level
  calls, which are separate transactions.
* **Patience buys length.** Long dwell adds a two-step wait/extract window, so
  ``state-grade`` searches to depth 5. The mapping is printed on the result and the
  length bound can be overridden with ``depth=`` (the transaction scope is not
  overridable: a flash-only actor stays limited to its own operations).
* **The model's boundary is explicit.** The target model has no transaction
  boundaries; the actor filter *is* the modelled boundary. Every result states
  that, so a negative is never read as "a one-transaction attacker cannot do
  this".
* **The engine is the certifier.** This adds no search. It reuses
  :func:`blackheart.assurance.certify`, so a hit is a length-optimal
  counterexample within the conditioned bound, and a clean result is exactly as
  strong as that bound -- never a proof of safety.

A witness is a *lead*: it proves the declared invariant is breakable inside the
model. It is not a finding, and nothing here prices or submits it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..assurance import CertifyConfig, CoverageCertificate, build_alphabet, certify
from ..invariants.engine import evaluate_invariant, sequence_reachable_by_attacker
from ..models import AttackStep
from .profiles import AdversaryProfile, Capability

#: How many of its own operations a one-transaction actor can compose. A flash
#: loan can bundle a few calls in a single transaction; three is a deliberate,
#: documented bound, and ``depth=`` overrides it.
_ATOMIC_BUNDLE_DEPTH = 3
#: Depth added when the actor can wait months for a condition (long dwell).
_LONG_DWELL_BONUS = 2

#: The actor name the engine treats as the adversary (see ``reachable_by_attacker``).
_ATTACKER = "attacker"


def detect_actor(target: Any) -> str:
    """Name the model's adversary: ``attacker`` if it has one, else its sole actor.

    A model may name its unprivileged role ``liquidator`` or ``user``; assuming
    the literal ``attacker`` there silently empties the one-transaction alphabet.
    When the model declares several non-``attacker`` actors the choice is
    ambiguous, so it raises and the operator names it with ``actor=``/``--actor``
    rather than having one guessed.
    """
    actors = sorted({entry.actor for entry in build_alphabet(target)})
    if _ATTACKER in actors:
        return _ATTACKER
    if len(actors) == 1:
        return actors[0]
    raise ValueError(
        f"the target names {len(actors)} actors ({', '.join(actors)}); "
        "name the adversary with actor=/--actor")


def resolve_actor(target: Any, actor: str = "") -> str:
    """The adversary name, or ``""`` when it cannot be resolved unambiguously.

    ``detect_actor`` raises on an ambiguous model so the operator names the
    actor; here, where the answer only labels reachability, an ambiguous model is
    not guessed -- it resolves to ``""`` and the caller fails closed.
    """
    if actor:
        return actor
    try:
        return detect_actor(target)
    except Exception:  # noqa: BLE001 -- an unresolvable actor is not "attacker"
        return ""


def _holds_across_steps(profile: AdversaryProfile) -> bool:
    """True when the actor can hold a position while another actor acts.

    That is the sustained-capital / patience distinction: a flash-only, zero-dwell
    actor must finish inside one transaction, so it can never include another
    actor's top-level call (a separate transaction).
    """
    return profile.can(Capability.SUSTAINED_CAPITAL) or profile.dwell_days > 0


def _strategy(profile: AdversaryProfile) -> str:
    if profile.can(Capability.LONG_DWELL):
        return "long-horizon"
    if _holds_across_steps(profile):
        return "state-dependent"
    return "atomic-bundle"


def conditioned_depth(profile: AdversaryProfile) -> int:
    """The sequence length a profile's patience affords.

    A one-transaction actor can still compose several of *its own* operations in a
    single transaction (a flash-loan bundle), so the base is the bundle bound, not
    one. Long dwell adds a two-step wait/extract window. Whether another actor's
    steps are allowed is a separate decision (see ``actor_filter``).
    """
    depth = _ATOMIC_BUNDLE_DEPTH
    if profile.can(Capability.LONG_DWELL):
        depth += _LONG_DWELL_BONUS
    return depth


@dataclass(frozen=True)
class SearchConditioning:
    """The search budget derived from a profile, and the reasons for it."""

    profile: str
    tier: str
    strategy: str
    max_depth: int
    trigger_aware: bool
    cross_actor: bool
    actor: str = "attacker"
    actor_filter: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "profile": self.profile,
            "tier": self.tier,
            "strategy": self.strategy,
            "max_depth": self.max_depth,
            "trigger_aware": self.trigger_aware,
            "cross_actor": self.cross_actor,
            "actor": self.actor,
            "actor_filter": list(self.actor_filter),
            "reasons": list(self.reasons),
        }


def conditioning_for(profile: AdversaryProfile, *,
                     depth: Optional[int] = None,
                     actor: str = _ATTACKER) -> SearchConditioning:
    """Derive a :class:`SearchConditioning` from a profile.

    ``depth`` overrides the derived length bound; the override is recorded in the
    reasons so a reader can tell an operator decision from a profile decision. It
    does not change the transaction scope: a flash-only actor stays limited to its
    own operations even at a deeper bound.

    ``actor`` is the name the target gives the adversary. It defaults to
    ``attacker`` (the engine's convention) but a model may name its unprivileged
    role ``liquidator``, ``user`` or anything else; the one-transaction filter and
    the reachability answer both follow the name the operator supplies.
    """
    derived = conditioned_depth(profile)
    chosen = derived if depth is None else max(1, int(depth))
    cross_actor = _holds_across_steps(profile)
    actor_filter = () if cross_actor else (actor,)
    capital = "sustained" if profile.can(Capability.SUSTAINED_CAPITAL) else "flash-only"
    reasons = [
        f"capital={capital}, dwell={profile.dwell_days}d -> depth {chosen}, "
        f"{'cross-actor' if cross_actor else 'own operations only'}",
    ]
    if depth is not None and chosen != derived:
        reasons.append(f"operator overrode the derived depth {derived} with {chosen}")
    if cross_actor:
        reasons.append(
            "the actor can hold a position while another actor acts, so its "
            "sequences may include other actors' top-level calls (separate "
            "transactions)"
        )
    else:
        reasons.append(
            "one transaction: the sequence may contain only the actor's own "
            "operations; another actor's call is a separate transaction"
        )
    reasons.append(
        "the target model has no transaction boundaries; the actor filter is the "
        "modelled boundary, and a flash-loan bundle is several own-operations in one "
        "transaction"
    )
    if actor != _ATTACKER:
        reasons.append(
            f"the adversary is the model's '{actor}' actor (not the default "
            f"'{_ATTACKER}'); the filter and reachability follow that name"
        )
    return SearchConditioning(
        profile=profile.name,
        tier=profile.tier.value,
        strategy=_strategy(profile),
        max_depth=chosen,
        trigger_aware=cross_actor,
        cross_actor=cross_actor,
        actor=actor,
        actor_filter=actor_filter,
        reasons=tuple(reasons),
    )


@dataclass
class Witness:
    """A counterexample the certifier found, replayed to prove it reproduces."""

    invariant_id: str
    sequence: list[dict]
    length: int
    reachable_by_attacker: bool
    reproducible: bool
    replay_error: str = ""

    def to_dict(self) -> dict:
        return {
            "invariant_id": self.invariant_id,
            "sequence": [dict(s) for s in self.sequence],
            "length": self.length,
            "reachable_by_attacker": self.reachable_by_attacker,
            "reproducible": self.reproducible,
            "replay_error": self.replay_error,
        }


def replay(target: Any, sequence: list[dict], invariant_id: str) -> tuple[bool, str]:
    """Replay a witness on a fresh target state; return ``(broke, error)``.

    The certifier already executed the sequence once. Replaying it independently
    is what turns "the search printed a sequence" into "the witness reproduces",
    which is the only claim a lead is allowed to make.
    """
    invariants = {inv.inv_id: inv for inv in target.invariants()}
    invariant = invariants.get(invariant_id)
    if invariant is None:
        return False, f"invariant '{invariant_id}' is not declared by the target"
    state = target.reset()
    try:
        for step in sequence:
            target.step(state, step["action"], step["actor"],
                        dict(step.get("params") or {}))
    except Exception as exc:  # noqa: BLE001 -- a broken replay is a finding about the engine
        return False, f"replay raised {type(exc).__name__}: {exc}"
    if evaluate_invariant(invariant, state) is False:
        return True, ""
    return False, "the invariant did not break on replay"


@dataclass
class ProfileSearch:
    """One profile's conditioned search of one target."""

    conditioning: SearchConditioning
    certificate: CoverageCertificate
    witnesses: list[Witness] = field(default_factory=list)
    #: The capital-gated bundles, when the profile can borrow. A flash-only actor
    #: declares the capability; this is the search that actually funds it, and it
    #: is empty for a profile that cannot borrow.
    flash: dict = field(default_factory=dict)

    @property
    def reproducible(self) -> bool:
        return all(w.reproducible for w in self.witnesses)

    def to_dict(self) -> dict:
        return {
            "conditioning": self.conditioning.to_dict(),
            "certificate": self.certificate.to_dict(),
            "witnesses": [w.to_dict() for w in self.witnesses],
            "reproducible": self.reproducible,
            "flash": dict(self.flash),
        }

    def summary(self) -> str:
        cond = self.conditioning
        cert = self.certificate
        lines = [
            f"profile={cond.profile} strategy={cond.strategy} "
            f"depth={cond.max_depth} trigger_aware={cond.trigger_aware} "
            f"cross_actor={cond.cross_actor}",
            f"target={cert.target} alphabet={cert.alphabet_size} "
            f"tested={cert.sequences_tested} space={cert.sequences_in_space} "
            f"exhaustive={cert.exhaustive}",
            cert.verdict_line(),
        ]
        if not self.witnesses:
            lines.append("no witness inside this profile's bound "
                         "('not found within budget', not 'safe')")
        for w in self.witnesses:
            mark = "reproduced" if w.reproducible else f"NOT reproduced ({w.replay_error})"
            seq = " -> ".join(f"{s['actor']}:{s['action']}" for s in w.sequence)
            lines.append(f"  - {w.invariant_id} length={w.length} "
                         f"attacker_reachable={w.reachable_by_attacker} "
                         f"[{mark}] {seq}")
        if self.flash:
            lines.append(f"  flash: {self.flash.get('status')} "
                         f"own_capital={self.flash.get('own_capital')} "
                         f"backing={self.flash.get('backing')} "
                         f"net={(self.flash.get('best') or {}).get('net')}")
        for reason in cond.reasons:
            lines.append(f"  . {reason}")
        return "\n".join(lines)


def search_for_profile(target: Any, profile: AdversaryProfile, *,
                       depth: Optional[int] = None,
                       actor: Optional[str] = None,
                       max_sequences: int = 200_000,
                       price_findings: bool = False) -> ProfileSearch:
    """Run the bounded-exhaustive certifier at the profile's conditioned depth.

    The target is searched exactly as :func:`blackheart.assurance.certify` would
    search it; only the depth differs. Every counterexample is then replayed on a
    fresh state, so ``ProfileSearch.reproducible`` is an observed fact rather than
    an assumption.

    ``actor`` names the adversary in the target. When omitted it is
    :func:`detect_actor`'d -- ``attacker`` if the model has one, else its sole
    actor -- so a model that names its unprivileged role ``liquidator`` is answered
    correctly instead of being reported as unreachable. A witness is
    ``reachable_by_attacker`` when any step is taken by that actor.
    """
    if not actor:
        actor = detect_actor(target)
    conditioning = conditioning_for(profile, depth=depth, actor=actor)
    flash: dict = {}
    if Capability.FLASH_CAPITAL in profile.capabilities:
        # The profile declares that the actor can borrow, so the search funds it:
        # a capital-gated attack is invisible to a search that measures profit
        # against the attacker's own wallet (the Morpho/SynFutures shape).
        from ..value.flash import flash_bundles

        # A capital attack is a *bundle*: borrow, move, extract, repay. Three
        # steps cannot express it, so the flash search gets the bundle bound even
        # when the profile's own transaction scope is tighter.
        flash = flash_bundles(target, depth=max(4, conditioning.max_depth),
                              actor=actor, budget=max_sequences).to_dict()
    certificate = certify(target, CertifyConfig(
        max_depth=conditioning.max_depth,
        max_sequences=max_sequences,
        price_findings=price_findings,
        actor_filter=conditioning.actor_filter,
        actor=conditioning.actor,
    ))
    witnesses: list[Witness] = []
    for violation in certificate.violations:
        sequence = [dict(step) for step in violation["minimal_sequence"]]
        broke, error = replay(target, sequence, violation["invariant_id"])
        witnesses.append(Witness(
            invariant_id=violation["invariant_id"],
            sequence=sequence,
            length=int(violation.get("length", len(sequence))),
            reachable_by_attacker=sequence_reachable_by_attacker(
                target, [AttackStep(**s) for s in sequence], actor),
            reproducible=broke,
            replay_error=error,
        ))
    return ProfileSearch(conditioning, certificate, witnesses, flash)
