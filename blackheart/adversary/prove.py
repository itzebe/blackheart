"""State the negative as a theorem: no attack for *this* actor up to *this* bound.

A scanner says "I found nothing". A fuzzer says "not in this budget". Neither is
a statement an operator, a program or a reviewer can act on. This module produces
the statement they can: **no sequence of at most B transactions, over the declared
alphabet of N symbols, lets an actor with capability set C violate the declared
invariants of target T** -- or a counterexample that refutes it.

It adds no search engine. It runs ``adversary.search.search_for_profile`` (the
same bounded-exhaustive certifier every other caller uses), and it is only as
strong as that result:

* ``NO_ATTACK`` requires an *exhaustive* certificate (the whole space was
  enumerated to the bound), a reproducible witness set that is empty, and a
  declared actor -- an actor filter that silently emptied the alphabet would
  otherwise look like a proof;
* ``ATTACK`` carries the shortest reproducible counterexample, so the theorem is
  refuted with evidence;
* ``UNKNOWN`` is every other case, with the reason: a truncated space, an
  unreproducible witness, or an alphabet the actor filter emptied.

The theorem is about the **model**. Whether the model is the deployed code is the
deployment binding's job; whether the model covers the reachable surface is the
coverage ledger's job. Both are printed with the statement, never assumed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .profiles import AdversaryProfile, profile as load_profile
from .search import search_for_profile

NO_ATTACK = "NO_ATTACK"
ATTACK = "ATTACK"
UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Theorem:
    target: str
    profile: str
    capability: str
    bound: int
    alphabet: int
    sequences: int
    verdict: str
    witness: Optional[dict] = None
    reason: str = ""

    @property
    def proved(self) -> bool:
        return self.verdict == NO_ATTACK

    def statement(self) -> str:
        """The theorem in one sentence, with the model it is about."""
        scope = (f"an actor with capability {{{self.capability}}} and a "
                 f"{self.bound}-transaction bound")
        if self.verdict == NO_ATTACK:
            return (f"NO ATTACK: no sequence of at most {self.bound} transaction(s) "
                    f"over the declared alphabet ({self.alphabet} symbol(s), "
                    f"{self.sequences} sequence(s) enumerated) lets {scope} "
                    f"violate a declared invariant of {self.target}. This is a "
                    f"theorem about the model, not about a deployment.")
        if self.verdict == ATTACK and self.witness:
            sequence = " -> ".join(
                f"{s.get('actor')}:{s.get('action')}" for s in self.witness.get("sequence", []))
            return (f"ATTACK: {scope} breaks "
                    f"{self.witness.get('invariant_id')} on {self.target} in "
                    f"{self.witness.get('length')} step(s): {sequence}")
        return f"UNKNOWN: {self.reason}"

    def line(self) -> str:
        return self.statement()

    def to_dict(self) -> dict:
        return {"target": self.target, "profile": self.profile,
                "capability": self.capability, "bound": self.bound,
                "alphabet": self.alphabet, "sequences": self.sequences,
                "verdict": self.verdict, "witness": self.witness,
                "reason": self.reason, "statement": self.statement()}


def _capabilities(profile: AdversaryProfile) -> str:
    caps = sorted(getattr(capability, "value", str(capability))
                  for capability in getattr(profile, "capabilities", ()) or ())
    return ", ".join(caps) if caps else "none declared"


def prove_no_attack(target: Any, profile_name: str, *, depth: Optional[int] = None,
                    actor: str = "",
                    max_sequences: int = 200_000) -> Theorem:
    """Run the profile's search and state its result as a bounded theorem."""
    try:
        profile = load_profile(profile_name)
    except (KeyError, ValueError):
        return Theorem(getattr(target, "name", "target"), profile_name, "", 0, 0,
                       0, UNKNOWN, reason=f"unknown adversary profile {profile_name!r}")
    result = search_for_profile(target, profile, depth=depth, actor=actor or None,
                                max_sequences=max_sequences)
    certificate = result.certificate
    conditioning = result.conditioning
    capability = _capabilities(profile)
    target_name = getattr(target, "name", "target")

    def theorem(verdict: str, *, witness: Optional[dict] = None,
                reason: str = "") -> Theorem:
        return Theorem(target=target_name, profile=conditioning.profile,
                       capability=capability, bound=conditioning.max_depth,
                       alphabet=certificate.alphabet_size,
                       sequences=certificate.sequences_tested,
                       verdict=verdict, witness=witness, reason=reason)
    witnesses = [w for w in result.witnesses if w.reproducible]
    if witnesses:
        first = witnesses[0]
        return theorem(ATTACK, witness={
            "invariant_id": first.invariant_id,
            "sequence": list(first.sequence),
            "length": first.length,
            "attacker_reachable": first.reachable_by_attacker,
        }, reason="a reproducible counterexample refutes the theorem")
    unreproducible = [w for w in result.witnesses if not w.reproducible]
    if unreproducible:
        return theorem(UNKNOWN, reason=(
            f"{len(unreproducible)} witness(es) did not reproduce on a fresh "
            f"state, so neither the attack nor its absence is established"))
    if certificate.alphabet_size == 0:
        return theorem(UNKNOWN, reason=(
            "the actor filter emptied the alphabet; an empty search is not a proof"))
    if not certificate.exhaustive:
        return theorem(UNKNOWN, reason=(
            f"the space was not exhaustively enumerated (complete to depth "
            f"{certificate.complete_to_depth} of {conditioning.max_depth}); "
            f"a bounded negative is not a theorem"))
    return theorem(NO_ATTACK, reason="exhaustive and no witness")
