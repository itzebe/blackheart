"""Mint a bug class the target's own algebra implies -- no catalogue, no incident.

Every other detector in this repository starts from something that already
exists: a described class, a registered vulnerable/guarded pair, an incident, a
human-written invariant. This module starts from the **state the code keeps** and
manufactures laws over it, then asks whether the code obeys its own laws.

Two ideas make an undescribed class findable:

1. **The law space is generated, not enumerated.** Laws are built by instantiating
   templates over the field families the snapshot actually has -- every ordered
   pair of quantities, every operation whose name claims to move one. A target
   with twelve quantities yields hundreds of laws nobody wrote down.
2. **Agreement is the oracle.** For a law scoped to a class of operations (a
   payout, a credit, a mutation), the code is its own reference: if every
   `withdraw`-like operation keeps the law and one does not, that one is the
   candidate -- a class defined by the outlier, not by a description.

What this does *not* do is imagine a defect with no trace in the code. Nothing
can. What it does is remove the last place a human had to be first: the class
never has to exist in a catalogue for the engine to find it, and the category is
looked up **after** the find, never before it.
"""

from __future__ import annotations

import copy
import itertools
from functools import partial
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from ..invariants.engine import Target
from .discover import _flatten, _param_sets, _probe_states

#: Operation-name families whose claim about the state is part of the law.
PAYOUT = ("withdraw", "claim", "pay", "payout", "redeem", "sweep", "collect",
          "liquidate", "exit", "unstake", "burn")

#: Cash-like families: the thing a claim is paid out of.
CASH_LEAVES = ("__balance__", "__ether__")


@dataclass(frozen=True)
class Law:
    """A law over the model's own fields, with the template that produced it."""

    template: str
    families: tuple[str, ...]
    text: str
    check: Callable[[dict], bool]
    #: When set, the law only binds operations in this name family.
    scope: str = ""
    #: ``decrease``/``increase`` judge the *transition*; ``""`` judges the state.
    transition: str = ""
    #: The law must hold on the rest state to be a law of this code at all.
    holds_at_rest: bool = True
    #: The flattened state keys the law reads (empty: the law reads ``check``).
    keys: tuple[str, ...] = ()

    def class_id(self, outlier: str = "") -> str:
        base = f"{self.template}:{'~'.join(self.families)}"
        return f"{base}@{outlier}" if outlier else base


@dataclass
class MintedClass:
    """A class minted from structure, and what the code did with it."""

    law: Law
    status: str                      # HELD / OUTLIER / BROKEN / UNVERIFIED
    outlier: str = ""
    witness: tuple[dict, ...] = ()
    evidence: str = ""
    note: str = ""
    kind: str = "accounting-manipulation"

    @property
    def class_id(self) -> str:
        return self.law.class_id(self.outlier)

    def to_dict(self) -> dict:
        return {"class": self.class_id, "template": self.law.template,
                "families": list(self.law.families), "law": self.law.text,
                "status": self.status, "outlier": self.outlier,
                "kind": self.kind, "evidence": self.evidence,
                "note": self.note, "witness": list(self.witness)}


# --------------------------------------------------------------------------- #
# The state's own vocabulary
# --------------------------------------------------------------------------- #

def families(snapshot: dict) -> dict[str, tuple[str, ...]]:
    """Group the flattened state into families by its leaf name.

    ``Bank.balanceOf.a`` and ``Bank.balanceOf.b`` are one family, which is what
    turns a mapping into a quantity with a sum.
    """
    grouped: dict[str, list[str]] = {}
    for key in snapshot:
        parts = key.split(".")
        # A composed model namespaces the contract (``Bank.balanceOf.a``); a
        # single-contract model does not (``deposits.a``), and its ``__ether__``
        # is the actor's own wallet rather than the contract's balance.
        if len(parts) > 1 and parts[0][:1].isupper():
            name = f"{parts[0]}.{parts[1]}"
        else:
            name = parts[0]
        grouped.setdefault(name, []).append(key)
    return {name: tuple(sorted(keys)) for name, keys in grouped.items()}


def _bounded_by(snapshot: dict, *, a: Iterable[str], b: Iterable[str]) -> bool:
    """``a`` never exceeds ``b`` in this state."""
    return _total(snapshot, a) <= _total(snapshot, b)


def _has_total(snapshot: dict, *, keys: Iterable[str]) -> bool:
    """There is a quantity here to move."""
    return bool(_total(snapshot, keys))


def _total(snapshot: dict, keys: Iterable[str]) -> int:
    total = 0
    for key in keys:
        value = snapshot.get(key, 0)
        if isinstance(value, bool):
            value = int(value)
        if isinstance(value, int):
            total += value
    return total


def _is_cash(name: str) -> bool:
    return any(leaf in name for leaf in CASH_LEAVES)


def _named(op: str, words: Iterable[str]) -> bool:
    tail = op.rsplit(".", 1)[-1].lower()
    return any(word in tail for word in words)


# --------------------------------------------------------------------------- #
# Hypotheses: laws manufactured from the fields the target keeps
# --------------------------------------------------------------------------- #

def denominated(ledger_keys: tuple[str, ...], cash_keys: tuple[str, ...],
                observations: Iterable["_Observation"]) -> bool:
    """Did these two quantities ever move by the same amount, both ways?

    This is the rule the ``coverage`` relation already uses, and it is what keeps
    the law space honest: a swept model input or a counter will never move by the
    same amount as the contract's cash, so pairing it with cash mints a law that
    fires on correct code. Only a pair that is *denominated in the same unit* can
    carry a funding law.
    """
    up = down_x = down_y = False
    for observation in observations:
        delta_l = _total(observation.after, ledger_keys) - _total(observation.before, ledger_keys)
        delta_c = _total(observation.after, cash_keys) - _total(observation.before, cash_keys)
        if not delta_l or delta_l != delta_c:
            continue
        if delta_l > 0:
            up = True
        else:
            down_x = down_y = True
        if up and down_x and down_y:
            return True
    # one direction is enough evidence of a shared unit; both is stronger
    return up or down_x


def hypothesise(observed: dict, *, nonzero: frozenset[str] = frozenset(),
                observations: Iterable["_Observation"] = (),
                cap: int = 96) -> list[Law]:
    """Instantiate law templates over the field families the code actually has.

    ``observed`` is the union of every state the probe reached, because an empty
    mapping does not appear in the rest state: reading families from the rest
    state alone missed the very ledger the bug lives in.
    """
    fams = families(observed)
    laws: list[Law] = []

    # A composed model namespaces by contract; a single-contract model has one
    # namespace, so its fields must still be compared with each other.
    by_contract: dict[str, list[str]] = {}
    for name in fams:
        namespace = name.split(".", 1)[0] if "." in name else ""
        by_contract.setdefault(namespace, []).append(name)

    # 1. A ledger is bounded by the cash that backs it, and is held only while
    #    that cash is held. This is the funding law, and it needs no name list.
    for contract, names in by_contract.items():
        # ``__ether__`` is the *actor's* wallet, not the contract's backing: an
        # actor's spending money is not what a claim is paid out of, and pairing
        # the two mints a law that fires on correct code.
        cashes = [n for n in names if _is_cash(n) and "__ether__" not in n]
        # ``__price_high__``/``__deploy__x`` are model *inputs*, never state the
        # contract keeps, so they can never be the ledger side of a law.
        ledgers = [n for n in names
                   if not _is_cash(n) and not n.split(".")[-1].startswith("__")]
        for ledger in ledgers:
            for cash in cashes:
                # Propose the law only for a pair the code actually uses: a
                # family that never held a value is not an accounting relation.
                if not (set(fams[ledger]) & nonzero or set(fams[cash]) & nonzero):
                    continue
                if not denominated(fams[ledger], fams[cash], observations):
                    continue
                laws.append(Law(
                    template="bounded-by", families=(ledger, cash),
                    text=f"`{ledger}` never exceeds the cash backing it (`{cash}`)",
                    check=partial(_bounded_by, a=fams[ledger], b=fams[cash]),
                    holds_at_rest=_total(observed, fams[ledger]) <= _total(observed, fams[cash])))

        # 2. A part never exceeds its whole: two families of the same contract
        #    whose keys nest (``vault.entries`` inside ``vault.entries.x``).
        for small, big in itertools.permutations(ledgers, 2):
            if set(fams[small]) < set(fams[big]):
                laws.append(Law(
                    template="bounded-by", families=(small, big),
                    text=f"`{small}` never exceeds the whole `{big}`",
                    check=partial(_bounded_by, a=fams[small], b=fams[big])))

    # 3. A payout moves a quantity down. Judged on the transition, because the
    #    claim is about what the operation *did*, not about the state it left.
    #    An actor's own wallet (``__ether__``) is excluded: a payout fills it.
    for name in sorted(fams):
        if "__ether__" in name:
            continue
        laws.append(Law(
            template="debit-on-payout", families=(name,), scope="payout",
            transition="decrease", keys=fams[name],
            text=f"a payout reduces `{name}`",
            check=partial(_has_total, keys=fams[name])))
    return laws[:cap]


# --------------------------------------------------------------------------- #
# Evaluation: the code is asked whether it keeps its own law
# --------------------------------------------------------------------------- #

@dataclass
class _Observation:
    op: str
    before: dict
    after: dict
    #: The actor and parameters that produced it -- they are the witness.
    actor: str = ""
    params: dict = field(default_factory=dict)


def observe(target: Target, *, limit: int = 400) -> list[_Observation]:
    """Apply every operation from several states, remembering which one moved what."""
    seen: list[_Observation] = []
    for origin in _probe_states(target):
        start = _flatten(target.snapshot(origin))
        for op in target.ops():
            for actor in op.actors:
                for params in _param_sets(op):
                    state = copy.deepcopy(origin)
                    try:
                        target.step(state, op.name, actor, dict(params))
                    except Exception:
                        continue
                    seen.append(_Observation(op=op.name, before=start,
                                             after=_flatten(target.snapshot(state)),
                                             actor=actor, params=dict(params)))
                    if len(seen) >= limit:
                        return seen
    return seen


def _scoped(law: Law, op: str) -> bool:
    if law.scope == "payout":
        return _named(op, PAYOUT)
    return True


def evaluate(law: Law, observations: Iterable[_Observation]) -> Optional[MintedClass]:
    """Did the code keep this law? The operation that did not is the candidate.

    A law that binds every operation must hold everywhere. A law scoped to a
    name family is judged by agreement: the operations that keep it are the
    reference, and the one that does not is the class. Either way the code is its
    own oracle -- nobody had to describe the defect.
    """
    relevant = [o for o in observations if _scoped(law, o.op)]
    if not relevant:
        return None
    if law.transition:
        direction = -1 if law.transition == "decrease" else 1
        broken = [o for o in relevant
                  if direction * (_total(o.after, law.keys)
                                  - _total(o.before, law.keys)) < 0]
    else:
        broken = [o for o in relevant if not law.check(o.after)]
    if not broken:
        return MintedClass(law=law, status="HELD")
    by_op: dict[str, int] = {}
    for observation in broken:
        by_op[observation.op] = by_op.get(observation.op, 0) + 1
    outlier = sorted(by_op, key=lambda name: (-by_op[name], name))[0]
    kept = sorted({o.op for o in relevant if o.op != outlier})
    example = next(o for o in broken if o.op == outlier)
    return MintedClass(
        law=law, status="OUTLIER" if kept else "BROKEN", outlier=outlier,
        witness=({"action": example.op, "actor": example.actor,
                  "params": dict(example.params)},),
        note=(f"{len(kept)} sibling operation(s) keep the law "
              f"({', '.join(kept)}) and `{outlier}` does not -- the class is "
              f"defined by the outlier, not by a description"
              if kept else "no operation keeps this law: it is a property this "
                           "code does not have, so it is a candidate, not a claim"))


def mint(target: Target, *, cap: int = 96, limit: int = 400) -> list[MintedClass]:
    """Every candidate class the target's own algebra implies."""
    observations = observe(target, limit=limit)
    observed: dict = dict(_flatten(target.snapshot(target.reset())))
    nonzero: set[str] = set()
    for observation in observations:
        for key, value in observation.after.items():
            observed[key] = value
            if value:
                nonzero.add(key)
    laws = hypothesise(observed, nonzero=frozenset(nonzero),
                       observations=observations, cap=cap)
    minted: list[MintedClass] = []
    for law in laws:
        verdict = evaluate(law, observations)
        if verdict is not None and verdict.status in ("OUTLIER", "BROKEN"):
            minted.append(verdict)
    return minted


def render(minted: Iterable[MintedClass]) -> str:
    rows = list(minted)
    if not rows:
        return ("no class minted: the code keeps every law its own state implies "
                "(a bounded negative over the laws tested, never a clean target)")
    lines = [f"{len(rows)} class(es) minted from the model's own algebra:"]
    for row in rows:
        lines.append(f"  {row.status:8s} {row.class_id}")
        lines.append(f"           law: {row.law.text}")
        if row.outlier:
            lines.append(f"           outlier: {row.outlier}")
        if row.note:
            lines.append(f"           {row.note}")
    return "\n".join(lines)
