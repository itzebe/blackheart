"""What the engine knows about a target -- and nothing it has not observed.

A planner that reasons from a guess is a to-do list with better prose. Every
field of a :class:`Belief` is read from a module that ran: the model the
synthesiser built, the coverage ledger it carried, the invariants it derived,
the leads the scanner raised. A tree with no model has no belief, and
:meth:`Belief.observe` raises :class:`BeliefUnavailable` rather than returning an
empty one that would read as clean.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from ..ingest.source_model import ModelNotDerivable, derive_model_target

#: Invariant families that name a quantity an attacker can move. Used to rank a
#: target's exposure (a target with value outranks one with none) -- never as a
#: verdict about either.
VALUE_KINDS = (
    "solvency", "conservation", "outflow", "ether", "cap",
    "unique-binding", "role-authorization", "allowance-consumption",
    "reserve-backing", "vault-accounting", "share-issuance",
)


def _ops(model: Any) -> tuple:
    """The operations a target offers, whether it exposes them as a method or
    a property (it is a method on ``SynthesizedTarget``)."""
    value = getattr(model, "op_models", ())
    return tuple(value() if callable(value) else value)


class BeliefUnavailable(RuntimeError):
    """The tree yielded no model, so there is nothing to reason about."""


def _rule_of(flag: Any) -> str:
    for name in ("rule", "rule_id", "key", "id"):
        value = getattr(flag, name, None) or (flag.get(name) if isinstance(flag, dict) else None)
        if value:
            return str(value)
    return ""


@dataclass(frozen=True)
class Belief:
    """The state of knowledge a run starts from. Immutable, and auditable."""

    source: str
    language: str
    contracts: tuple[str, ...]
    operations: int
    invariants: tuple[str, ...]
    complete: bool
    gaps: tuple[dict, ...]
    leads: tuple[str, ...]
    signature: str
    #: The full coverage ledger, kept so invention can profile it without a
    #: second pass over the tree.
    coverage: dict = field(default_factory=dict)

    @property
    def value_paths(self) -> int:
        count = 0
        for inv in self.invariants:
            parts = inv.split(":")
            if len(parts) >= 2 and parts[1] in VALUE_KINDS:
                count += 1
        return count

    @property
    def value_bearing(self) -> bool:
        return self.value_paths > 0

    def kinds(self) -> tuple[str, ...]:
        return tuple(sorted({i.split(":")[1] for i in self.invariants
                             if i.count(":") >= 1}))

    def to_dict(self) -> dict:
        return {
            "source": self.source, "language": self.language,
            "contracts": list(self.contracts), "operations": self.operations,
            "invariants": list(self.invariants), "complete": self.complete,
            "gaps": [dict(g) for g in self.gaps], "leads": list(self.leads),
            "value_paths": self.value_paths, "signature": self.signature,
        }

    @classmethod
    def observe(cls, source: str, *, contract: str = "",
                scan: bool = True, derived: Any = None) -> "Belief":
        """Read what the engines produced. ``derived`` reuses a model a caller
        already built, so a deliberation does not derive one twice (a real tree
        can take seconds to model)."""
        if derived is None:
            try:
                derived = derive_model_target(source, contract=contract)
            except ModelNotDerivable as exc:
                raise BeliefUnavailable(str(exc)) from exc
        target = derived.target
        coverage = dict(getattr(target, "model_coverage", {}) or {})
        sub_targets = getattr(target, "targets", None) or {}
        if sub_targets:
            operations = sum(len(_ops(sub)) for sub in sub_targets.values())
            contracts = tuple(sorted(sub_targets))
        else:
            operations = len(_ops(target))
            contracts = (str(getattr(target, "name", "")),)
        invariants = tuple(i.inv_id for i in target.invariants())
        gaps_raw = coverage.get("gap_summary") or coverage.get("gaps") or ()
        gaps = tuple(dict(g) for g in gaps_raw)
        leads: tuple[str, ...] = ()
        if scan:
            from ..scan import scan_tree
            report = scan_tree(source)
            leads = tuple(sorted({r for r in map(_rule_of, report.flags) if r}))
        return cls(
            source=source, language=str(getattr(derived, "language", "") or ""),
            contracts=contracts, operations=operations, invariants=invariants,
            complete=bool(coverage.get("complete", not gaps)), gaps=gaps,
            leads=leads,
            signature=_signature(str(getattr(derived, "language", "") or ""),
                                 bool(coverage.get("complete", not gaps)),
                                 invariants, operations, gaps),
            coverage=coverage,
        )


def _signature(language: str, complete: bool, invariants: tuple[str, ...],
               operations: int, gaps: tuple[dict, ...]) -> str:
    """A short, structural identity of the target's shape.

    The ledger learns per shape, not per path, so a renamed copy of the same tree
    inherits what was learned about it -- and a target whose shape really changed
    does not. It is a bucket of what the model read and derived, never a hash of
    the source text.
    """
    kinds = sorted({i.split(":")[1] for i in invariants if i.count(":") >= 1})
    constructs = sorted({str(g.get("construct", "") or g.get("reason", ""))
                         for g in gaps[:8]})
    bucket = 0 if operations == 0 else 1 if operations <= 5 else 2 if operations <= 20 else 3
    raw = "|".join((language, str(complete), ",".join(kinds), str(bucket),
                    ",".join(constructs)))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


__all__ = ["Belief", "BeliefUnavailable", "VALUE_KINDS"]
