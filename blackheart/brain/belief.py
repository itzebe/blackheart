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
    "solvency", "conservation", "outflow", "ether", "ether-solvency", "cap",
    "unique-binding", "role-authorization", "allowance-consumption",
    "reserve-backing", "vault-accounting", "share-issuance",
)

#: Every family name the repository derives. An invariant id is either
#: ``<family>:<detail>`` (the invariant engine's own models) or
#: ``<contract>:<family>:<detail>`` (a source model, whose state is per contract),
#: so the family is the first segment that is one of these -- never ``parts[1]``,
#: which reads a source model's ``<contract>`` prefix as a family.
FAMILIES = tuple(sorted(set(VALUE_KINDS) | {
    "authorization", "stale-rate-settlement", "reentrancy", "liveness",
    "nonneg", "monotone", "invariance", "ordering", "supply",
}))


def family_of(inv_id: str) -> str:
    """The invariant family of an id, in either spelling; ``""`` when unknown."""
    for part in inv_id.split(":")[:2]:
        if part in FAMILIES:
            return part
    return ""


def _ops(model: Any) -> tuple:
    """The operations a target offers, under either model protocol.

    A source model exposes ``op_models`` (a method); a registered model exposes
    ``ops()`` from the invariant engine's ``Target`` protocol. Both are read, so a
    calibration over the registry measures the same belief a source tree yields.
    """
    for attribute in ("op_models", "ops"):
        value = getattr(model, attribute, None)
        if value is None:
            continue
        return tuple(value() if callable(value) else value)
    return ()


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
    #: The asset-carrying fields the reset state actually holds, classified by
    #: structure (``value.classify_field``), never by a list of names in a comment.
    assets: tuple[str, ...] = ()
    liabilities: tuple[str, ...] = ()
    #: The claims the reset state records, summed. Reported beside a decision, not
    #: multiplied into it: a raw magnitude would let one huge vault starve every
    #: other option.
    claim_magnitude: int = 0
    #: The full coverage ledger, kept so invention can profile it without a
    #: second pass over the tree.
    coverage: dict = field(default_factory=dict)

    @property
    def asset_families(self) -> int:
        return len(self.assets) + len(self.liabilities)

    @property
    def exposure(self) -> float:
        """The stake a decision uses, bounded so one target cannot starve the rest.

        It is a declared weight over *measured* structure: derived invariants that
        name a movable quantity, plus the asset families the reset state holds.
        """
        return 1.0 + min(self.value_paths, 4) + min(self.asset_families, 2)

    @property
    def value_paths(self) -> int:
        return sum(1 for inv in self.invariants if family_of(inv) in VALUE_KINDS)

    @property
    def families(self) -> tuple[str, ...]:
        return tuple(sorted({f for f in map(family_of, self.invariants) if f}))

    @property
    def value_bearing(self) -> bool:
        """A model can move value if an invariant names a quantity *or* the reset
        state holds an asset/liability field.

        The second half matters for the invariant engine's own models, whose
        invariant ids are names (``reserve-covers-claims``) rather than the source
        model's ``contract:family:...`` ids: reading only the ids refused every
        value engine on a value model.
        """
        return self.value_paths > 0 or bool(self.assets or self.liabilities)

    def kinds(self) -> tuple[str, ...]:
        return self.families

    def to_dict(self) -> dict:
        return {
            "source": self.source, "language": self.language,
            "contracts": list(self.contracts), "operations": self.operations,
            "invariants": list(self.invariants), "complete": self.complete,
            "gaps": [dict(g) for g in self.gaps], "leads": list(self.leads),
            "value_paths": self.value_paths, "signature": self.signature,
            "assets": list(self.assets), "liabilities": list(self.liabilities),
            "claim_magnitude": self.claim_magnitude,
            "exposure": round(self.exposure, 2),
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
        return cls.from_model(derived.target, source=source,
                              language=str(getattr(derived, "language", "") or ""),
                              scan=scan)

    @classmethod
    def from_model(cls, target: Any, *, source: str = "", language: str = "",
                   scan: bool = False) -> "Belief":
        """Read a target that is already built (a source model, or a registered
        model a calibration is measuring), so nothing is derived twice."""
        coverage = dict(getattr(target, "model_coverage", {}) or {})
        sub_targets = getattr(target, "targets", None) or {}
        if sub_targets:
            operations = sum(len(_ops(sub)) for sub in sub_targets.values())
            contracts = tuple(sorted(sub_targets))
        else:
            operations = len(_ops(target))
            contracts = (str(getattr(target, "name", "")),)
        invariants = tuple(i.inv_id for i in target.invariants())
        assets, liabilities, magnitude = _value_surface(target)
        gaps_raw = coverage.get("gap_summary") or coverage.get("gaps") or ()
        gaps = tuple(dict(g) for g in gaps_raw)
        leads: tuple[str, ...] = ()
        if scan and source:
            from ..scan import scan_tree
            report = scan_tree(source)
            leads = tuple(sorted({r for r in map(_rule_of, report.flags) if r}))
        return cls(
            source=source, language=language, contracts=contracts,
            operations=operations, invariants=invariants,
            complete=bool(coverage.get("complete", not gaps)), gaps=gaps,
            leads=leads,
            signature=_signature(language, bool(coverage.get("complete", not gaps)),
                                 invariants, operations, gaps),
            assets=assets, liabilities=liabilities, claim_magnitude=magnitude,
            coverage=coverage,
        )


def _flatten(snapshot: dict) -> dict:
    """One flat field map, whether the model is single or composed.

    A composed target's snapshot nests per contract (``{"Bank": {...}}``); the
    value engine reads it flat, so the belief does too.
    """
    flat: dict = {}
    for key, value in (snapshot or {}).items():
        if isinstance(value, dict) and value and all(isinstance(v, dict) for v in value.values()):
            for inner, inner_value in value.items():
                flat[f"{key}.{inner}"] = inner_value
        else:
            flat[str(key)] = value
    return flat


def _magnitude(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return abs(value)
    if isinstance(value, dict):
        return sum(_magnitude(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return sum(_magnitude(v) for v in value)
    return 0


def _value_surface(target: Any) -> tuple[tuple[str, ...], tuple[str, ...], int]:
    """The asset and liability fields the reset state holds, and their magnitude.

    Read from the model's own snapshot through the universal value engine's
    classifier, so a field this repository has never seen is still classified by
    its structure. A target that cannot be snapshotted yields nothing, which is
    reported (an empty surface is a fact about the model, not a zero balance).
    """
    from ..value import FieldKind, classify_field

    reset = getattr(target, "reset", None)
    if not callable(reset):
        return (), (), 0
    try:
        state = reset()
        value_snapshot = getattr(target, "value_snapshot", None)
        if callable(value_snapshot):
            flat_state = _flatten(dict(value_snapshot(state)))
        else:
            flat_state = _flatten(dict(target.snapshot(state)))
    except Exception:  # noqa: BLE001 -- an unreadable state is not a value claim
        return (), (), 0
    assets: list[str] = []
    liabilities: list[str] = []
    magnitude = 0
    for name, value in sorted(flat_state.items()):
        kind = classify_field(name, value)
        if kind is FieldKind.ASSET:
            assets.append(name)
            magnitude += _magnitude(value)
        elif kind is FieldKind.LIABILITY:
            liabilities.append(name)
            magnitude += _magnitude(value)
    return tuple(assets), tuple(liabilities), magnitude


def _signature(language: str, complete: bool, invariants: tuple[str, ...],
               operations: int, gaps: tuple[dict, ...]) -> str:
    """A short, structural identity of the target's shape.

    The ledger learns per shape, not per path, so a renamed copy of the same tree
    inherits what was learned about it -- and a target whose shape really changed
    does not. It is a bucket of what the model read and derived, never a hash of
    the source text.
    """
    kinds = sorted({f for f in map(family_of, invariants) if f})
    constructs = sorted({str(g.get("construct", "") or g.get("reason", ""))
                         for g in gaps[:8]})
    bucket = 0 if operations == 0 else 1 if operations <= 5 else 2 if operations <= 20 else 3
    raw = "|".join((language, str(complete), ",".join(kinds), str(bucket),
                    ",".join(constructs)))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


__all__ = ["Belief", "BeliefUnavailable", "FAMILIES", "VALUE_KINDS",
           "family_of"]
