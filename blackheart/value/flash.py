"""Unlimited temporary capital, repaid in the same transaction.

This is the primitive the Morpho/SynFutures class needs and the engine was
missing: an actor with $7 borrows $284,924,430 with no collateral, moves a
protocol's price with it, drains a share of the protocol's backing, and repays
the loan in the same second. Absolute revenue from that attack is bounded by the
protocol's liquidity, not by the attacker's wallet, so a search that measures
profit against the attacker's own capital cannot find it.

The primitive is deliberately **mechanism-agnostic**. It does not model a lending
pool, an AMM, an oracle or a bot; it gives the actor `C` units of the target's
own value for the duration of one atomic bundle, records the obligation
`C * (1 + fee)`, and asks whether the bundle ends with the actor holding enough to
repay it. Everything else -- the swap that moves the price, the claim that reads
it, the vault that pays out -- is the target's own modelled operations. That is
what makes it universal: any target whose snapshot carries a per-actor asset
family can be funded, and a target that carries none is `UNMODELLED`, never
assumed to be immune.

Three rules keep it honest:

* **The actor's own funds are measured, not assumed.** The bundle is evaluated
  from a state where the attacker holds only what the model seeds it with; the
  report carries `attacker_capital` beside `borrowed`, so "$7 and $284M" is a
  printed fact rather than an inference.
* **The loan is repaid before profit is counted.** `net = end_value - debt`, and a
  bundle that cannot repay is `UNPROFITABLE` even if it ends with more value than
  it started with.
* **A bounded miss is not a clean target.** Depth, parameter grid and the capital
  ladder are printed, and a search that stopped at its budget is `INCOMPLETE`.
"""

from __future__ import annotations

import copy
import itertools

from dataclasses import dataclass, field
from typing import Any, Optional

from . import FieldKind, classify_field, is_attacker_actor

#: Fee on the borrowed capital, in basis points. Morpho's flash loans are free in
#: the ordinary case; the primitive defaults to zero and the report prints it.
DEFAULT_FEE_BPS = 0

#: How many borrowed-capital candidates to try, and how deep a bundle may run.
MAX_CAPITALS = 8
DEFAULT_DEPTH = 3
#: Bundles one run may evaluate. A sweep visits every pair, so an unbounded
#: product would make the corpus hang instead of reporting a bound.
DEFAULT_BUDGET = 200_000

PROFITABLE = "PROFITABLE"
UNPROFITABLE = "UNPROFITABLE"
INFEASIBLE = "INFEASIBLE"
UNMODELLED = "UNMODELLED"
INCOMPLETE = "INCOMPLETE"


@dataclass
class FlashBundle:
    """One sequence an actor with no capital could run on borrowed funds."""

    sequence: tuple[tuple[str, str, tuple], ...] = ()
    borrowed: int = 0
    debt: int = 0
    start_value: int = 0
    end_value: int = 0
    net: int = 0
    #: Assets the bundle still holds besides the borrowed one. A flash bundle
    #: must end flat: valuing another token at the price the bundle itself moved
    #: is how a loss reads as a profit.
    unrealised: dict[str, int] = field(default_factory=dict)
    broken: tuple[str, ...] = ()
    status: str = UNPROFITABLE
    detail: str = ""

    def to_dict(self) -> dict:
        return {"sequence": [[op, actor, dict(params)] for op, actor, params in self.sequence],
                "borrowed": self.borrowed, "debt": self.debt,
                "start_value": self.start_value, "end_value": self.end_value,
                "net": self.net, "unrealised": dict(self.unrealised),
                "broken": list(self.broken),
                "status": self.status, "detail": self.detail}


@dataclass
class FlashReport:
    target: str
    actor: str = "attacker"
    fee_bps: int = DEFAULT_FEE_BPS
    own_capital: int = 0
    backing: int = 0
    capitals_tried: tuple[int, ...] = ()
    depth: int = DEFAULT_DEPTH
    scenarios: int = 0
    status: str = INFEASIBLE
    best: Optional[FlashBundle] = None
    bundles: list[FlashBundle] = field(default_factory=list)
    note: str = ""

    @property
    def extractable_fraction(self) -> float:
        """The best net profit as a fraction of the protocol's modelled backing."""
        if not self.best or self.backing <= 0:
            return 0.0
        return self.best.net / self.backing

    def to_dict(self) -> dict:
        return {"target": self.target, "actor": self.actor, "status": self.status,
                "own_capital": self.own_capital, "backing": self.backing,
                "fee_bps": self.fee_bps, "depth": self.depth,
                "capitals_tried": list(self.capitals_tried),
                "scenarios": self.scenarios,
                "extractable_fraction": round(self.extractable_fraction, 4),
                "best": self.best.to_dict() if self.best else None,
                "bundles": [b.to_dict() for b in self.bundles],
                "note": self.note}


# --------------------------------------------------------------------------- #
# The target's value surface
# --------------------------------------------------------------------------- #

def _flatten(snapshot: dict) -> dict:
    flat: dict = {}

    def walk(prefix: str, value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                walk(f"{prefix}.{key}" if prefix else str(key), child)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            flat[prefix] = int(value)

    for key, value in snapshot.items():
        walk(str(key), value)
    return flat


def _flat(target: Any, state: Any) -> dict:
    """The flat value view; a composed target nests per contract."""
    reader = getattr(target, "value_snapshot", None) or target.snapshot
    return dict(reader(state))


#: The scalar an asset ledger pairs with. A contract that carries one is the
#: token the actor actually holds; a mapping without one is a *claim* the actor
#: is owed, and crediting borrowed capital there would invent a deposit.
_SUPPLY_SCALARS = ("totalsupply", "total_shares", "totalshares", "supply", "total")


def _ledger_contracts(snapshot: dict) -> set[str]:
    return {name.rsplit(".", 1)[0] for name, value in snapshot.items()
            if isinstance(value, int) and not isinstance(value, bool)
            and name.rsplit(".", 1)[-1].lower() in _SUPPLY_SCALARS}


def _actor_fields(target: Any, snapshot: dict, actor: str) -> tuple[str, ...]:
    """The asset ledgers the actor's borrowed capital can land in.

    A flash loan is denominated in the protocol's own asset, so it must land in
    an **asset ledger** -- a per-actor map that a supply scalar pairs with --
    never in a claim mapping: crediting `balances[attacker]` of a bank would
    invent a deposit that no token backs, and the bundle would then "repay"
    itself out of value that never existed. A target with no such ledger is
    reported UNMODELLED rather than funded by guesswork.
    """
    asset_fields = [(name, value) for name, value in snapshot.items()
                    if isinstance(value, dict)
                    and classify_field(name, value) is FieldKind.ASSET]
    owned = tuple(name for name, value in asset_fields if actor in value)
    if owned:
        return owned
    ledgers = _ledger_contracts(snapshot)
    return tuple(name for name, _v in asset_fields
                 if name.rsplit(".", 1)[0] in ledgers)


def _holdings(target: Any, state: Any, actor: str) -> dict[str, int]:
    snapshot = _flat(target, state)
    return {name: int(snapshot.get(name, {}).get(actor, 0))
            for name in _actor_fields(target, snapshot, actor)}


def _value_of(target: Any, state: Any, actor: str, field_name: str = "") -> int:
    holdings = _holdings(target, state, actor)
    if field_name:
        return holdings.get(field_name, 0)
    return sum(holdings.values())


def _entry(state: Any, name: str) -> Any:
    """Resolve a (possibly contract-qualified) field in either state shape.

    A single-contract model keeps fields as attributes, a composed one keeps
    each contract's fields in a nested mapping while the *flat* snapshot names
    them ``Contract.field``. Reading only the attribute form made the credit a
    silent no-op on every composed target.
    """
    if not isinstance(state, dict):
        return getattr(state, name, None)
    if name in state:
        return state[name]
    if "." in name:
        head, _, tail = name.rpartition(".")
        sub = state.get(head)
        if isinstance(sub, dict):
            return sub.get(tail)
    return None


def _credit(target: Any, state: Any, actor: str, amount: int,
            field_name: str = "") -> bool:
    """Credit ``amount`` into every asset field the actor owns, or refuse.

    The credit goes to the first asset field that already names the actor; a
    target whose asset field is an empty map (the actor has not deposited yet)
    cannot be credited without inventing a field, so it is refused rather than
    guessed at.
    """
    snapshot = _flat(target, state)
    fields = _actor_fields(target, snapshot, actor)
    if field_name:
        fields = tuple(f for f in fields if f == field_name) or fields
    if not fields:
        return False
    credited = False
    for name in fields:
        entry = _entry(state, name)
        if isinstance(entry, dict):
            entry[actor] = int(entry.get(actor, 0)) + amount
            credited = True
    return credited


def _backing(target: Any, state: Any) -> int:
    """The protocol's own value: the liquidity an attack can actually take."""
    snapshot = _flat(target, state)
    total = 0
    for name, value in snapshot.items():
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            kind = classify_field(name, value)
            if kind is FieldKind.PROTOCOL:
                total += int(value)
    return total


def _param_values(op: Any, capital: int) -> list[dict]:
    """Parameter sets for one operation, including capital-scaled ones.

    The declared domain is kept, then the borrowed capital is offered at full,
    half and unit size, because an attack funded by ``C`` typically sizes its
    trade at ``C`` and its deposit at a fraction of it.
    """
    domain = getattr(op, "param_domain", None) or {}
    names = list(domain)
    if not names:
        return [{}]
    ladder = [0, 1, capital, capital // 2] if capital else [0, 1]
    sets: list[dict] = []
    # The capital ladder sizes a trade; the declared domain sizes everything the
    # author parameterised. Passing the declared list itself as a value (rather
    # than one of its members) made every bundle fail inside the target.
    for value in ladder:
        sets.append({name: value for name in names})
    for values in zip(*[list(domain[name]) or [0] for name in names]):
        sets.append(dict(zip(names, values)))
    return sets


def _capitals(target: Any, state: Any) -> list[int]:
    """Candidate loan sizes, derived from the protocol's own magnitudes.

    The absolute revenue is bounded by the protocol's liquidity, so the ladder is
    built from the target's own numbers: its backing, and the largest declared
    parameter. A loan far above the backing buys nothing, and a loan far below it
    cannot move the price, so the ladder brackets the interesting region.
    """
    backing = _backing(target, state)
    values = {0, 1}
    if backing > 0:
        values.update({backing, max(1, backing // 2), max(1, backing // 10), backing * 2})
    for op in target.ops():
        for name, declared in (getattr(op, "param_domain", None) or {}).items():
            candidates = declared if isinstance(declared, (list, tuple)) else [declared]
            for value in candidates:
                if isinstance(value, int) and value > 0:
                    values.add(value)
    ordered = sorted(v for v in values if v >= 0)
    return tuple(ordered[:MAX_CAPITALS])


def _broken(target: Any, state: Any) -> tuple[str, ...]:
    """Invariants that fail here. ``None`` (unevaluable) is not a failure.

    The field was read as ``invariant_id`` and the spec carries ``inv_id``, so an
    ``AttributeError`` was swallowed by the guard and **no** bundle ever read as
    broken -- the search then reported the whole class INFEASIBLE on a model that
    drains in four steps.
    """
    broken = []
    for spec in target.invariants():
        try:
            outcome = spec.evaluate(state)
        except Exception:
            continue
        if outcome is False:
            broken.append(spec.inv_id)
    return tuple(broken)


# --------------------------------------------------------------------------- #
# The search
# --------------------------------------------------------------------------- #

def flash_bundles(target: Any, *, actor: str = "", depth: int = DEFAULT_DEPTH,
                  fee_bps: int = DEFAULT_FEE_BPS,
                  capitals: Optional[tuple[int, ...]] = None,
                  budget: int = DEFAULT_BUDGET) -> FlashReport:
    """Search the actor's own atomic bundles, funded by an unlimited loan.

    The bundle is the attacker's whole transaction: the loan is credited before
    the first step and must be repaid from the actor's own holdings after the
    last. Only the actor's own operations are composed -- a flash borrower has one
    transaction and cannot wait for another user's call -- which is why the
    sequence is the same "own operations" bundle the adversary profiles already
    define, now with the capital they assume.
    """
    name = getattr(target, "name", "target")
    actors = {a for op in target.ops() for a in op.actors}
    chosen = actor or next((a for a in sorted(actors) if is_attacker_actor(a)),
                           sorted(actors)[0] if actors else "")
    report = FlashReport(target=name, actor=chosen, fee_bps=fee_bps, depth=depth)

    root = target.reset()
    snapshot = _flat(target, root)
    if not _actor_fields(target, snapshot, chosen):
        report.status = UNMODELLED
        report.note = (f"the model carries no per-actor asset family for {chosen!r}, "
                       "so borrowed capital has nowhere to land")
        return report

    holdings = _holdings(target, root, chosen)
    loan_field = next((f for f in holdings), "")
    report.own_capital = int(holdings.get(loan_field, 0)) if loan_field else 0
    report.backing = _backing(target, root)
    ladder = capitals if capitals is not None else _capitals(target, root)
    report.capitals_tried = tuple(ladder)

    ops = [op for op in target.ops() if chosen in op.actors]

    def walk(state: Any, sequence: list, capital: int, depth_left: int) -> None:
        """Depth-first, pruned: a step that reverts ends its branch.

        Enumerating full products first and discarding the failures spent the
        whole budget on branches a single failed transfer already refutes; a
        four-step drain was reported `INCOMPLETE` on a model that drains in four
        steps. The prefix is therefore executed as it is built.
        """
        nonlocal report
        if report.scenarios >= budget:
            return
        if sequence:
            end_holdings = _holdings(target, state, chosen)
            end_value = int(end_holdings.get(loan_field, 0))
            debt = capital * (10000 + fee_bps) // 10000
            broken = _broken(target, state)
            if broken:
                net = end_value - debt - report.own_capital
                open_positions = {name: end_holdings.get(name, 0) - start_holdings.get(name, 0)
                                  for name in end_holdings
                                  if name != loan_field
                                  and end_holdings.get(name, 0) != start_holdings.get(name, 0)}
                bundle = FlashBundle(
                    sequence=tuple(sequence), borrowed=capital, debt=debt,
                    start_value=report.own_capital, end_value=end_value, net=net,
                    unrealised=open_positions, broken=broken)
                if open_positions:
                    bundle.status = UNPROFITABLE
                    bundle.detail = ("the bundle still holds "
                                     f"{', '.join(sorted(open_positions))}: its value "
                                     "would be realised at a price the bundle moved")
                elif net > 0:
                    bundle.status = PROFITABLE
                    bundle.detail = ("the bundle repays the loan and keeps "
                                     f"{net} of the protocol's value")
                else:
                    bundle.status = UNPROFITABLE
                    bundle.detail = "an invariant breaks but the loan is not repaid"
                report.bundles.append(bundle)
                if report.best is None or bundle.net > report.best.net:
                    report.best = bundle
        if depth_left <= 0:
            return
        for op in ops:
            for values in _param_values(op, capital):
                if report.scenarios >= budget:
                    return
                child = copy.deepcopy(state)
                try:
                    target.step(child, op.name, chosen, dict(values))
                except Exception:
                    report.scenarios += 1
                    continue
                report.scenarios += 1
                sequence.append((op.name, chosen, tuple(sorted(values.items()))))
                walk(child, sequence, capital, depth_left - 1)
                sequence.pop()

    truncated = False
    for capital in ladder:
        for length in range(1, depth + 1):
            state = copy.deepcopy(root)
            if capital and not _credit(target, state, chosen, capital, loan_field):
                continue
            start_holdings = _holdings(target, state, chosen)
            walk(state, [], capital, length)
        if report.scenarios >= budget:
            truncated = True
            break

    report.bundles.sort(key=lambda bundle: bundle.net, reverse=True)
    report.bundles = report.bundles[:12]
    # A found bundle outranks the budget that stopped the search: reporting
    # INCOMPLETE after a profitable bundle was already recorded hid a witness
    # behind a truncation notice.
    if report.best and report.best.status == PROFITABLE:
        report.status = PROFITABLE
    elif report.bundles:
        report.status = UNPROFITABLE
    elif truncated:
        report.status = INCOMPLETE
    else:
        report.status = INFEASIBLE
    report.note = (f"searched {report.scenarios} bundles at depth {depth}, loans "
                   f"{list(ladder)}, fee {fee_bps} bps; the absolute revenue is "
                   f"bounded by the protocol's backing ({report.backing}), and an "
                   f"own-capital of {report.own_capital} is what the attacker held")
    if truncated and report.status != PROFITABLE:
        report.note += (f"; the search stopped at its {budget}-bundle budget, so it "
                        "is a bounded miss, not a clean target")
    return report


def render(report: FlashReport) -> str:
    lines = [f"flash: {report.target} -- {report.status}",
             f"  attacker capital {report.own_capital}, borrowed ladder "
             f"{list(report.capitals_tried)}, backing {report.backing}, "
             f"fee {report.fee_bps} bps"]
    if report.best:
        best = report.best
        seq = " -> ".join(op for op, _actor, _params in best.sequence)
        lines.append(f"  best: borrow {best.borrowed} -> {seq} -> repay "
                     f"{best.debt}; net {best.net} "
                     f"({report.extractable_fraction:.2%} of backing); "
                     f"broken {', '.join(best.broken) or 'none'}")
    lines.append(f"  scenario(s) {report.scenarios}")
    if report.note:
        lines.append(f"  note: {report.note}")
    lines.append("  a capital-gated bundle is a lead about the model, never a finding")
    return "\n".join(lines)
