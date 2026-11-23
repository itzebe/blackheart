"""Compose several contract models into one protocol target.

A single-contract model cannot express the path that matters most in DeFi: a
call into contract A that moves state in contract B. This module keeps each
contract's own ``SynthesizedTarget`` (and therefore its own honest unmodelled
surface) and adds explicit, named cross-contract links.

A link is declared, never guessed: ``Link(caller="Vault", caller_op="deposit",
callee="Token", callee_op="mint")``. When the caller step succeeds, the callee
step is applied with the same actor and the parameters it shares by name. A
missing parameter is a zero; it is not invented from a different name. State is
namespaced per contract, and each contract's invariants are evaluated against
its own sub-state.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from ..invariants.engine import InvariantSpec, OpSpec, PureState, Target
from .callgraph import CallGraph, infer_calls
from .solidity import ContractSurface
from .synthesize import SynthesisReport, SynthesizedTarget, _eval, synthesize


@dataclass(frozen=True)
class Link:
    caller: str
    caller_op: str
    callee: str
    callee_op: str

    def to_dict(self) -> dict:
        return {"caller": self.caller, "caller_op": self.caller_op,
                "callee": self.callee, "callee_op": self.callee_op}


@dataclass
class ProtocolReport:
    contracts: dict[str, SynthesisReport] = field(default_factory=dict)
    links: tuple[Link, ...] = ()
    unmodelled: dict[str, tuple[str, ...]] = field(default_factory=dict)
    notes: tuple[str, ...] = ()
    callgraph: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "contracts": {k: v.__dict__ for k, v in self.contracts.items()},
            "links": [l.to_dict() for l in self.links],
            "unmodelled": {k: list(v) for k, v in self.unmodelled.items()},
            "notes": list(self.notes),
            "callgraph": dict(self.callgraph),
        }


class ProtocolTarget(Target, PureState):
    """A namespaced composition of synthesized contracts with declared links."""

    def __init__(self, targets: dict[str, SynthesizedTarget], links: tuple[Link, ...] = (),
                 name: str = "protocol") -> None:
        self.targets = dict(targets)
        self.links = tuple(links)
        self.name = name

    def reset(self) -> dict[str, Any]:
        return {name: target.reset() for name, target in self.targets.items()}

    def ops(self) -> list[OpSpec]:
        out: list[OpSpec] = []
        for contract, target in self.targets.items():
            for op in target.ops():
                out.append(OpSpec(
                    f"{contract}.{op.name}", list(op.actors), dict(op.param_domain),
                    weight=op.weight,
                    description=f"{contract}: {op.description}",
                ))
        return out

    def invariants(self) -> list[InvariantSpec]:
        out: list[InvariantSpec] = []
        for contract, target in self.targets.items():
            for inv in target.invariants():
                out.append(InvariantSpec(
                    f"{contract}:{inv.inv_id}", f"{contract}: {inv.title}",
                    self._scoped(contract, inv), inv.severity_if_broken,
                ))
        return out

    @staticmethod
    def _scoped(contract: str, inv: InvariantSpec):
        def predicate(state: dict) -> bool:
            return bool(inv.evaluate(state[contract]))
        return predicate

    def snapshot(self, state: dict) -> dict:
        return {name: self.targets[name].snapshot(state[name]) for name in self.targets}

    def fresh_instance(self) -> "ProtocolTarget":
        return ProtocolTarget(
            {name: target.fresh_instance() for name, target in self.targets.items()},
            self.links, self.name,
        )

    def _callee_params(self, contract: str, op_name: str, actor: str,
                       params: dict[str, Any]) -> dict[str, Any]:
        target = self.targets[contract]
        model = next((m for m in target.op_models() if m.name == op_name), None)
        if model is None:
            return {}
        return {name: params.get(name, 0) for name in model.params}

    def _receiver_contract(self, caller: str, receiver: str) -> str:
        target = self.targets[caller]
        state_types = dict(target.contract.state_types)
        typ = state_types.get(receiver, "")
        if typ in self.targets:
            return typ
        if receiver in self.targets:
            return receiver
        return ""

    def step(self, state: dict, op_name: str, actor: str, params: dict[str, Any]) -> None:
        if "." not in op_name:
            return
        contract, func = op_name.split(".", 1)
        target = self.targets.get(contract)
        if target is None:
            return
        snapshot = copy.deepcopy(state)
        model = target.op_model(func)
        fired: set[tuple[str, str, str, str]] = set()

        def on_call(call, caller_state: dict) -> bool:
            try:
                if call.condition is not None and not _eval(
                        call.condition, caller_state, actor, params):
                    return True
                callee_name = self._receiver_contract(contract, call.receiver)
                callee = self.targets.get(callee_name)
                callee_model = callee.op_model(call.op) if callee else None
                if callee is None or callee_model is None:
                    return True
                args = [_eval(arg, caller_state, actor, params) for arg in call.args]
                callee_params = {name: value for name, value in
                                 zip(callee_model.params, args)}
                if not callee.step(state[callee_name], call.op, actor, callee_params):
                    return False
                if call.assign_to and callee_model.return_expr is not None:
                    caller_state[call.assign_to] = _eval(
                        callee_model.return_expr, state[callee_name], actor,
                        callee_params)
                fired.add((contract, func, callee_name, call.op))
                return True
            except (ValueError, TypeError, KeyError, ZeroDivisionError):
                return True

        if not target.apply_ordered(state[contract], model, actor, params,
                                    on_call=on_call):
            state.clear()
            state.update(snapshot)
            return  # the caller or an external call reverted
        for link in self.links:
            if link.caller != contract or link.caller_op != func:
                continue
            if (contract, func, link.callee, link.callee_op) in fired:
                continue
            callee = self.targets.get(link.callee)
            if callee is None:
                continue
            if not callee.step(state[link.callee], link.callee_op, actor,
                               self._callee_params(link.callee, link.callee_op,
                                                   actor, params)):
                state.clear()
                state.update(snapshot)
                return

    def to_dict(self) -> dict:
        return {"name": self.name, "contracts": sorted(self.targets),
                "links": [l.to_dict() for l in self.links]}


def build_protocol(
    contracts: dict[str, ContractSurface],
    *,
    links: tuple[Link, ...] = (),
    name: str = "protocol",
    infer_links: bool = False,
    graph: CallGraph | None = None,
) -> tuple[ProtocolTarget, ProtocolReport]:
    """Synthesize each contract and compose them with explicit and/or inferred links."""
    targets: dict[str, SynthesizedTarget] = {}
    reports: dict[str, SynthesisReport] = {}
    unmodelled: dict[str, tuple[str, ...]] = {}
    for contract_name, surface in contracts.items():
        target, report = synthesize(surface, registry=contracts)
        targets[contract_name] = target
        reports[contract_name] = report
        unmodelled[contract_name] = report.unmodelled_ops
    known = set(targets)
    if graph is None:
        graph = infer_calls(contracts) if infer_links else CallGraph()
    selected: list[Link] = list(links)
    seen = {(l.caller, l.caller_op, l.callee, l.callee_op) for l in selected}
    for edge in graph.edges:
        key = (edge.caller, edge.caller_op, edge.callee, edge.callee_op)
        if key not in seen:
            seen.add(key)
            selected.append(Link(*key))
    notes: list[str] = list(graph.notes)
    for link in selected:
        if link.caller not in known or link.callee not in known:
            notes.append(f"link {link.caller}.{link.caller_op} -> "
                         f"{link.callee}.{link.callee_op} names an unknown contract")
        elif not any(m.name == link.callee_op for m in targets[link.callee].op_models()):
            notes.append(f"link callee {link.callee}.{link.callee_op} is not modelled")
    return ProtocolTarget(targets, tuple(selected), name), ProtocolReport(
        reports, tuple(selected), unmodelled, tuple(notes), graph.to_dict())
