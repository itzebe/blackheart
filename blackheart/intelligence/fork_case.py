"""Bridge a built model to a drivable, real-target fork case.

The state-space engine already drives an :class:`~blackheart.statespace.runtime.evm.EvmCase`
against a local EVM. What was missing is the automatic step from *an unfamiliar
target's source* to *a case the engine can run against the real deployed
contracts on a local fork*. This module is that bridge.

Given

  * a :class:`~blackheart.intelligence.model_builder.BuiltModel` (real AST),
  * the compiled artifacts (for real function signatures and selectors), and
  * the real deployed addresses of the target contracts on a chain,

it produces an :class:`~blackheart.statespace.runtime.evm.EvmCase` whose
``fork_url`` makes the node fork the chain and whose ``attach`` contract specs
bind to the **real** deployed addresses -- so the engine attacks the actual
contract, not a re-deployment of its source.

Honesty rules baked in here:

  * Operation *structure* (which functions exist, their signatures and types)
    comes from the target's own ABI -- it is not invented.
  * Parameter *domains* are a documented research choice, not a claim about the
    target; they are recorded on the case so a reviewer sees exactly what was
    tried.
  * An operation the ABI exposes but the model did not mark attackable is still
    offered (the engine must be able to find an entry point the extractor's
    heuristic missed), but the case records that it was ABI-derived.

Nothing here executes anything: it builds data.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..statespace.runtime.evm import (
    ContractSpec,
    EvmCase,
    EvmOp,
    Param,
    SnapshotRead,
)
from .model_builder import BuiltModel

#: 1 ether, spelled once.
E18 = 10 ** 18

#: Anvil's first test account -- the unprivileged attacker on a local fork.
ATTACKER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
#: A distinct, clean account used as a victim / counterparty.
VICTIM = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
ZERO = "0x0000000000000000000000000000000000000000"


def _default_domain(abi_type: str, name: str = "") -> tuple[Any, ...]:
    """A conservative candidate domain for an ABI type (and parameter name).

    Deliberately small: the engine's strategy layer varies and composes these, so
    the bridge supplies *representative* values rather than an exhaustive grid.
    ``address`` values are left to the caller through ``address_bindings`` because
    only the caller knows the real actor addresses.

    The *name* refines a numeric domain, because a raw ``uint256`` domain of
    ``(0, 1, 1e18, 32e18)`` is wrong for a parameter whose unit is not wei: a
    count (``max_deposits``), an index (``from_idx``), or a ratio bounded by a
    precision constant (``newRatio <= 1e6``). Feeding 32e18 into those either
    reverts out of range or silently truncates to an unintended value, which
    blocks exploration for a reason that has nothing to do with the target's
    security. The value *sets* below are still general -- they are keyed on the
    parameter's declared role, not on any one protocol's function.
    """
    t = abi_type
    low = (name or "").lower()
    if t.startswith("uint") or t.startswith("int"):
        if any(k in low for k in ("index", "_idx", "idx", "nonce", "times",
                                  "count", "num", "loops")):
            return (0, 1, 2)
        if any(k in low for k in ("ratio", "bps", "fee", "precision", "pct",
                                  "percent", "rate")):
            return (0, 1, 10 ** 6)
        return (0, 1, E18, 32 * E18)
    if t == "bool":
        return (False, True)
    if t == "address":
        return (ZERO,)
    if t in ("bytes", "bytes32") or t.startswith("bytes"):
        return (b"\x00" * 32,)
    return (0,)


def _lookup_binding(key: str, bindings: dict) -> Any:
    """Look up a binding, tolerating the Solidity leading-underscore convention.

    ABI parameter names are frequently ``_recipient``/``_owner`` while callers
    write the binding as ``recipient``/``owner``. Without normalisation the lookup
    silently misses and an ``address`` parameter falls back to the zero address,
    so every call that needs a real counterparty reverts before it can be tested.
    """
    if not bindings:
        return None
    if key in bindings:
        return bindings[key]
    stripped = key.lstrip("_")
    if stripped in bindings:
        return bindings[stripped]
    for k, v in bindings.items():
        if k.lstrip("_") == stripped:
            return v
    return None


@dataclass
class ForkContractBinding:
    """One real contract: its key, deployed address, and compiled artifact."""

    key: str
    address: str
    artifact: str
    label: str = ""
    role: str = "core"


@dataclass
class ForkCaseSpec:
    """Everything the bridge needs to build a drivable fork case."""

    name: str
    description: str
    built: BuiltModel
    fork_url: str
    fork_block: Optional[int] = None
    contracts: list[ForkContractBinding] = field(default_factory=list)
    #: contract key -> the model contract whose ABI supplies its operations
    abi_source: dict[str, str] = field(default_factory=dict)
    #: parameter name -> candidate addresses (e.g. {"recipient": (VICTIM,)})
    address_bindings: dict[str, tuple[str, ...]] = field(default_factory=dict)
    #: operation name -> extra/overriding domain for a parameter
    domain_overrides: dict[str, dict[str, tuple[Any, ...]]] = field(default_factory=dict)
    #: msg.value candidates for payable operations (param name "value")
    payable_values: tuple[int, ...] = (1 * E18, 2 * E18)
    #: invariant id -> (title, predicate over the snapshot dict)
    invariants: tuple[tuple[str, str, Callable[[dict], bool]], ...] = ()
    snapshot: tuple[SnapshotRead, ...] = ()
    sensitive: tuple[str, ...] = ()
    ground_truth: str = ""
    reference: str = ""
    #: free-form notes recorded on the case (e.g. which domains were chosen why)
    notes: list[str] = field(default_factory=list)


def _load_abi(artifact: str) -> list[dict]:
    data = json.loads(Path(artifact).read_text(encoding="utf-8"))
    return data.get("abi", [])


def _abi_operations(abi: list[dict]) -> list[dict]:
    """Externally-callable, non-view functions from an ABI."""
    out = []
    for entry in abi:
        if entry.get("type") != "function":
            continue
        if entry.get("stateMutability") in ("view", "pure"):
            continue
        out.append(entry)
    return out


def _signature(entry: dict) -> str:
    types = ",".join(_abi_type(i) for i in entry.get("inputs", []))
    return f"{entry['name']}({types})"


def _abi_type(param: dict) -> str:
    t = param.get("type", "")
    if t.startswith("tuple"):
        inner = ",".join(_abi_type(c) for c in param.get("components", []))
        return f"({inner}){t[len('tuple'):]}"
    return t


def build_fork_case(spec: ForkCaseSpec) -> EvmCase:
    """Turn a built model + real addresses into a drivable fork :class:`EvmCase`."""
    contracts: list[ContractSpec] = []
    ops: list[EvmOp] = []
    used_names: set[str] = set()

    for binding in spec.contracts:
        contracts.append(ContractSpec(
            key=binding.key,
            artifact=binding.artifact,
            attach=binding.address,          # bind to the REAL deployed contract
        ))
        model_contract = spec.abi_source.get(binding.key, "")
        abi = _load_abi(binding.artifact)
        for entry in _abi_operations(abi):
            sig = _signature(entry)
            # The engine identifies an operation by name, so two contracts that
            # expose the same function (approve, transfer, ...) must not shadow
            # each other: qualify the name with the contract key on collision.
            name = entry["name"]
            if name in used_names:
                name = f"{binding.key}_{name}"
            used_names.add(name)
            args: list[Any] = []
            param_types: dict[str, str] = {}
            domains: dict[str, tuple[Any, ...]] = {}
            for i, inp in enumerate(entry.get("inputs", [])):
                ptype = _abi_type(inp)
                pname = inp.get("name") or f"arg{i}"
                # a parameter name may collide across ops; keep it local to the op
                args.append(Param(pname))
                param_types[pname] = ptype
                bound = _lookup_binding(pname, spec.address_bindings)
                if bound is not None:
                    domains[pname] = tuple(bound)
                else:
                    domains[pname] = _default_domain(ptype, pname)
            overrides = _lookup_binding(name, spec.domain_overrides)
            for pname, vals in (overrides or {}).items():
                domains[pname] = tuple(vals)

            value_param = ""
            if entry.get("stateMutability") == "payable":
                value_param = "value"
                param_types["value"] = "uint256"
                domains["value"] = tuple(spec.payable_values)

            ops.append(EvmOp(
                name=name, actor="attacker", target=binding.key, signature=sig,
                args=tuple(args), param_types=param_types, domains=domains,
                value_param=value_param,
                description=f"ABI-derived operation {sig} on {model_contract or binding.key}",
            ))

    case = EvmCase(
        name=spec.name,
        suite="fork",
        description=spec.description,
        root=Path(spec.contracts[0].artifact).parent.parent if spec.contracts else Path("."),
        actors={"attacker": "0", "victim": "1"},
        contracts=tuple(contracts),
        ops=tuple(ops),
        snapshot=tuple(spec.snapshot),
        invariants=tuple(spec.invariants),
        sensitive=tuple(spec.sensitive),
        ground_truth=spec.ground_truth,
        reference=spec.reference,
        fork_url=spec.fork_url,
        fork_block=spec.fork_block,
    )
    return case


def fork_case_scope_reference(spec: ForkCaseSpec) -> str:
    """A human-readable description of what the case is authorized to run against."""
    addrs = ", ".join(f"{b.label or b.key}@{b.address}" for b in spec.contracts)
    return (f"local fork of {spec.fork_url}"
            + (f" @ block {spec.fork_block}" if spec.fork_block else "")
            + f"; real contracts: {addrs}; nothing broadcast")
