"""Automatic ``SystemModel`` construction from extracted source intelligence.

Mission §4 ("Stage Two") requires BLACKHEART to convert target intelligence into a
:class:`~blackheart.statespace.model.SystemModel`, operation definitions,
state-transition representations, an attack surface, trust boundaries, a
dependency graph, and intelligence-confidence records -- and that "every inferred
property must carry provenance and confidence", distinguishing CONFIRMED, ASSUMED
and UNKNOWN.

This module is that conversion. It reads a
:class:`~blackheart.intelligence.solidity.SoliditySourceIntelligence` (real
compiler AST) and produces a :class:`BuiltModel` bundling:

  * the ``SystemModel`` the exploitation engine consumes,
  * the :class:`~blackheart.exploitation.intelligence.TargetIntelligence` record,
  * the :class:`~blackheart.exploitation.surface.AttackSurface`,
  * a per-element **confidence record** (CONFIRMED / ASSUMED / UNKNOWN + provenance),
  * candidate security **invariants** derived from documented behaviour.

Design rules, all following the doctrine:

  * An operation the AST proves exists is CONFIRMED (provenance = ``file:line``).
  * Its *guard* is only CONFIRMED when a modifier name maps to a known role
    (``onlyOwner`` -> owner). A gate the parser cannot reduce (an unknown modifier,
    a body-only ``require(msg.sender == ...)``) is recorded as an **assumption to
    attack**, never as "no guard exists" and never as a proven role.
  * An invariant the target's documentation/patterns imply is a **candidate**
    (ASSUMED) until an execution reproduces a violation; it is never presented as
    proven.
  * A property the AST does not show is UNKNOWN -- not absent.

Nothing here executes anything or asserts a vulnerability. It is data construction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..exploitation.intelligence import (
    ASSUMED,
    CONFIRMED,
    UNKNOWN,
    TargetIntelligence,
    analyse_target,
)
from ..exploitation.surface import (
    ABSENT,
    PRESENT,
    UNKNOWN as SURFACE_UNKNOWN,
    AttackSurface,
    derive_surface,
)
from ..statespace.model import ModelInvariant, Operation, SystemModel
from .solidity import SolContract, SolFunction, SoliditySourceIntelligence

# --------------------------------------------------------------------------- #
# Role inference from modifier names (deterministic, auditable, extensible)
# --------------------------------------------------------------------------- #

#: Modifier-name -> role it appears to gate. This is a *mapping of names the
#: target's own source uses*, not a guess: an unmapped modifier stays an
#: assumption. Extend by adding entries; never by guessing a role at runtime.
ROLE_MODIFIERS: dict[str, str] = {
    "onlyowner": "owner",
    "onlybyowngov": "owner",
    "onlygov": "governance",
    "onlygovernor": "governance",
    "onlygovernance": "governance",
    "onlyadmin": "admin",
    "onlymanager": "manager",
    "onlycontroller": "controller",
    "onlyoperator": "operator",
    "onlyguardian": "guardian",
    "onlyrole": "role_holder",
    "onlyminter": "minter",
    "onlytimelock": "timelock",
    "onlyauthorized": "authorized",
    "requiresauth": "authorized",
    "auth": "authorized",
}

#: Modifiers that are *not* an authorization gate and must not be read as one.
NON_AUTH_MODIFIERS = frozenset({
    "nonreentrant", "whennotpaused", "whenpaused", "andSync".lower(), "andsync",
    "initializer", "reinitializer", "onlyinitializing", "virtual", "override",
})

#: Name cues that an operation moves value or mutates protected state.
_VALUE_CUES = (
    "deposit", "withdraw", "borrow", "repay", "transfer", "mint", "burn", "swap",
    "liquidat", "redeem", "claim", "stake", "unstake", "donate", "rescue", "recover",
    "set", "update", "toggle", "pause", "configure", "move", "sync", "seize", "migrate",
)


def _modifier_role(modifier: str) -> Optional[str]:
    """Map a modifier name to a role, or None if it is not a known auth gate.

    ``onlyRole(ADMIN_ROLE)`` is parsed as ``onlyRole`` by the AST; the role
    argument is not resolvable here, so it maps to the generic ``role_holder``
    and is still recorded as an assumption about *which* role, not whether a gate
    exists.
    """
    key = modifier.strip().lower()
    if key in NON_AUTH_MODIFIERS:
        return None
    return ROLE_MODIFIERS.get(key)


# --------------------------------------------------------------------------- #
# Confidence records
# --------------------------------------------------------------------------- #

@dataclass
class ElementConfidence:
    """One model element with its epistemic state and provenance."""

    element: str
    kind: str                       # operation | guard | actor | invariant | asset | dependency
    state: str = UNKNOWN            # CONFIRMED | ASSUMED | UNKNOWN
    provenance: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "element": self.element, "kind": self.kind, "state": self.state,
            "provenance": self.provenance, "detail": self.detail,
        }


@dataclass
class BuiltModel:
    """The bundle the engine consumes, plus the honesty record that justifies it."""

    model: SystemModel
    intelligence: TargetIntelligence
    surface: AttackSurface
    confidence: list[ElementConfidence] = field(default_factory=list)
    candidate_invariants: list[ModelInvariant] = field(default_factory=list)
    dependency_graph: dict[str, list[str]] = field(default_factory=dict)
    trust_boundaries: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def confidence_summary(self) -> dict:
        out = {CONFIRMED: 0, ASSUMED: 0, UNKNOWN: 0}
        for c in self.confidence:
            out[c.state] = out.get(c.state, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "model": self.model.to_dict(),
            "intelligence": self.intelligence.to_dict(),
            "surface": self.surface.to_dict(),
            "confidence": [c.to_dict() for c in self.confidence],
            "confidence_summary": self.confidence_summary(),
            "candidate_invariants": [i.to_dict() for i in self.candidate_invariants],
            "dependency_graph": {k: list(v) for k, v in self.dependency_graph.items()},
            "trust_boundaries": list(self.trust_boundaries),
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- #
# Contract selection and dependency graph
# --------------------------------------------------------------------------- #

def _concrete_contracts(intel: SoliditySourceIntelligence) -> dict[str, SolContract]:
    return {n: c for n, c in intel.contracts.items()
            if c.kind == "contract" and not c.abstract}


def build_dependency_graph(intel: SoliditySourceIntelligence) -> dict[str, list[str]]:
    """Contract name -> its in-project base contracts and call targets.

    Two distinct relationships are recorded under one key per contract so the
    graph shows the full trust surface, but callers that need *only* inheritance
    (to decide which operations a contract really exposes) must use
    :func:`inheritance_closure` instead -- a contract you merely *call* does not
    make its functions callable on you.
    """
    graph: dict[str, list[str]] = {}
    names = set(intel.contracts)
    for name, c in intel.contracts.items():
        deps: list[str] = []
        for base in c.bases:
            if base in names and base not in deps:
                deps.append(base)
        for call in c.external_calls:
            # a typed external call names its interface type in target_expr
            for other in names:
                if other != name and other in (call.target_expr or ""):
                    if other not in deps:
                        deps.append(other)
        graph[name] = deps
    return graph


def _bases_only(intel: SoliditySourceIntelligence) -> dict[str, list[str]]:
    names = set(intel.contracts)
    return {
        name: [b for b in c.bases if b in names]
        for name, c in intel.contracts.items()
    }


def inheritance_closure(intel: SoliditySourceIntelligence, name: str) -> list[str]:
    """The target and every in-project base it inherits from (transitively).

    These are the contracts whose *implemented* functions are actually reachable
    on the deployed target. A contract the target merely calls is not included.
    """
    bases = _bases_only(intel)
    out = [name]
    stack = list(bases.get(name, []))
    while stack:
        n = stack.pop()
        if n in out:
            continue
        out.append(n)
        stack.extend(bases.get(n, []))
    return out


def call_dependencies(intel: SoliditySourceIntelligence, name: str) -> list[str]:
    """In-project contracts ``name`` calls out to (its trust boundaries)."""
    graph = build_dependency_graph(intel)
    closure = set(inheritance_closure(intel, name))
    return [d for d in graph.get(name, []) if d not in closure]


# --------------------------------------------------------------------------- #
# Operation extraction
# --------------------------------------------------------------------------- #

def _is_attackable(fn: SolFunction) -> bool:
    """A function an unprivileged actor can reach and that is not pure/view."""
    if fn.is_constructor:
        return False
    if fn.visibility not in ("public", "external"):
        return False
    if fn.state_mutability in ("view", "pure"):
        return False
    if not fn.implemented:
        return False
    return True


def _operation_from_function(fn: SolFunction, contract: str) -> tuple[Operation, list[ElementConfidence]]:
    conf: list[ElementConfidence] = []
    roles: list[str] = []
    guard_text = ""
    gate_assumed = False
    for mod in fn.modifiers:
        role = _modifier_role(mod)
        if role:
            roles.append(role)
            guard_text = (guard_text + " " + mod).strip()
        elif mod.strip().lower() not in NON_AUTH_MODIFIERS:
            gate_assumed = True
    # Inline guards (``_requireSenderIsTimelock()`` in the body) gate a function
    # exactly as a modifier does. Recording them keeps the guard an *assumption
    # about the role* rather than letting the function read as unguarded.
    inline = tuple(fn.inline_guards)
    if inline:
        guard_text = (guard_text + " " + " ".join(inline)).strip()
        gate_assumed = True
    sensitive = any(cue in fn.name.lower() for cue in _VALUE_CUES)
    op = Operation(
        name=fn.name,
        actor_roles=tuple(roles),
        sensitive=sensitive,
        entry_point=fn.signature(),
        guard=guard_text,
        guard_roles=tuple(roles),
        effect=f"calls {contract}.{fn.signature()}",
        source=fn.provenance,
    )
    conf.append(ElementConfidence(
        element=fn.name, kind="operation", state=CONFIRMED,
        provenance=fn.provenance,
        detail=f"{fn.visibility} {fn.state_mutability or 'nonpayable'} {fn.signature()}",
    ))
    if roles:
        conf.append(ElementConfidence(
            element=f"{fn.name}.guard", kind="guard", state=CONFIRMED,
            provenance=fn.provenance,
            detail=f"modifier(s) {fn.modifiers} map to role(s) {roles}",
        ))
    elif inline:
        conf.append(ElementConfidence(
            element=f"{fn.name}.guard", kind="guard", state=ASSUMED,
            provenance=fn.provenance,
            detail=f"inline guard(s) {inline} in the function body -- gate exists but "
                   "the required role is not resolvable from the AST; treated as an "
                   "assumption to attack, not as 'no guard'",
        ))
    elif gate_assumed:
        conf.append(ElementConfidence(
            element=f"{fn.name}.guard", kind="guard", state=ASSUMED,
            provenance=fn.provenance,
            detail=f"unrecognised modifier(s) {fn.modifiers} -- gate exists but the "
                   "required role is not resolvable from the AST; treated as an "
                   "assumption to attack, not as 'no guard'",
        ))
    else:
        conf.append(ElementConfidence(
            element=f"{fn.name}.guard", kind="guard", state=ASSUMED,
            provenance=fn.provenance,
            detail="no modifier gate; the function is externally reachable and its "
                   "authorization (if any) is enforced only in the body, which the "
                   "extractor does not assume absent",
        ))
    return op, conf


# --------------------------------------------------------------------------- #
# Invariant candidates from documented behaviour
# --------------------------------------------------------------------------- #

#: Documented-behaviour patterns -> a candidate invariant. Each is a *candidate*
#: (ASSUMED) until execution reproduces a violation. The patterns key on real
#: function/interface evidence in the target, not on the target's name.
def _candidate_invariants(contracts: dict[str, SolContract],
                          target: str) -> tuple[list[ModelInvariant], list[ElementConfidence]]:
    invs: list[ModelInvariant] = []
    conf: list[ElementConfidence] = []
    names = {n.lower() for n in contracts}
    funcs = {f.name.lower() for c in contracts.values() for f in c.functions}
    has_erc20 = "transfer" in funcs and ("balanceof" in funcs or "totalSupply".lower() in funcs)

    def add(inv_id: str, statement: str, applies_to: tuple[str, ...], severity: str,
            evidence: str) -> None:
        invs.append(ModelInvariant(inv_id=inv_id, statement=statement,
                                   applies_to=applies_to, expression=inv_id,
                                   severity_if_broken=severity))
        conf.append(ElementConfidence(
            element=inv_id, kind="invariant", state=ASSUMED,
            provenance=evidence,
            detail="candidate invariant derived from documented behaviour; not proven "
                   "until an execution reproduces a violation",
        ))

    if has_erc20:
        add("INV-SUPPLY-BACKING",
            "the sum of all balances must equal totalSupply",
            ("token",), "high",
            "ERC20 transfer/balanceOf present in the target")
        add("INV-NO-UNAUTHORIZED-MINT",
            "no account may increase totalSupply without an authorized mint path",
            ("token",), "high",
            "ERC20 totalSupply present in the target")
    if any("liquidat" in n or "collateral" in n or "borrow" in n for n in funcs):
        add("INV-SOLVENCY",
            "an account's collateral value must cover its liability value after any "
            "accepted operation",
            ("account",), "critical",
            "lending/borrow/liquidate operations present in the target")
    if any("deposit" in n and ("share" in n or "redeem" in n or "withdraw" in n)
           for n in funcs):
        add("INV-SHARE-BACKING",
            "redeeming all shares returns no more than the vault's backed assets",
            ("vault",), "high",
            "ERC4626-style deposit/redeem operations present in the target")
    if any("pause" in n or "paused" in n for n in funcs):
        add("INV-PAUSE-BLOCKS-STATE-CHANGE",
            "while paused, no value-moving operation may change balances",
            ("system",), "medium",
            "pause/toggle operations present in the target")
    if any("withhold" in n or "reserve" in n for n in funcs):
        add("INV-RESERVE-ACCOUNTING",
            "reserve/withheld accounting must never exceed the tracked total",
            ("system",), "high",
            "withhold/reserve operations present in the target")
    return invs, conf


# --------------------------------------------------------------------------- #
# The builder
# --------------------------------------------------------------------------- #

def build_model(intel: SoliditySourceIntelligence, target_contract: str, *,
                include_bases: bool = True,
                deployment_facts: Optional[dict[str, Any]] = None,
                revision: str = "") -> BuiltModel:
    """Build a :class:`BuiltModel` for ``target_contract`` and its dependencies.

    ``target_contract`` must name a concrete contract in the extraction. The
    model's operations are the *attackable* functions of the target and (when
    ``include_bases``) its in-project base contracts, so inherited public
    functions are not missed.
    """
    concrete = _concrete_contracts(intel)
    if target_contract not in concrete:
        raise KeyError(
            f"contract {target_contract!r} not found among concrete contracts: "
            f"{sorted(concrete)}"
        )

    # The contract set: the target plus its in-project bases (transitively).
    # Only inheritance brings an implemented function within reach of the deployed
    # target; a contract the target merely *calls* does not expose its functions
    # on the target, so it is recorded as a dependency but contributes no ops.
    graph = build_dependency_graph(intel)
    selected: list[str] = inheritance_closure(intel, target_contract)
    if not include_bases:
        selected = [target_contract]

    conf: list[ElementConfidence] = []
    operations: list[Operation] = []
    roles_seen: set[str] = set()
    assets: list[str] = []

    for name in selected:
        # Only *concrete* contracts carry implementations. An interface reached
        # through the dependency graph declares functions some other contract
        # implements; calling them on the target would revert, so it must never
        # contribute an attackable operation. The interface still appears in the
        # dependency graph below.
        contract = concrete.get(name)
        if contract is None:
            continue
        for sv in contract.state_vars:
            if sv.type_string and "mapping" in sv.type_string:
                assets.append(sv.name)
        for fn in contract.functions:
            if not _is_attackable(fn):
                continue
            op, c = _operation_from_function(fn, contract.name)
            operations.append(op)
            conf.extend(c)
            roles_seen.update(op.guard_roles)

    # Actors: the unprivileged attacker, a plain user, and every privileged role
    # the source revealed. A role actor is marked unprivileged=False so the
    # verifier rejects a sequence that *requires* it.
    actors_model = SystemModel(target=target_contract, summary="")
    actors_model.add_actor("attacker", roles=("unprivileged",), unprivileged=True,
                           note="the weakest actor: no role, no key")
    actors_model.add_actor("user", roles=("user",), unprivileged=True)
    for role in sorted(roles_seen):
        actors_model.add_actor(role, roles=(role,), unprivileged=False,
                               note=f"privileged role inferred from a modifier gate")
        conf.append(ElementConfidence(
            element=role, kind="actor", state=CONFIRMED,
            provenance="modifier names in source",
            detail=f"role '{role}' required by at least one modifier gate",
        ))

    # Invariant candidates (documented behaviour).
    invs, inv_conf = _candidate_invariants(
        {n: concrete[n] for n in selected if n in concrete}, target_contract)
    conf.extend(inv_conf)

    # Dependencies and trust boundaries. A dependency is a contract the target
    # actually *calls*; the inherited bases are already part of the target itself.
    deps = sorted({d for n in selected for d in call_dependencies(intel, n)})
    trust: list[str] = []
    for name in selected:
        c = intel.contracts.get(name)
        if not c:
            continue
        for call in c.external_calls:
            tb = f"{name}.{call.function} -> {call.kind}"
            if tb not in trust:
                trust.append(tb)

    model = SystemModel(
        target=target_contract,
        summary=(f"{target_contract}: {len(operations)} externally reachable "
                 f"operation(s) across {len(selected)} contract(s) "
                 f"({', '.join(selected)})"),
        actors=actors_model.actors,
        operations=operations,
        assets=sorted(set(assets)) or ["state"],
        dependencies=deps,
        trust_boundaries=trust,
        evidence=[f"solidity-ast:{intel.root}", f"compiler:{intel.compiler}"],
        revision=revision,
    )
    for inv in invs:
        model.invariants.append(inv)

    # Intelligence + surface, folded from the model with the source facts added.
    source_facts = {
        "source_and_bytecode": f"Solidity AST via {intel.compiler} ({len(intel.files)} files)",
        "architecture": f"{len(selected)} contract(s): {', '.join(selected)}",
        "cross_contract": ", ".join(trust[:5]) if trust else "",
        "dependencies": ", ".join(deps) if deps else "",
    }
    if deployment_facts:
        source_facts.update({k: v for k, v in deployment_facts.items() if v})
    intel_rec = analyse_target(model, source_facts=source_facts)

    runtime_facts: dict[str, Any] = {}
    if trust:
        runtime_facts["external_calls"] = True
    if roles_seen:
        runtime_facts["access_control"] = True
    surface = derive_surface(model, runtime_facts=runtime_facts)

    built = BuiltModel(
        model=model, intelligence=intel_rec, surface=surface, confidence=conf,
        candidate_invariants=invs, dependency_graph=graph, trust_boundaries=trust,
    )
    built.notes.append(
        f"selected {len(selected)} contract(s): {', '.join(selected)}; "
        f"{len(operations)} attackable operation(s); "
        f"{len(invs)} candidate invariant(s) (ASSUMED until reproduced)"
    )
    if intel.errors:
        built.notes.append(f"{len(intel.errors)} compiler error(s) recorded (not hidden)")
    return built
