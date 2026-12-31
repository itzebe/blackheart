"""Compose several contract models into one protocol target.

A single-contract model cannot express the path that matters most in DeFi: a
call into contract A that moves state in contract B. This module keeps each
contract's own ``SynthesizedTarget`` (and therefore its own honest unmodelled
surface) and adds explicit, named cross-contract links.

A link is declared or compiler-derived, never guessed: ``Link(caller="Vault",
caller_op="deposit", callee="Token", callee_op="mint")``. A link can map caller
parameters to differently named callee parameters, and callee return values back
into caller fields. A call that cannot be resolved, modelled, or mapped is
``UNMODELLED``: the step aborts and the gap is named. It is never silently
treated as success, and a missing parameter is never fabricated as zero.

State is namespaced per contract, and each contract's invariants are evaluated
against its own sub-state. External calls execute in the callee's sub-state and
a revert restores the whole protocol snapshot atomically.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..invariants.engine import InvariantSpec, OpSpec, PureState, Target
from .callgraph import CallGraph, _bare_type, infer_calls
from .semantics import REVERTED, UNMODELLED, CallResult, returned, reverted, unmodelled
from .solidity import ContractSurface
from .synthesize import (
    _unwrap_receiver,
    ACTORS,
    CREATED_PREFIX,
    TOKEN_CLAIM_HINTS,
    SynthesisReport,
    SynthesizedTarget,
    apply_seed,
    _Call,
    _ETHER,
    _eval,
    _resolve_inheritance,
    _spend_ether,
    _transfer_recipient,
    is_native_transfer,
    is_value_only_call,
    parse_expression,
    synthesize,
)
from .token_interface import SEED_BALANCE, assume_standard_erc20


#: How many contracts a rooted composition may pull in before the search space
#: (one op per function per parameter combination) stops being worth it.
_MAX_COMPOSED = 12

#: ``__outflow_flag__`` marks a step that paid tokens out of a contract with no
#: per-actor accounting. The name contains ``flag``, so the value model ignores it.
_OUTFLOW_FLAG = "__outflow_flag__"

#: ``IERC20(token)`` -- a cast names the code that runs; the argument only matters
#: when it is the caller itself, where the cast buys nothing and dispatch is virtual.
_CAST_RECEIVER_RE = re.compile(r"^([A-Za-z_]\w*)\s*\((.*)\)$")
#: Cast arguments that name the calling contract.
_SELF_CAST_ARGS = frozenset({"address(this)", "this"})

#: Per-actor state mappings that can represent a claim on a token the contract
#: holds. ``share`` is deliberately excluded: a share balance is denominated in
#: shares, not assets, so it must not be compared to a token balance. The list
#: lives beside the ether one so the two cannot drift.
_CLAIM_MAPPING_HINTS = TOKEN_CLAIM_HINTS
#: A claim is matched on whole name segments, never as a substring: ``owed``
#: must not match ``pricingAllowed``, whose only claim-shaped letters are the
#: tail of "allowed". A flag (``mapping(address => bool)``) records no amount,
#: and a struct ledger (``mapping(uint256 => MarketState)``) records its
#: amounts in the struct's fields.
_CLAIM_SEGMENT_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z][a-z]*|[a-z]+|\d+")
_STRUCT_LEDGER_HINTS = TOKEN_CLAIM_HINTS + (
    "supply", "amount", "shares", "total", "backing")


def _segment_hit(name: str, hints) -> bool:
    """True when a whole word of ``name`` is a hint (``balances`` -> ``balance``)."""
    for part in _CLAIM_SEGMENT_RE.findall(name):
        word = part.lower()
        if word in hints or (word.endswith("s") and word[:-1] in hints):
            return True
    return False


def claim_ledger_names(state_types: dict[str, str],
                       structs: dict[str, tuple[tuple[str, str], ...]]
                       ) -> tuple[frozenset[str], frozenset[str]]:
    """Mapping names that record an asset amount, read from their declarations.

    Three shapes are rejected that a substring match accepted: a flag
    (``mapping(address => bool) pricingAllowed``) is an allowlist, not a
    balance; a name whose only hit is inside another word (``pricingAllowed``
    contains "owed") is not a claim; and a mapping whose struct carries an
    amount field (``mapping(uint256 => MarketState)`` with ``poolBacking``) is a
    ledger even when its own name says nothing.

    Returns ``(amounts, records)``: a mapping that records a bare amount is a
    claim the solvency sum can read, while a mapping of structs that carry an
    amount is a ledger the *outflow* rule must respect but the solvency sum
    cannot total (its values are records, not numbers).
    """
    amounts: set[str] = set()
    records: set[str] = set()
    for name, typ in state_types.items():
        declared = (typ or "").strip()
        if not declared.startswith("mapping"):
            continue
        value = declared.rsplit("=>", 1)[-1].strip().rstrip(")").strip()
        if value == "bool":
            continue
        if _segment_hit(name, _CLAIM_MAPPING_HINTS):
            amounts.add(name)
            continue
        fields = structs.get(value)
        if fields and any(_segment_hit(field, _STRUCT_LEDGER_HINTS) for field, _ in fields):
            records.add(name)
    return frozenset(amounts), frozenset(records)


#: Scalar state variables that record how many assets the contract believes it
#: holds. A contract with one of these and a linked token keeps a claim ledger.
#: A scalar that records how much of a token the contract is supposed to hold.
#: An AMM's ``reserve0``, a staking pool's ``reserve`` -- the contract's own
#: statement of its backing, which the token balance must cover.
_RESERVE_SLOT_RE = re.compile(
    r"(?i)^_?reserves?$|^_?reserves?[_]?(0|1|a|b|x|y)$"
    # A market maker's backing is a reserve by another name: ``poolBacking``
    # is the pool's own statement of the credits it holds.
    r"|^_?(pool)?backing$|^_?pool[_]?(balance|assets|credits)$")

_ASSET_TOTAL_HINTS = (
    "totalassets", "totaldeposits", "totalsupplied", "totalstaked",
    "totallocked", "totalcollateral", "totalprincipal",
)

#: A scalar a contract holds as *available* liquidity (decremented as it pays
#: out), as opposed to an aggregate that also counts what it has lent. A
#: scalar-ledger pool (``totalPrincipal`` / ``totalExternalLiquidity`` beside a
#: token) derives neither a claim solvency (no mapping) nor a reserve-backing
#: (the names are not ``reserve``); this set is what the ``ledger <= balance``
#: accounting-drift rule sums. ``totalLent`` is deliberately absent: it is out
#: on loan, so it is not covered by the balance the contract holds.
_AVAILABLE_LEDGER_HINTS = (
    "totalprincipal", "totalexternalliquidity", "totalliquidity",
    "totalidle", "totalavailable", "availableliquidity", "totalavailableliquidity",
)


#: A contract a factory deployed: the address is symbolic, the type is real.
_CREATED_ADDRESS_RE = re.compile(r"^__new__([A-Za-z_]\w*)$")

#: A call whose receiver is the calling actor is a call into code that actor
#: controls, so the actor may run any operation at that point. These are the
#: receiver spellings the statement parser produces for it.
_ACTOR_RECEIVERS = frozenset({"msg.sender", "__sender__", "tx.origin"})
#: Value-carrying calls. A helper that pays ``address to`` is a callback when the
#: caller passes the actor, so the receiver is resolved through the parameters.
_PAYMENT_OPS = frozenset({"call", "transfer", "send"})
#: Only a low-level ``call`` forwards enough gas to re-enter: ``transfer`` and
#: ``send`` forward a 2300-gas stipend, which cannot pay for a state write, so
#: offering a re-entry through them would report an unreachable state.
_REENTRY_OPS = frozenset({"call"})
#: The alphabet parameter that selects which operation the actor re-enters
#: with. ``none`` is the actor simply accepting the call.
_REENTER_PARAM = "__reenter__"


def _receiver_value(state: dict, receiver: str, actor: str,
                    params: dict) -> Any:
    """The address a receiver expression names in the live state, else ``None``."""
    try:
        node = parse_expression(receiver)
        return _eval(node, state, actor, params, {})
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return None


def _with_deploy(params: dict, names: Any,
                 mapped: Optional[dict] = None) -> dict:
    """A callee's frame, carrying the deployment inputs the caller chose.

    ``__deploy__<slot>`` is a fact about the deployment, not about the call, so
    it travels into every nested frame. A callee that reads the slot sees the
    value the caller's operation chose instead of the unseeded zero.
    """
    frame = {name: (mapped or params)[name] for name in names}
    frame.update({key: value for key, value in params.items()
                  if key.startswith("__deploy__")})
    return frame


def _last_name(text: str) -> str:
    """The trailing identifier of an lvalue path: ``p[id].recipient`` -> ``recipient``."""
    for part in reversed(re.split(r"[.\[\]()]", str(text))):
        part = part.strip()
        if part.isidentifier():
            return part
    return ""


def _may_call_actor(call, model: Any = None, params: Optional[dict] = None,
                    actor: str = "", state: Optional[dict] = None,
                    slots: frozenset[str] = frozenset()) -> bool:
    """Whether this call may reach code the actor controls.

    ``msg.sender``/``tx.origin`` are the actor by construction. A helper that
    pays an ``address`` parameter is a callback too -- when the caller passes the
    actor -- so the receiver is resolved through the parameters at run time; the
    candidate scan uses the same rule to decide whether to offer a choice. An
    address the actor *stored* (``p.recipient = _recipient``) is the same
    callback one hop removed: the live state says whether it is the actor, and a
    path the state does not resolve to the actor is a third party's call, never
    a guessed callback.
    """
    # A cast around the receiver is identity: ``IFlasher(receiver)`` calls the
    # contract ``receiver`` names, so a cast of a parameter is still a callback.
    receiver = _unwrap_receiver(call.receiver)
    if receiver in _ACTOR_RECEIVERS:
        return True
    if state is not None:
        resolved = _receiver_value(state, receiver, actor, params or {})
        if resolved is not None:
            if isinstance(resolved, str):
                return resolved.strip("\"'") == actor
            return False
    if params is not None:
        return params.get(receiver) == actor
    declared = getattr(model, "params", ())
    if receiver in declared:
        return True
    return bool(slots) and _last_name(receiver) in slots


def _is_erc20_state(reset: dict) -> bool:
    """A token-shaped sub-state: a per-account balance mapping and a supply.

    OZ 5.4 keeps both inside a namespaced struct (``ERC20Storage``), which the
    synthesiser models as one state namespace: ``_balances`` beside
    ``_totalSupply`` is the same shape under another name.
    """
    if isinstance(reset.get("balanceOf"), dict) and "totalSupply" in reset:
        return True
    return any(isinstance(value, dict)
               and isinstance(value.get("_balances"), dict)
               and isinstance(value.get("_totalSupply"), int)
               for value in reset.values())


@dataclass(frozen=True)
class Link:
    caller: str
    caller_op: str
    callee: str
    callee_op: str
    #: ``((caller_param, callee_param), ...)``. Empty keeps name-sharing, but
    #: every callee parameter must still exist by name.
    param_map: tuple[tuple[str, str], ...] = ()
    #: ``((caller_field, callee_return_field), ...)``. A return is read from the
    #: callee's modelled return expression after the call.
    return_map: tuple[tuple[str, str], ...] = ()
    kind: str = "call"
    #: A ``delegatecall`` runs the callee body against the *caller's* sub-state
    #: (a proxy delegator and its implementation share one storage).
    delegate: bool = False

    def to_dict(self) -> dict:
        return {"caller": self.caller, "caller_op": self.caller_op,
                "callee": self.callee, "callee_op": self.callee_op,
                "param_map": [list(pair) for pair in self.param_map],
                "return_map": [list(pair) for pair in self.return_map],
                "kind": self.kind, "delegate": self.delegate}


@dataclass
class ProtocolReport:
    contracts: dict[str, SynthesisReport] = field(default_factory=dict)
    links: tuple[Link, ...] = ()
    unmodelled: dict[str, tuple[str, ...]] = field(default_factory=dict)
    notes: tuple[str, ...] = ()
    callgraph: dict = field(default_factory=dict)
    #: Aggregated model-coverage ledger for the composed protocol.
    model_coverage: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "contracts": {k: v.__dict__ for k, v in self.contracts.items()},
            "links": [l.to_dict() for l in self.links],
            "unmodelled": {k: list(v) for k, v in self.unmodelled.items()},
            "notes": list(self.notes),
            "callgraph": dict(self.callgraph),
            "model_coverage": dict(self.model_coverage),
        }


def _parameter_type(contract: Any, name: str) -> str:
    """The one declared type of a parameter called ``name``, or ``""``.

    Read across every function the surface carries (inherited included), so a
    helper's own parameter types are known even when the call is attributed to
    the entry function that inlined it. Two different types is ambiguity.
    """
    seen: set[str] = set()
    for func in getattr(contract, "functions", ()) or ():
        for raw in getattr(func, "params", ()) or ():
            tokens = str(raw).split()
            if len(tokens) < 2 or tokens[-1] != name:
                continue
            seen.add(" ".join(tokens[:-1]).strip())
    return seen.pop() if len(seen) == 1 else ""


class ProtocolTarget(Target, PureState):
    """A namespaced composition of synthesized contracts with declared links."""

    def __init__(self, targets: dict[str, SynthesizedTarget], links: tuple[Link, ...] = (),
                 name: str = "protocol", assumed: tuple[str, ...] = (),
                 roots: tuple[str, ...] = (),
                 children: tuple[str, ...] = (),
                 claim_ledgers: Optional[dict[str, frozenset[str]]] = None,
                 struct_ledgers: Optional[dict[str, frozenset[str]]] = None) -> None:
        self.targets = dict(targets)
        #: Declared claim ledgers per contract (``None`` = not recorded, so the
        #: name heuristic decides). A recorded ledger is authoritative: an
        #: empty set means the contract records no claim.
        self.claim_ledgers = (None if claim_ledgers is None
                              else {k: frozenset(v) for k, v in claim_ledgers.items()})
        #: Mappings of structs that carry an amount: a ledger for the outflow
        #: rule, never a solvency sum (its values are records, not numbers).
        self.struct_ledgers = (None if struct_ledgers is None
                               else {k: frozenset(v) for k, v in struct_ledgers.items()})
        #: Contracts the operator named as the target. A rooted run may only
        #: *call* a sibling through a link; it may not start a transaction on
        #: one, so a sibling's own bug is never attributed to this target.
        self.roots = tuple(n for n in roots if n in self.targets)
        #: Fresh instances the source deploys at run time (the DAO's child DAO).
        #: They are reachable only through the call that names them, never as a
        #: top-level transaction, so ``ops()`` leaves them out.
        self.children = tuple(n for n in children if n in self.targets)
        #: Interfaces the composition assumed a standard ERC20 for; their actors
        #: hold a seeded balance instead of minting one.
        self.assumed = tuple(assumed)
        self.links = tuple(links)
        #: The reason the last step could not be modelled, so a caller (the
        #: metamorphic executor, a report) can name the gap rather than say
        #: only that a step did not complete.
        self.last_failure: Optional[str] = None
        self.name = name
        #: A declared initial deployment state, merged on every reset.
        self.seed: dict = {}
        #: Invariants the caller declared against a named contract's sub-state.
        self.extra_invariants: list[tuple[str, InvariantSpec]] = []
        #: Calls that could not be modelled or mapped. A path that hits one
        #: aborts; the set is the evidence for the gap.
        self.unmodelled_calls: set[str] = set()
        #: COMPLETED | REVERTED | UNMODELLED for the most recent step.
        self.last_outcome = "COMPLETED"
        self._call_stack: tuple[str, ...] = ()
        self._fired: set[tuple[str, str, str, str]] = set()
        self.reentrancy_limit = 3
        #: Filled by :func:`build_protocol`; absent means not recorded.
        self.model_coverage: dict = {}
        #: Contracts the outflow invariant watches; computed once because the
        #: targets and links never change after construction.
        self._watchers: Optional[tuple[str, ...]] = None
        #: ``(contract, token, reserve slot)`` the reserve-backing invariant
        #: covers; computed once for the same reason as ``_watchers``.
        self._reserve_pairs: Optional[tuple[tuple[str, str, str], ...]] = None
        #: The derived invariant set, memoised with the key that produced it.
        #: Derivation is a function of the model -- it reads each contract's
        #: *initial* state, never the live one -- and it walks every operation's
        #: body, so a caller that asks per step (the corpus fuzzer does) paid it
        #: thousands of times: Curve's 285-operation stableswap composition ran
        #: past seven minutes with no verdict. The key is the model's own shape,
        #: so a caller that appends ``extra_invariants`` after construction still
        #: gets the invariants it declared.
        self._invariants_cache: Optional[list[InvariantSpec]] = None
        self._invariants_key: Optional[tuple] = None

    def op_model(self, name: str):
        """The sub-target model a namespaced ``Contract.op`` names."""
        contract, _, op = name.rpartition(".")
        target = self.targets.get(contract)
        if target is None or not op:
            return None
        return target.op_model(op)

    def with_guard(self, name: str, guard: tuple, text: str = "") -> "ProtocolTarget":
        """A copy whose namespaced ``Contract.op`` requires ``guard`` first.

        The minimal control for a composed witness: only the sub-target changes,
        so every other contract and link stays exactly as it was.
        """
        contract, _, op = name.rpartition(".")
        target = self.targets.get(contract)
        if target is None or not op:
            raise KeyError(name)
        clone = ProtocolTarget(
            {**self.targets, contract: target.with_guard(op, guard, text)},
            links=self.links, name=self.name, assumed=self.assumed,
            roots=self.roots, claim_ledgers=self.claim_ledgers,
            struct_ledgers=self.struct_ledgers)
        clone.seed = dict(self.seed)
        clone.extra_invariants = list(self.extra_invariants)
        clone.reentrancy_limit = self.reentrancy_limit
        clone.model_coverage = dict(self.model_coverage)
        return clone

    def with_effect(self, name: str, effect: Any, *,
                    before_call: bool = True) -> "ProtocolTarget":
        """A copy whose namespaced ``Contract.op`` performs ``effect`` first.

        The minimal control for a composed solvency witness: the claim is
        debited before the payout in the one sub-target that pays, so every
        other contract and link stays exactly as it was.
        """
        contract, _, op = name.rpartition(".")
        target = self.targets.get(contract)
        if target is None or not op:
            raise KeyError(name)
        clone = ProtocolTarget(
            {**self.targets,
             contract: target.with_effect(op, effect, before_call=before_call)},
            links=self.links, name=self.name, assumed=self.assumed,
            roots=self.roots, claim_ledgers=self.claim_ledgers,
            struct_ledgers=self.struct_ledgers)
        clone.seed = dict(self.seed)
        clone.extra_invariants = list(self.extra_invariants)
        clone.reentrancy_limit = self.reentrancy_limit
        clone.model_coverage = dict(self.model_coverage)
        return clone

    def _implementation_ancestors(self) -> set[str]:
        """Base contracts of a named root: implementation, not deployments.

        A rooted run composes a root's link closure, and a base contract is in it
        because the root inherits its state. But no one deploys the base: the
        root's vtable resolves an internal virtual call to the *override*. Making
        the base a transaction target let the certifier break the base's own
        invariant and report it against the root -- a false positive on every
        contract that safely overrides an unsafe virtual base.
        """
        if not self.roots:
            return set()
        out: set[str] = set()
        stack = [base for name in self.roots
                 for base in getattr(self.targets[name].contract, "bases", ())]
        while stack:
            name = stack.pop()
            if name in out:
                continue
            out.add(name)
            target = self.targets.get(name)
            if target is not None:
                stack.extend(getattr(target.contract, "bases", ()))
        return out

    def reset(self) -> dict[str, Any]:
        state = {name: target.reset() for name, target in self.targets.items()}
        for name in self.assumed:
            sub = state.get(name)
            if not isinstance(sub, dict) or not isinstance(sub.get("balanceOf"), dict):
                continue
            for actor in ACTORS:
                sub["balanceOf"][actor] = SEED_BALANCE
                # A holder may grant its own allowance to a spender it names,
                # and it spends only its own balance -- an unprivileged act, the
                # same assumption the seeded balance already makes. Without it
                # every plan whose step pulls a token with ``transferFrom``
                # reverts on the allowance, and the planner reports the operation
                # as unreachable while the certifier can still approve first.
                allowance = sub.setdefault("allowance", {})
                for spender in self.targets:
                    allowance.setdefault(actor, {})[spender] = SEED_BALANCE
            sub["totalSupply"] = SEED_BALANCE * len(ACTORS)
        if self.seed:
            apply_seed(state, self.seed)
        return state

    def ops(self) -> list[OpSpec]:
        out: list[OpSpec] = []
        addresses = list(self.targets)
        implementation = self._implementation_ancestors()
        for contract, target in self.targets.items():
            if contract in implementation or contract in self.children:
                continue
            for op in target.ops():
                domain = {name: list(values) for name, values in op.param_domain.items()}
                for name, values in domain.items():
                    # A composed protocol can pass a contract address (the vault
                    # to a token transfer). The single-contract model cannot.
                    if "attacker" in values:
                        domain[name] = ([c for c in addresses if c not in values]
                                        + values)
                reentries = self._reentry_candidates(contract, op.name)
                if reentries:
                    domain[_REENTER_PARAM] = ["none", *reentries]
                out.append(OpSpec(
                    f"{contract}.{op.name}", list(op.actors), domain,
                    weight=op.weight,
                    description=f"{contract}: {op.description}",
                ))
        return out

    def _reentry_candidates(self, contract: str, op_name: str) -> tuple[str, ...]:
        """Operations the actor may run when ``contract.op_name`` calls back.

        Only an operation that calls the actor itself can be re-entered, and
        only with operations whose parameters the caller already carries: a
        re-entry is a choice of *which* function, never a fabricated argument.
        """
        target = self.targets.get(contract)
        model = target.op_model(op_name) if target is not None else None
        if model is None:
            return ()
        # Follow internal calls: a helper is where the callback usually lives
        # (`_pay()` does the `msg.sender.call`), so a direct-call scan would miss
        # the operation entirely.
        link_map = {(l.caller, l.caller_op, l.callee_op): l.callee
                    for l in self.links}
        models: list[tuple[Any, frozenset[str]]] = []
        seen: set[tuple[str, str, str]] = set()
        frontier: list[tuple[str, str, str]] = [(contract, op_name, op_name)]
        while frontier:
            cname, name, root_op = frontier.pop()
            if (cname, name, root_op) in seen:
                continue
            seen.add((cname, name, root_op))
            ctarget = self.targets.get(cname)
            if ctarget is None:
                continue
            candidate = ctarget.op_model(name) or ctarget._callables.get(name)
            if candidate is None:
                continue
            # A slot the actor stores an address into is a callback the actor can
            # be on the other end of, so the choice is offered for it too.
            models.append((candidate, getattr(ctarget, "actor_chosen_slots",
                                              frozenset())))
            for call in candidate.calls:
                if call.receiver == "":
                    frontier.append((cname, call.op, root_op))
                elif (cname, root_op, call.op) in link_map:
                    frontier.append((link_map[(cname, root_op, call.op)],
                                     call.op, call.op))
        # A re-entry is offered only where the EVM allows one: a low-level
        # ``call`` forwards the gas; ``transfer``/``send`` forward 2300 and
        # cannot pay for a state write, so the actor can only accept those.
        if not any(call.op in _REENTRY_OPS
                   and _may_call_actor(call, candidate, slots=slots)
                   for candidate, slots in models for call in candidate.calls):
            return ()
        available = set(model.params)
        out: list[str] = []
        for name, other in self.targets.items():
            for candidate in other.op_models():
                if not candidate.modelled:
                    continue
                if any(param not in available for param in candidate.params):
                    continue
                out.append(f"{name}.{candidate.name}")
        ranked = sorted(set(out))
        # The operation under test re-entering itself is the classic callback and
        # must never be capped out; keep the existing order otherwise.
        self_op = f"{contract}.{op_name}"
        if self_op in ranked and ranked.index(self_op) >= 8:
            ranked = [self_op] + ranked[:7]
        return tuple(ranked[:8])

    def invariants(self) -> list[InvariantSpec]:
        """Every invariant the composition derives, memoised per model shape.

        A composed target is asked for its invariants by every strategy, and the
        corpus fuzzer asks on *every* execution. Derivation walks each contract's
        operations to find ether, token and reserve shapes, so recomputing it per
        step turned a large composition into a wall. It depends on the model
        only -- never on the live state -- so the cache is keyed on the model's
        own shape and invalidated by any change to it.
        """
        key = (len(self.extra_invariants), len(self.links),
               tuple(sorted(self.targets)), self.assumed, bool(self.seed))
        if self._invariants_cache is None or self._invariants_key != key:
            self._invariants_cache = self._derive_invariants()
            self._invariants_key = key
        return list(self._invariants_cache)

    def _derive_invariants(self) -> list[InvariantSpec]:
        out: list[InvariantSpec] = []
        for contract, target in self.targets.items():
            for inv in target.invariants():
                out.append(InvariantSpec(
                    f"{contract}:{inv.inv_id}", f"{contract}: {inv.title}",
                    self._scoped(contract, inv), inv.severity_if_broken,
                ))
            if target.op_model("convertToShares") is not None:
                out.append(InvariantSpec(
                    f"{contract}:erc4626:nonzero-shares",
                    f"{contract}: a positive deposit must not mint zero shares",
                    self._nonzero_shares(contract),
                    severity_if_broken="high",
                ))
        for contract, inv in self.extra_invariants:
            out.append(InvariantSpec(
                f"{contract}:{inv.inv_id}", f"{contract}: {inv.title}",
                self._scoped(contract, inv), inv.severity_if_broken,
            ))
        out.extend(self._solvency_invariants())
        out.extend(self._reserve_backing_invariants())
        out.extend(self._ledger_balance_invariants())
        out.extend(self._outflow_invariants())
        return out

    def _token_links(self, contract: str) -> dict[str, set[str]]:
        """The ERC20-shaped callees of ``contract`` and the operations used on them."""
        out: dict[str, set[str]] = {}
        for link in self.links:
            if link.caller != contract or link.callee not in self.targets:
                continue
            if not _is_erc20_state(self.targets[link.callee].reset()):
                continue
            out.setdefault(link.callee, set()).add(link.callee_op)
        return out

    def _inflow_claims(self, contract: str) -> set[str]:
        """Mappings credited by an operation that pulls a linked token in.

        This is the *evidence* a mapping is a ledger: the contract takes the
        asset and writes the account in the same operation. It is what lets a
        contract with no ``total*`` scalar still be recognised as keeping
        accounts.
        """
        target = self.targets[contract]
        reset = target.reset()
        if not self._token_links(contract):
            return set()
        out: set[str] = set()
        for model in target.op_models():
            if not model.modelled:
                continue
            out |= {name for name in target.inflow_claims(model)
                    if isinstance(reset.get(name), dict)}
        return out

    def _claim_mappings(self, contract: str) -> set[str]:
        """Per-address mappings that could owe a token this contract holds.

        A ledger need not be named like one, so a mapping is a claim when it is
        named like one *or* credited by an operation that takes tokens in: a
        contract that credits ``entries`` while it pulls tokens is keeping
        accounts, whatever the field is called.
        """
        if self.claim_ledgers is not None:
            return (set(self.claim_ledgers.get(contract, ()))
                    | self._inflow_claims(contract))
        reset = self.targets[contract].reset()
        claims = {name for name, value in reset.items()
                  if isinstance(value, dict)
                  and any(hint in name.lower() for hint in _CLAIM_MAPPING_HINTS)}
        return claims | self._inflow_claims(contract)

    def _solvency_invariants(self) -> list[InvariantSpec]:
        """A contract that holds a linked token must cover every claim it records.

        A token's own ``sum(balanceOf) == totalSupply`` still holds when a bank
        pays a withdrawal twice: the bank merely drains its own token balance.
        The invariant the token cannot see is cross-contract -- the token balance
        the contract holds must cover the sum of the per-actor claims it keeps.
        It is derived only when a real ``transfer``/``transferFrom`` link to an
        ERC20-shaped callee exists and the caller records an asset-denominated
        total, so a share vault whose ``balanceOf`` counts shares is not misread
        as an asset claim.
        """
        out: list[InvariantSpec] = []
        for contract, target in self.targets.items():
            reset = target.reset()
            claims = sorted(self._claim_mappings(contract))
            if not claims:
                continue
            # A ``total*`` scalar is one way to recognise a ledger. A mapping
            # credited while the contract pulls the token in is the other, and
            # it is the stronger evidence: the write and the transfer are in
            # the same operation, so no name is being trusted.
            has_total = any(isinstance(value, int) and name.lower() in _ASSET_TOTAL_HINTS
                            for name, value in reset.items())
            if not has_total and not self._inflow_claims(contract):
                continue
            tokens = {callee for callee, ops in self._token_links(contract).items()
                      if ops & {"transfer", "transferFrom"}}
            for token in sorted(tokens):
                for mapping in sorted(claims):
                    out.append(InvariantSpec(
                        f"{contract}:solvency:{mapping}-{token}",
                        (f"{contract}: {token}.balanceOf({contract}) covers "
                         f"sum({mapping})"),
                        self._solvency(contract, token, mapping),
                        severity_if_broken="high",
                    ))
        return out

    def _reserve_backing_pairs(self) -> tuple[tuple[str, str, str], ...]:
        """``(contract, token, reserve)`` where the pairing is unambiguous.

        A contract that records a reserve -- its own statement of how much of a
        token it is supposed to hold -- must hold at least that much, and a
        payout that leaves the reserve untouched breaks it. The relation is
        derived only when *one* reserve slot meets *one* token link: a
        two-token pool collapses both slots onto one assumed token contract, so
        pairing them would compare merged holdings against a single reserve and
        invent a violation. An ambiguous shape is left underived, never guessed.
        """
        if self._reserve_pairs is not None:
            return self._reserve_pairs
        pairs: list[tuple[str, str, str]] = []
        for contract, target in self.targets.items():
            reset = target.reset()
            # A slot the contract's own predicate asserts is covered by the
            # balance it holds is a reserve by the author's statement, whatever
            # it is called. The claim is looked up on the bases too: the live
            # Twyne vault declares the reserve and its predicate in
            # ``CollateralVaultBase`` and holds the token link in the derived
            # contract, and the composition namespaces state per surface name,
            # so a derived contract that inherits both must see the claim.
            claimed = {slot for slot, _token in
                       self._claimed_reserves(contract, target)}
            reserves = sorted(name for name, value in reset.items()
                              if isinstance(value, int)
                              and (_RESERVE_SLOT_RE.match(name)
                                   or name in claimed))
            tokens = sorted(self._token_links(contract))
            if len(reserves) != 1 or len(tokens) != 1:
                continue
            pairs.append((contract, tokens[0], reserves[0]))
        self._reserve_pairs = tuple(pairs)
        return self._reserve_pairs

    def _claimed_reserves(self, contract: str,
                          target) -> tuple[tuple[str, str], ...]:
        """``(reserve, token)`` the contract's predicates claim, inherited too."""
        claims: set[tuple[str, str]] = set(
            getattr(target, "reserve_claims", ()) or ())
        seen: set[str] = set()
        stack = list(getattr(getattr(target, "contract", None), "bases", ()) or ())
        while stack:
            name = stack.pop()
            if name in seen:
                continue
            seen.add(name)
            base = self.targets.get(name)
            if base is None:
                continue
            claims.update(getattr(base, "reserve_claims", ()) or ())
            stack.extend(
                getattr(getattr(base, "contract", None), "bases", ()) or ())
        return tuple(sorted(claims))

    def _reserve_backing_invariants(self) -> list[InvariantSpec]:
        """The token balance a contract holds covers the reserve it records."""
        return [
            InvariantSpec(
                f"{contract}:reserve-backing:{token}",
                (f"{contract}: {token}.balanceOf({contract}) covers "
                 f"{contract}.{reserve}, the reserve it records"),
                self._reserve_backing(contract, token, reserve),
                severity_if_broken="high",
            )
            for contract, token, reserve in self._reserve_backing_pairs()
        ]

    def _reserve_backing(self, contract: str, token: str, reserve: str):
        def predicate(state: dict) -> bool:
            sub = state.get(contract) or {}
            held = int((state.get(token) or {}).get("balanceOf", {})
                       .get(contract, 0) or 0)
            return held >= int(sub.get(reserve, 0) or 0)
        return predicate

    def _outflow_invariants(self) -> list[InvariantSpec]:
        """A token-holding contract with no accounting must never pay tokens out.

        A vault's payout is a claim being settled, and the solvency invariant
        covers it. A contract that holds tokens and records no per-actor claim
        has nothing that could owe a payout, so any token it pays on a call is a
        gift to the caller -- the flash-loan receiver that pays a fee to whoever
        asks. A state predicate cannot see the step that moved the tokens, so the
        step records a flag and the invariant reads it.
        """
        out: list[InvariantSpec] = []
        covered = {contract for contract, _t, _r in self._reserve_backing_pairs()}
        for contract in self.targets:
            if contract in covered or self._claim_mappings(contract):
                continue
            if self.struct_ledgers and self.struct_ledgers.get(contract):
                continue
            # A scalar-ledger pool (``totalPrincipal``/``totalExternalLiquidity``,
            # ...) keeps its accounts in scalars, not a per-actor mapping, so a
            # payout it makes is a claim it settles -- not the gift this rule is
            # about. Its drift is what ``ledger-balance`` covers.
            if any(isinstance(value, int) and name.lower() in _AVAILABLE_LEDGER_HINTS
                   for name, value in self.targets[contract].reset().items()):
                continue
            # Any ERC20 link is enough: a receiver whose only token call is an
            # ``approve`` still holds tokens, and the drain happens in another
            # contract's frame.
            for token in sorted(self._token_links(contract)):
                out.append(InvariantSpec(
                    f"{contract}:outflow:{token}",
                    (f"{contract}: no call pays {token} out of {contract}, "
                     f"which records no claim that could owe one"),
                    self._no_outflow(contract),
                    # A gift of the contract's whole token balance to whoever
                    # asks is a direct loss, not a style issue. It is not
                    # ``high`` because a fee the contract means to pay reads the
                    # same way in the model; the witness is a lead, not a proof
                    # of intent.
                    severity_if_broken="medium",
                ))
        return out

    def _no_outflow(self, contract: str):
        def predicate(state: dict) -> bool:
            return not (state.get(contract) or {}).get(_OUTFLOW_FLAG)
        return predicate

    def _outflow_watchers(self) -> tuple[str, ...]:
        if self._watchers is None:
            self._watchers = tuple(
                inv.inv_id.split(":outflow:")[0] for inv in self._outflow_invariants())
        return self._watchers

    def _record_token_outflow(self, before: dict, after: dict) -> None:
        """Flag every watched contract whose token balance fell during a step.

        Read from the token's own balances rather than from the call path: a
        pull executed inside another contract's frame (a lender collecting its
        fee) still drains the contract the tokens came from, and that contract is
        the one the invariant is about.
        """
        watchers = self._outflow_watchers()
        if not watchers:
            return
        for token in self.targets:
            was = (before.get(token) or {}).get("balanceOf")
            now = (after.get(token) or {}).get("balanceOf")
            if not isinstance(was, dict) or not isinstance(now, dict):
                continue
            for holder in watchers:
                if holder == token:
                    continue
                sub = after.get(holder)
                if not isinstance(sub, dict) or sub.get(_OUTFLOW_FLAG):
                    continue
                if int(now.get(holder, 0) or 0) < int(was.get(holder, 0) or 0):
                    sub[_OUTFLOW_FLAG] = 1

    def _ledger_balance_pairs(self) -> list[tuple[str, str, tuple[str, ...]]]:
        """``(contract, token, available-ledger scalars)`` for a scalar-only pool.

        A contract that keeps its liquidity in *scalars* (``totalPrincipal``,
        ``totalExternalLiquidity``, ...) rather than a per-account mapping derives
        neither a claim solvency (no mapping) nor a reserve-backing (the names are
        not ``reserve``). Its recorded available liquidity must still be covered by
        the token balance it holds -- the ``ledger <= balance`` accounting-drift
        rule. Derived only for exactly one transfer link, only when no claim mapping
        already covers the contract, and only when it already holds at reset (a
        shape false at reset is a different model, not an immediate flag).
        """
        pairs: list[tuple[str, str, tuple[str, ...]]] = []
        for contract, target in self.targets.items():
            reset = target.reset()
            ledgers = tuple(sorted(
                name for name, value in reset.items()
                if isinstance(value, int) and name.lower() in _AVAILABLE_LEDGER_HINTS))
            if not ledgers:
                continue
            if self._claim_mappings(contract):
                continue
            tokens = sorted(token for token, ops in self._token_links(contract).items()
                            if ops & {"transfer", "transferFrom"})
            if len(tokens) != 1:
                continue
            token = tokens[0]
            held = int((reset.get(token) or {}).get("balanceOf", {}).get(contract, 0) or 0) \
                if isinstance(reset.get(token), dict) else 0
            if sum(int(reset.get(name, 0) or 0) for name in ledgers) > held:
                continue
            pairs.append((contract, token, ledgers))
        return pairs

    def _ledger_balance_invariants(self) -> list[InvariantSpec]:
        """The token balance a contract holds covers the available liquidity it records."""
        return [
            InvariantSpec(
                f"{contract}:ledger-balance:{token}",
                (f"{contract}: {token}.balanceOf({contract}) covers "
                 f"sum({', '.join(ledgers)}), the available liquidity it records"),
                self._ledger_balance(contract, token, ledgers),
                severity_if_broken="high",
            )
            for contract, token, ledgers in self._ledger_balance_pairs()
        ]

    def _ledger_balance(self, contract: str, token: str, ledgers: tuple[str, ...]):
        def predicate(state: dict) -> bool:
            sub = state.get(contract) or {}
            held = int((state.get(token) or {}).get("balanceOf", {}).get(contract, 0) or 0)
            owed = sum(int(sub.get(name, 0) or 0) for name in ledgers)
            return held >= owed
        return predicate

    def _solvency(self, contract: str, token: str, mapping: str):
        def predicate(state: dict) -> bool:
            sub = state.get(contract) or {}
            held = int((state.get(token) or {}).get("balanceOf", {}).get(contract, 0) or 0)
            owed = sum(value for value in (sub.get(mapping) or {}).values()
                       if isinstance(value, int))
            return held >= owed
        return predicate

    def _nonzero_shares(self, contract: str):
        def predicate(state: dict) -> bool:
            sub = state[contract]
            if int(sub.get("totalSupply", 0) or 0) == 0:
                return True
            shares = self.targets[contract].view_call(
                sub, "convertToShares", "attacker", (1,),
                on_view=lambda receiver, method, args, caller_state:
                    self._resolve_view(state, contract, receiver, method, args),
            )
            return int(shares) > 0
        return predicate

    def _resolve_view(self, state: dict, caller: str, receiver: str,
                      method: str, args: tuple) -> Any:
        args = tuple(caller if a == "this" else a for a in args)
        candidates = self._receiver_candidates(caller, receiver)
        if len(candidates) > 1:
            reason = (f"ambiguous view receiver {receiver}.{method} in {caller}: "
                      f"{', '.join(candidates)}")
            self._record_unmodelled(reason)
            self.last_outcome = UNMODELLED
            raise ValueError(reason)
        callee_name = candidates[0] if candidates else ""
        callee = self.targets.get(callee_name)
        if callee is not None:
            moved = self._call_in_expression(
                caller, callee_name, callee, receiver, method, args, state,
                "attacker", state.get(caller) or {})
            if moved is not None:
                return moved
            try:
                return callee.view_call(
                    state[callee_name], method, "attacker", tuple(args),
                    on_view=lambda r, m, a, s:
                        self._resolve_view(state, callee_name, r, m, a),
                )
            except (ValueError, TypeError, KeyError):
                pass
        fallback = self._token_view(state.get(callee_name, {}), method, args)
        if fallback is not None:
            return fallback
        raise ValueError(f"no modelled view for {receiver}.{method}")

    @staticmethod
    def _scoped(contract: str, inv: InvariantSpec):
        def predicate(state: dict) -> bool:
            return bool(inv.evaluate(state[contract]))
        return predicate

    def snapshot(self, state: dict) -> dict:
        return {name: self.targets[name].snapshot(state[name]) for name in self.targets}

    def value_snapshot(self, state: dict) -> dict:
        """A flat ``Contract.field`` view, so the value accounting can classify it.

        ``snapshot`` nests one mapping per contract, which is the right shape for
        an invariant that reads a sub-state; a per-actor ledger needs the field
        names, because ``Bank`` alone is not a balance and ``Bank.balanceOf`` is.
        """
        out: dict[str, Any] = {}
        for name, target in self.targets.items():
            for field_name, value in target.snapshot(state[name]).items():
                out[f"{name}.{field_name}"] = value
        return out

    def fresh_instance(self) -> "ProtocolTarget":
        """A new composition with the same roots, children and no shared state.

        The verifier re-runs a witness here, so the instance must expose the same
        attack surface: a dropped ``roots``/``children`` let the re-run start a
        transaction on a sibling or lost a created child the witness needs.
        """
        fresh = ProtocolTarget(
            {name: target.fresh_instance() for name, target in self.targets.items()},
            self.links, self.name, assumed=self.assumed,
            roots=self.roots, children=self.children,
            claim_ledgers=self.claim_ledgers,
            struct_ledgers=self.struct_ledgers,
        )
        fresh.model_coverage = dict(self.model_coverage)
        fresh.seed = copy.deepcopy(self.seed)
        fresh.extra_invariants = list(self.extra_invariants)
        fresh.reentrancy_limit = self.reentrancy_limit
        return fresh

    def _callee_params(self, contract: str, op_name: str, actor: str,
                       params: dict[str, Any]) -> Optional[dict[str, Any]]:
        target = self.targets[contract]
        model = next((m for m in target.op_models() if m.name == op_name), None)
        if model is None:
            return None
        # A link shares parameters by name. A missing name is not zero: applying
        # transfer(to=0, amount=0) fabricates a state change and can make an
        # invariant fail for a call that never happened.
        if any(name not in params for name in model.params):
            return None
        return _with_deploy(params, model.params)

    def _receiver_candidates(self, caller: str, receiver: str) -> tuple[str, ...]:
        """Resolve an interface/base-typed receiver to its concrete contract.

        A state variable typed ``IOracle`` names the interface, not the deployed
        implementation. Exactly one concrete contract that implements it is a
        resolution; two or more is ambiguity and stays unresolved. The interface
        itself is not a candidate: a declaration-only surface has no body to run.
        """
        if (receiver or "").strip() in _SELF_CAST_ARGS:
            # A cast of ``address(this)`` (or the normalised receiver it leaves
            # behind) names the caller object, so the caller's own code runs.
            return (caller,)
        cast = _CAST_RECEIVER_RE.match(receiver)
        if cast and cast.group(1) not in ("payable", "address", "bytes", "string"):
            # ``IERC20(token)`` runs ``IERC20``'s code whatever the argument is.
            typ = cast.group(1)
            if (cast.group(2) or "").strip() in _SELF_CAST_ARGS:
                # ``Base(address(this))`` is the caller object, so Solidity
                # dispatches virtually and the most-derived implementation runs --
                # the caller itself, when the caller is assignable to the cast
                # type. Resolving by type name instead would match every
                # implementation and leave the call unmodelled.
                caller_model = self.targets.get(caller)
                if caller_model is not None and (caller == typ or typ in
                                                 caller_model.contract.bases):
                    return (caller,)
            matches = tuple(
                name for name, candidate in self.targets.items()
                if self._concrete(candidate)
                and (name == typ or typ in candidate.contract.bases)
            )
            if matches:
                return matches
        target = self.targets[caller]
        state_types = dict(target.contract.state_types)
        typ = state_types.get(receiver, "")
        if not typ:
            # A receiver that is an *inlined helper's parameter* has no state
            # type: ``_addReview(..., IEthosProfile ethosProfile)`` calls
            # ``ethosProfile.incrementProfileCount()``, and the composition read
            # the receiver as unknown. A parameter name declared with one type
            # across the contract's functions names that type; two different
            # types make it ambiguous, never a guess.
            typ = _parameter_type(target.contract, receiver)
        if typ:
            # Include the declared type and every concrete derived contract:
            # a base-typed variable may hold any of them, so two candidates are
            # genuinely ambiguous, not a reason to pick the base.
            matches = tuple(
                name for name, candidate in self.targets.items()
                if self._concrete(candidate)
                and (name == typ or typ in candidate.contract.bases)
            )
            if matches:
                return matches
        if receiver in self.targets and self._concrete(self.targets[receiver]):
            return (receiver,)
        return ()

    @staticmethod
    def _concrete(target: SynthesizedTarget) -> bool:
        # An abstract contract or an interface has no deployable code even when
        # it declares a body, so it is never a dispatch candidate. Excluding it
        # is what lets a base-typed variable resolve to the one concrete
        # implementation instead of reading as ambiguous.
        kind = getattr(target.contract, "kind", "")
        if "abstract" in kind or "interface" in kind:
            return False
        return any(not func.declaration_only for func in target.contract.functions)

    def _receiver_contract(self, caller: str, receiver: str) -> str:
        candidates = self._receiver_candidates(caller, receiver)
        return candidates[0] if len(candidates) == 1 else ""

    def _receiver_from_state(self, caller: str, receiver: str,
                             caller_state: dict, actor: str, params: dict,
                             call_ctx: dict) -> tuple[str, ...]:
        """Resolve a receiver whose address the live state holds.

        ``proposals[id].splitData[0].newDAO`` names an address the state keeps;
        when that address is a contract in the tree, the call runs that
        contract's code (the DAO creates a new DAO and calls it). A path the
        parser cannot evaluate, or a value that names no *concrete* contract, is
        no candidate -- the receiver is never guessed.
        """
        try:
            node = parse_expression(receiver)
            value = _eval(node, caller_state, actor, params, call_ctx)
        except (ValueError, TypeError, KeyError, IndexError, AttributeError):
            return ()
        if isinstance(value, str):
            # A string literal evaluates with its surrounding quotes; a state or
            # seed value is bare. Normalise so a child-instance name resolves
            # whether it was written as ``"T#2"`` or held in the state as ``T#2``.
            value = value.strip("\"'")
        if isinstance(value, str):
            # A per-slot child (``__new__T@Parent:slot``) is its own instance:
            # the constructor deployed a distinct contract into that slot.
            if value.startswith(CREATED_PREFIX) and "@" in value:
                instance = value[len(CREATED_PREFIX):]
                if instance in self.targets and self._concrete(self.targets[instance]):
                    return (instance,)
            created = _CREATED_ADDRESS_RE.match(value)
            if created:
                # A factory deployed the child, so its address is a value the
                # model cannot compute; the declared type of the return is what
                # says which code a call on it runs. A child the composition
                # does not carry stays unresolved rather than guessed.
                typ = created.group(1)
                # A factory child of the *same* contract type must run the
                # child, not the parent: ``__new__DAO`` names the DAO the
                # factory deployed (``DAO#2``), and running the parent's code
                # would double its ledger. Prefer a created instance (``T#n``)
                # whose contract is ``typ``; fall back to the declared type / a
                # base only when the composition carries no such instance.
                instances = tuple(
                    name for name, candidate in self.targets.items()
                    if name != typ and self._concrete(candidate)
                    and getattr(candidate.contract, "name", None) == typ
                )
                if instances:
                    return instances
                matches = tuple(
                    name for name, candidate in self.targets.items()
                    if self._concrete(candidate)
                    and (name == typ or typ in candidate.contract.bases)
                )
                if matches:
                    return matches
        if (isinstance(value, str) and value in self.targets
                and self._concrete(self.targets[value])):
            return (value,)
        return ()

    def to_dict(self) -> dict:
        return {"name": self.name, "contracts": sorted(self.targets),
                "links": [l.to_dict() for l in self.links],
                "unmodelled_calls": sorted(self.unmodelled_calls),
                "last_outcome": self.last_outcome}

    def _record_unmodelled(self, message: str) -> None:
        self.unmodelled_calls.add(message)

    def _unmodelled(self, reason: str) -> "CallResult":
        """Refuse a call *and* keep the reason.

        A composed step that is refused because a nested call has no link used
        to return the refusal without recording it, so the operation read as a
        no-op with no gap anywhere: the silent direction. Every refusal now
        carries its reason.
        """
        self._record_unmodelled(reason)
        return unmodelled(reason)

    def _link_params(self, link: Link, params: dict[str, Any]
                     ) -> Optional[dict[str, Any]]:
        if not link.param_map:
            return self._callee_params(link.callee, link.callee_op, "", params)
        target = self.targets.get(link.callee)
        if target is None:
            return None
        model = target.op_model(link.callee_op)
        if model is None:
            return None
        mapped: dict[str, Any] = {}
        for caller_name, callee_name in link.param_map:
            if caller_name not in params:
                return None
            mapped[callee_name] = params[caller_name]
        if any(name not in mapped for name in model.params):
            return None
        return _with_deploy(params, model.params, mapped)

    def _enter_frame(self, contract: str, func: str,
                     model: Any) -> Optional[CallResult]:
        frame = f"{contract}.{func}"
        if frame in self._call_stack:
            if model is not None and getattr(model, "non_reentrant", False):
                return reverted(f"nonReentrant guard at {frame}")
            if len(self._call_stack) >= self.reentrancy_limit:
                reason = f"reentrancy depth limit at {frame}"
                self._record_unmodelled(reason)
                return self._unmodelled(reason)
        self._call_stack += (frame,)
        return None

    def _pop_frame(self) -> None:
        if self._call_stack:
            self._call_stack = self._call_stack[:-1]

    def _make_on_view(self, contract: str, state: dict, actor: str,
                      op: str = ""):
        def on_view(receiver: str, method: str, args: tuple,
                    caller_state: dict) -> Any:
            candidates = self._receiver_candidates(contract, receiver)
            if len(candidates) > 1:
                reason = (f"ambiguous view receiver {receiver}.{method} in "
                          f"{contract}: {', '.join(candidates)}")
                self._record_unmodelled(reason)
                self.last_outcome = UNMODELLED
                raise ValueError(reason)
            callee_name = candidates[0] if candidates else ""
            callee = self.targets.get(callee_name)
            if method == "__balance__":
                # ``x.balance`` for a contract ``x``: its ether in the composed state.
                return (state.get(callee_name) or {}).get(_ETHER, 0)
            normalized = tuple(contract if a == "this" else a for a in args)
            if callee is not None:
                moved = self._call_in_expression(
                    contract, callee_name, callee, receiver, method, normalized,
                    state, actor, caller_state, caller_op=op)
                if moved is not None:
                    return moved
                try:
                    return callee.view_call(
                        state[callee_name], method, actor, normalized,
                        on_view=self._make_on_view(callee_name, state, actor),
                    )
                except (ValueError, TypeError, KeyError):
                    pass
            fallback = self._token_view(state.get(callee_name, {}), method,
                                        normalized)
            if fallback is not None:
                return fallback
            raise ValueError(f"no modelled view for {receiver}.{method}")
        return on_view

    def _call_in_expression(self, caller: str, callee_name: str, callee: Any,
                            receiver: str, method: str, args: tuple,
                            state: dict, actor: str, caller_state: dict,
                            caller_op: str = "") -> Any:
        """Run a state-changing call that appears inside an expression.

        ``require(token.transferFrom(...))`` is the most common DeFi idiom, and
        evaluating it as a view returned a value while the token never moved.
        Returns ``None`` when the callee operation is a genuine view, so the
        caller falls back to the view path.
        """
        model = callee.op_model(method)
        if model is None or not model.modelled:
            return None
        if not (model.effects or model.calls):
            return None
        result = self._execute_callee(
            caller, caller_op, _Call(receiver=receiver, op=method), state, actor,
            {}, caller_state, {}, arg_values=args)
        if not result.returned:
            raise ValueError(f"{receiver}.{method} reverted")
        return result.values[0] if result.values else True

    def _record_fired(self, caller: str, caller_op: str, callee: str,
                      callee_op: str) -> None:
        """Record a call the body made, keyed by the callee's *declared* type.

        A call resolved to a child instance (``T@Parent:slot`` or ``T#2``) still
        satisfies the static link ``caller_op -> T.callee_op``; recording the
        base name too keeps the link from running the same call a second time.
        """
        self._fired.add((caller, caller_op, callee, callee_op))
        base = callee.split("@", 1)[0].split("#", 1)[0]
        if base != callee:
            self._fired.add((caller, caller_op, base, callee_op))

    def _execute_callee(self, caller_contract: str, caller_op: str, call,
                        state: dict, actor: str, params: dict,
                        caller_state: dict, call_ctx: dict,
                        arg_values: Optional[tuple] = None,
                        real_actor: Optional[str] = None,
                        root_params: Optional[dict] = None) -> CallResult:
        real_actor = real_actor or actor
        root_params = root_params if root_params is not None else params
        # The ether leaves before the callee runs, whoever the callee is. A
        # balance that does not cover it means no transfer at all: ``transfer``
        # reverts the caller, ``call``/``send`` return false.
        frame = call_ctx.get("params") or params
        spent = _spend_ether(call, caller_state, actor, frame, call_ctx,
                             recipient=_transfer_recipient(call, caller_state,
                                                           actor, frame, call_ctx))
        if spent is False:
            if call.op == "transfer":
                return reverted()
            return returned(False)
        # A callback to the actor is checked first: ``_recipient.call.value(v)()``
        # is the reentry point, not a plain payment.
        if _may_call_actor(call, params=frame, actor=real_actor,
                            state=caller_state):
            return self._reenter(call, caller_contract, caller_op, state,
                                 caller_state, real_actor, params, call_ctx,
                                 real_actor=real_actor,
                                 root_params=root_params)
        if is_value_only_call(call):
            # A low-level ``x.call.value(v)()`` with no calldata pays ``x`` and
            # runs only its ether intake; it is a native payment, not
            # ``x.call``. A ``.call`` with calldata stays a real call.
            return returned(True)
        # A receiver whose live state holds a concrete contract name wins over
        # its declared type: the DAO's ``newDAO.createTokenProxy`` names a
        # freshly-created child DAO the state keeps, so the call must run the
        # child's code, not the parent's. A path the state does not resolve
        # (unset, or not a concrete contract) falls back to the declared type.
        candidates = self._receiver_from_state(
            caller_contract, call.receiver, caller_state, actor, frame,
            call_ctx)
        if not candidates:
            candidates = self._receiver_candidates(caller_contract, call.receiver)
        if not candidates:
            if is_native_transfer(call):
                # The ether already moved; a native payment runs no callee code
                # the model needs, so the call returns instead of being a gap.
                return returned(True)
            reason = (f"unresolved receiver {call.receiver}.{call.op} "
                      f"in {caller_contract}.{caller_op}")
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        if len(candidates) > 1:
            reason = (f"ambiguous receiver {call.receiver}.{call.op} in "
                      f"{caller_contract}.{caller_op}: "
                      f"{', '.join(candidates)}")
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        callee_name = candidates[0]
        callee = self.targets.get(callee_name)
        if callee is None:
            reason = f"unknown callee contract {callee_name}"
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        if arg_values is not None:
            args = arg_values
        elif call.op == "delegatecall":
            # A delegatecall forwards the caller's calldata, so the same-named
            # callee receives the caller's own arguments (``msg.data`` is not
            # re-evaluated in the callee's frame); filled from ``params`` below.
            args = None
        else:
            try:
                args = tuple(
                    caller_contract if value == "this" else value
                    for value in (_eval(arg, caller_state, actor, frame, call_ctx)
                                  for arg in call.args)
                )
            except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
                reason = f"cannot evaluate call arguments for {callee_name}.{call.op}: {exc}"
                self._record_unmodelled(reason)
                return self._unmodelled(reason)
        op_for_model = caller_op if call.op == "delegatecall" else call.op
        callee_model = callee.op_model(op_for_model)
        if callee_model is None or not callee_model.modelled:
            token_result = self._token_call(
                callee_name, state[callee_name], call.op, args, caller_contract)
            if token_result is None:
                reason = (f"callee {callee_name}.{call.op} is not modelled and "
                          "has no structural fallback")
                self._record_unmodelled(reason)
                return self._unmodelled(reason)
            if not token_result:
                return reverted(f"structural call {callee_name}.{call.op} reverted")
            self._record_fired(caller_contract, caller_op, callee_name, call.op)
            return returned()
        if args is None:
            # A delegatecall forwarded the caller's calldata: the same-named
            # callee reads the caller's own arguments.
            args = tuple(params.get(name, 0) for name in callee_model.params)
        if len(args) != len(callee_model.params):
            reason = (f"callee {callee_name}.{call.op} expects "
                      f"{len(callee_model.params)} argument(s), got {len(args)}")
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        callee_params = dict(zip(callee_model.params, args))
        if call.value is not None:
            # A call that carries ether passes ``msg.value`` to the callee. A
            # pre-0.5 function reads ``msg.value`` without a ``payable`` keyword,
            # so the value must be bound from the call, not from the callee's
            # mutability (``createTokenProxy`` reverts unless ``msg.value > 0``).
            try:
                callee_params["__value__"] = _eval(
                    call.value, caller_state, actor, frame, call_ctx)
            except (ValueError, TypeError, KeyError):
                callee_params["__value__"] = 0
        if _REENTER_PARAM in params:
            callee_params[_REENTER_PARAM] = params[_REENTER_PARAM]
        entered = self._enter_frame(callee_name, call.op, callee_model)
        if entered is not None:
            return entered
        try:
            self.last_outcome = "COMPLETED"
            callee_state = (caller_state if call.op == "delegatecall"
                            else state[callee_name])
            # A delegatecall preserves ``msg.sender``: the delegated code sees the
            # original caller, not the delegator that relayed the call.
            callee_actor = actor if call.op == "delegatecall" else caller_contract
            ok = callee.apply_ordered(
                callee_state, callee_model, callee_actor, callee_params,
                on_call=self._make_on_call(callee_name, call.op, callee_params,
                                           state, caller_contract,
                                           real_actor=real_actor,
                                           root_params=root_params),
                on_view=self._make_on_view(callee_name, state, caller_contract),
            )
            if not ok:
                if self.last_outcome == UNMODELLED:
                    return self._unmodelled(f"nested call in {callee_name}.{call.op} is unmodelled")
                return reverted(f"{callee_name}.{call.op} reverted")
            targets = call.assign_targets or (
                (call.assign_to,) if call.assign_to else ())
            if call.assign_lvalue is not None or call.require_return:
                targets = ("__value__",)
            if targets:
                if call.op == "delegatecall" and (
                        callee_model.return_expr is None
                        and not callee_model.return_exprs):
                    # A low-level delegatecall reports its own success flag, not
                    # the delegated body's (absent) return value: ``(bool ok,) =
                    # impl.delegatecall(data)`` reads success, not a return.
                    self._record_fired(caller_contract, caller_op, callee_name, call.op)
                    return returned(*((True,) * len(targets)))
                if callee_model.return_expr is None and not callee_model.return_exprs:
                    reason = (f"return value of {callee_name}.{call.op} is not "
                              "modelled")
                    self._record_unmodelled(reason)
                    return self._unmodelled(reason)
                try:
                    values = callee.view_call_values(
                        callee_state, op_for_model, caller_contract, args,
                        on_view=self._make_on_view(callee_name, state, caller_contract),
                        frame=callee_params,
                        check_guards=callee_model.mutability in (
                            "view", "pure", "constant"))
                except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
                    reason = (f"cannot evaluate return value of "
                              f"{callee_name}.{call.op}: {exc}")
                    self._record_unmodelled(reason)
                    return self._unmodelled(reason)
                if len(values) < len(targets):
                    reason = (f"{callee_name}.{call.op} returns {len(values)} "
                              f"value(s), assignment needs {len(targets)}")
                    self._record_unmodelled(reason)
                    return self._unmodelled(reason)
                self._record_fired(caller_contract, caller_op, callee_name, call.op)
                return returned(*values)
            self._record_fired(caller_contract, caller_op, callee_name, call.op)
            return returned()
        except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
            reason = f"cannot apply {callee_name}.{call.op}: {exc}"
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        finally:
            self._pop_frame()

    def _reenter(self, call, caller_contract: str, caller_op: str, state: dict,
                 caller_state: dict, actor: str, params: dict,
                 call_ctx: dict, real_actor: Optional[str] = None,
                 root_params: Optional[dict] = None) -> CallResult:
        """The actor's callback, executed at the call point on the live state.

        The caller's writes *before* the call are visible to the re-entered
        operation, and its writes are visible to the caller's continuation.
        That interleaving is the whole bug class: a balance debited after the
        call is debited twice. The re-entry runs as the *real* external actor
        (``msg.sender``), even when the callback was reached through a helper or
        a linked contract.
        """
        real_actor = real_actor or actor
        root_params = root_params if root_params is not None else params
        where = f"{caller_contract}.{caller_op} -> {call.receiver}.{call.op}"
        choice = params.get(_REENTER_PARAM)
        if not choice or choice == "none":
            # The actor may always decline and let the call succeed; that is a
            # reachable path, not a gap.
            return returned(True)
        contract, _, op_name = choice.partition(".")
        callee = self.targets.get(contract)
        model = callee.op_model(op_name) if callee is not None else None
        if callee is None or model is None or not model.modelled:
            reason = f"{where}: re-entry target {choice} is not modelled"
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        # The re-entry is the root operation (or another the root actor can run);
        # its parameters come from the root frame, not the deeper callback frame.
        callee_params = {name: root_params[name] for name in model.params
                         if name in root_params}
        callee_params.update({name: params[name] for name in model.params
                              if name in params and name not in callee_params})
        if call.value is not None and "__value__" not in callee_params:
            # A payable callback receives the value the call carried: the actor
            # sends back what it was just paid, never an invented amount. Without
            # this the re-entered operation credited its ledger and no ether
            # arrived, so a *guarded* bank's callback read as an unbacked claim.
            try:
                callee_params["__value__"] = _eval(
                    call.value, caller_state, real_actor, params, call_ctx)
            except (ValueError, TypeError, KeyError, ZeroDivisionError):
                # An unreadable value is not zero: leave it missing so the
                # re-entry is not offered and the reason names the gap.
                pass
        missing = [name for name in model.params if name not in callee_params]
        if missing:
            reason = (f"{where}: re-entry {choice} needs {', '.join(missing)}, "
                      "which the calling operation does not carry")
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        entered = self._enter_frame(contract, op_name, model)
        if entered is not None:
            if entered.status == UNMODELLED:
                # The depth bound is a gap, but declining the callback is always
                # available to the actor, so the path continues on that branch.
                self._record_unmodelled(f"{entered.reason}; the actor declines")
                return returned(True)
            return entered
        # A view inside the re-entered operation must read the caller's live
        # state, not the pre-call snapshot.
        live = dict(state)
        live[caller_contract] = caller_state
        target_state = (caller_state if contract == caller_contract
                        else state[contract])
        nested = dict(callee_params)
        if _REENTER_PARAM in params:
            nested[_REENTER_PARAM] = params[_REENTER_PARAM]
        try:
            self.last_outcome = "COMPLETED"
            ok = callee.apply_ordered(
                target_state, model, real_actor, nested,
                on_call=self._make_on_call(contract, op_name, nested, live,
                                           real_actor, real_actor=real_actor,
                                           root_params=root_params),
                on_view=self._make_on_view(contract, live, real_actor),
            )
            if not ok:
                if self.last_outcome == UNMODELLED:
                    return self._unmodelled(f"nested call in re-entry {choice} is unmodelled")
                return reverted(f"re-entry {choice} reverted")
            self._fired.add((caller_contract, caller_op, contract, op_name))
            return returned(True)
        except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
            reason = f"{where}: cannot apply re-entry {choice}: {exc}"
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        finally:
            self._pop_frame()

    def _make_on_call(self, caller_contract: str, caller_op: str,
                      params: dict, state: dict, actor: str,
                      real_actor: Optional[str] = None,
                      root_params: Optional[dict] = None):
        # ``actor`` is the callee's ``msg.sender`` (the calling contract); the
        # *real* actor is the external caller who can re-enter. A callback to the
        # real actor one hop deeper is still the attacker's callback, and the
        # re-entered operation draws its parameters from the root frame.
        real_actor = real_actor or actor
        root_params = root_params if root_params is not None else params

        def on_call(call, caller_state: dict,
                    call_ctx: dict | None = None) -> CallResult:
            call_ctx = call_ctx or {}
            try:
                if call.condition is not None and not _eval(
                        call.condition, caller_state, actor, params, call_ctx):
                    return returned()
                result = self._execute_callee(
                    caller_contract, caller_op, call, state, actor, params,
                    caller_state, call_ctx, real_actor=real_actor,
                    root_params=root_params)
                self.last_outcome = result.status
                return result
            except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
                reason = f"call in {caller_contract}.{caller_op} failed: {exc}"
                self._record_unmodelled(reason)
                self.last_outcome = UNMODELLED
                return self._unmodelled(reason)
        return on_call

    def _execute_link(self, link: Link, state: dict, actor: str,
                      params: dict) -> CallResult:
        callee = self.targets.get(link.callee)
        if callee is None:
            reason = f"link callee {link.callee} is unknown"
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        callee_params = self._link_params(link, params)
        if callee_params is not None and _REENTER_PARAM in params:
            callee_params[_REENTER_PARAM] = params[_REENTER_PARAM]
        if callee_params is None:
            reason = (f"link {link.caller}.{link.caller_op} -> "
                      f"{link.callee}.{link.callee_op} has no complete parameter map")
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        callee_model = callee.op_model(link.callee_op)
        if callee_model is None:
            reason = f"link callee {link.callee}.{link.callee_op} is not modelled"
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        entered = self._enter_frame(link.callee, link.callee_op, callee_model)
        if entered is not None:
            return entered
        try:
            self.last_outcome = "COMPLETED"
            # A delegatecall runs the callee's code in the *caller's* storage, so
            # a proxy delegator and its implementation share one sub-state. A
            # plain call keeps the callee's own storage.
            target_state = state[link.caller] if link.delegate else state[link.callee]
            callee.last_failure = None
            callee.last_failure_kind = None
            if not callee.apply_ordered(
                    target_state, callee_model, actor, callee_params,
                    on_call=self._make_on_call(link.callee, link.callee_op,
                                               callee_params, state, actor),
                    on_view=self._make_on_view(link.callee, state, actor,
                                               link.callee_op)):
                if self.last_outcome == UNMODELLED:
                    return self._unmodelled(f"nested call in {link.callee}.{link.callee_op} is unmodelled")
                if getattr(callee, "last_failure_kind", None) == "unmodelled":
                    reason = (callee.last_failure
                              or f"{link.callee}.{link.callee_op} could not be modelled")
                    self._record_unmodelled(reason)
                    return self._unmodelled(reason)
                return reverted(f"{link.callee}.{link.callee_op} reverted")
            args = tuple(callee_params.get(name, 0) for name in callee_model.params)
            values: tuple[Any, ...] | None = None
            for caller_field, callee_field in link.return_map:
                if callee_model.return_expr is None and not callee_model.return_exprs:
                    reason = f"return value of {link.callee}.{link.callee_op} is not modelled"
                    self._record_unmodelled(reason)
                    return self._unmodelled(reason)
                try:
                    if values is None:
                        values = callee.view_call_values(
                            state[link.callee], link.callee_op, actor, args,
                            on_view=self._make_on_view(link.callee, state, actor))
                    if callee_field in callee_model.return_names:
                        index = callee_model.return_names.index(callee_field)
                    elif len(values) == 1:
                        index = 0
                    else:
                        reason = (f"return value {callee_field!r} of "
                                  f"{link.callee}.{link.callee_op} is not named "
                                  f"among {callee_model.return_names}")
                        self._record_unmodelled(reason)
                        return self._unmodelled(reason)
                    value = values[index]
                except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
                    reason = f"cannot read return value {callee_field}: {exc}"
                    self._record_unmodelled(reason)
                    return self._unmodelled(reason)
                state[link.caller][caller_field] = value
            self._fired.add((link.caller, link.caller_op, link.callee, link.callee_op))
            return returned()
        except (ValueError, TypeError, KeyError, ZeroDivisionError) as exc:
            reason = f"cannot apply link {link.caller}.{link.caller_op}: {exc}"
            self._record_unmodelled(reason)
            return self._unmodelled(reason)
        finally:
            self._pop_frame()

    def step(self, state: dict, op_name: str, actor: str, params: dict[str, Any]) -> None:
        if "." not in op_name:
            self.last_outcome = UNMODELLED
            return
        self.last_failure = None
        contract, func = op_name.split(".", 1)
        target = self.targets.get(contract)
        if target is None:
            self.last_outcome = UNMODELLED
            return
        model = target.op_model(func)
        if model is None:
            self.last_outcome = UNMODELLED
            return
        snapshot = copy.deepcopy(state)
        entered = self._enter_frame(contract, func, model)
        if entered is not None:
            self.last_outcome = entered.status
            if entered.unmodelled:
                self._record_unmodelled(entered.reason)
            return
        self._fired = set()
        try:
            if not model.modelled:
                # A direct ERC20 operation can still be applied by the
                # structural token model when its local variable or nested
                # mapping is outside the statement subset.
                args = tuple(params.get(name, 0) for name in model.params)
                token_result = self._token_call(contract, state[contract], func,
                                                args, actor)
                if token_result is None:
                    detail = ", ".join(getattr(model, "unmodelled", ()) or ())
                    reason = (f"operation {op_name} is unmodelled"
                              + (f": {detail}" if detail else ""))
                    self.last_failure = reason
                    self._record_unmodelled(reason)
                    self.last_outcome = UNMODELLED
                    return
                if not token_result:
                    state.clear()
                    state.update(snapshot)
                    self.last_outcome = REVERTED
                    return
            else:
                self.last_outcome = "COMPLETED"
                # A reason from an earlier step must not classify this one.
                target.last_failure = None
                target.last_failure_kind = None
                ok = target.apply_ordered(
                    state[contract], model, actor, params,
                    on_call=self._make_on_call(contract, func, params, state, actor),
                    on_view=self._make_on_view(contract, state, actor, func),
                )
                if not ok:
                    state.clear()
                    state.update(snapshot)
                    if self.last_outcome != UNMODELLED:
                        if getattr(target, "last_failure_kind", None) == "unmodelled":
                            # The body could not be read (a helper that can revert,
                            # an unknown call): a failure to model, never a bounded
                            # negative.
                            reason = (target.last_failure
                                      or f"{op_name} could not be modelled")
                            self.last_failure = reason
                            self._record_unmodelled(reason)
                            self.last_outcome = UNMODELLED
                        else:
                            self.last_outcome = REVERTED
                            # A revert carries the guard the sub-target refused.
                            # Dropping it made every composed refusal report
                            # "REVERTED" with no reason at all, so the planner
                            # and the operator could not see what the step needed.
                            self.last_failure = (target.last_failure
                                                 or f"{op_name} reverts")
                    return
                # The composed target applies the operation directly, so the
                # per-target note hooks the single-contract path runs in
                # ``step`` must run here too -- a share-price payout that
                # lowered the ether backing is only visible after the apply.
                if getattr(target, "_share_price", None):
                    target._note_share_price(state[contract])
            for link in self.links:
                if link.caller != contract or link.caller_op != func:
                    continue
                if (contract, func, link.callee, link.callee_op) in self._fired:
                    continue
                callee_target = self.targets.get(link.callee)
                if (link.delegate and callee_target is not None
                        and model is callee_target.op_model(link.callee_op)):
                    # A proxy delegator's forwarder op IS the delegate's body
                    # (injected in build_protocol and applied above); the link is
                    # the delegation itself, not a call the body makes, so it must
                    # not run a second time.
                    continue
                result = self._execute_link(link, state, actor, params)
                if not result.returned:
                    state.clear()
                    state.update(snapshot)
                    self.last_outcome = result.status
                    return
            self._record_token_outflow(snapshot, state)
            self.last_outcome = "COMPLETED"
        finally:
            self._pop_frame()

    @staticmethod
    def _token_view(token_state: dict, method: str, args: tuple) -> Any:
        """Read an ERC20-like mapping getter the scanner did not emit as a fn."""
        if method == "balanceOf" and isinstance(token_state.get("balanceOf"), dict):
            return int(token_state["balanceOf"].get(args[0] if args else "attacker", 0) or 0)
        if method == "allowance" and isinstance(token_state.get("allowance"), dict):
            inner = token_state["allowance"].get(args[0] if args else "", {})
            return int((inner or {}).get(args[1] if len(args) > 1 else "", 0) or 0)
        if method == "totalSupply" and "totalSupply" in token_state:
            return int(token_state.get("totalSupply", 0) or 0)
        if method == "decimals":
            return 18
        return None

    @staticmethod
    def _token_call(token_name: str, token_state: dict, op: str,
                    args: tuple, actor: str) -> Optional[bool]:
        """Apply ERC20-like state transitions structurally.

        The scanner recovers mappings but not the local variable in
        ``transferFrom``; this fallback is selected by shape (a ``balanceOf``
        mapping), never by a token name. It returns ``None`` when the callee is
        not token-like, so an unknown call is skipped rather than guessed.
        """
        balances = token_state.get("balanceOf")
        if not isinstance(balances, dict):
            return None

        def bal(key: str) -> int:
            return int(balances.get(key, 0) or 0)

        def set_bal(key: str, value: int) -> None:
            if value < 0:
                raise ValueError("balance underflow")
            balances[key] = value

        if op == "mint":
            to = args[0] if args else actor
            amount = int(args[1] if len(args) > 1 else 0)
            set_bal(to, bal(to) + amount)
            token_state["totalSupply"] = int(token_state.get("totalSupply", 0) or 0) + amount
            return True
        if op == "burn":
            amount = int(args[0] if args else 0)
            if bal(actor) < amount:
                return False
            set_bal(actor, bal(actor) - amount)
            token_state["totalSupply"] = int(token_state.get("totalSupply", 0) or 0) - amount
            return True
        if op == "transfer":
            to = args[0] if args else ""
            amount = int(args[1] if len(args) > 1 else 0)
            if bal(actor) < amount:
                return False
            set_bal(actor, bal(actor) - amount)
            set_bal(to, bal(to) + amount)
            return True
        if op == "transferFrom":
            frm = args[0] if args else ""
            to = args[1] if len(args) > 1 else ""
            amount = int(args[2] if len(args) > 2 else 0)
            allowance = token_state.setdefault("allowance", {})
            if not isinstance(allowance, dict):
                return False
            inner = allowance.setdefault(frm, {})
            allowed = int((inner or {}).get(actor, 0) or 0)
            if allowed < amount or bal(frm) < amount:
                return False
            inner[actor] = allowed - amount
            set_bal(frm, bal(frm) - amount)
            set_bal(to, bal(to) + amount)
            return True
        if op == "approve":
            spender = args[0] if args else ""
            amount = int(args[1] if len(args) > 1 else 0)
            allowance = token_state.setdefault("allowance", {})
            if not isinstance(allowance, dict):
                return False
            allowance.setdefault(actor, {})[spender] = amount
            return True
        return None



def _link_closure(roots: tuple[str, ...], graph: CallGraph,
                  explicit: tuple[Link, ...],
                  contracts: dict[str, ContractSurface],
                  max_contracts: Optional[int] = None,
                  skip: Optional[Callable[[str], bool]] = None,
                  ) -> tuple[set[str], list[str], list[str]]:
    """The roots, every contract they reach through a link, and their bases.

    Composing a whole tree when one contract is named inflates the search with
    unrelated siblings. The closure keeps the target, the contracts it actually
    calls, and the base contracts it inherits from (dropping a base would break
    synthesis), and nothing else.

    ``skip`` names a contract the composition must not enter -- a vendored
    dependency implementation, which is not the program's attack surface: an
    attacker calls the target, not the library it happens to use. Its calls stay
    unresolved links and are named.

    ``max_contracts`` bounds the *searchable* contracts -- the ones that bring
    operations into the alphabet -- because the certifier enumerates sequences
    over every composed operation. Inherited bases are kept past the cap: they
    add state and modifiers, not entry points, and a base's functions are
    measured in the derived contract. The cap is never silent: what it left out
    is returned so the report can name it, and a call into a dropped contract
    stays an unresolved link -- a gap, never a no-op.
    """
    pairs = [(edge.caller, edge.callee) for edge in graph.edges]
    pairs += [(link.caller, link.callee) for link in explicit]
    searchable: list[str] = []
    seen: set[str] = set()

    def add(name: str) -> bool:
        if not name or name in seen or name not in contracts:
            return False
        seen.add(name)
        searchable.append(name)
        return True

    for root in roots:
        add(root)
    # A true breadth-first walk, so the cap keeps the contracts *closest* to the
    # target. Iterative relaxation over a flat edge list let a far-away
    # dependency enter before a direct callee, and the cap then kept the wrong
    # half of the tree.
    from collections import deque

    callees_of: dict[str, list[str]] = {}
    for caller, callee in pairs:
        callees_of.setdefault(caller, []).append(callee)
    # A contract that calls the target is part of its attack surface, and its
    # own callees are part of it too: a debt token (Btc4Stable) calls a vault, an
    # oracle and a loan manager, and dropping them made every call into one an
    # "unresolved receiver". One hop of callers, roots only, only while the
    # composition stays small enough to search; their callees are then walked
    # exactly like the root's.
    callers = {caller for caller, callee in pairs if callee in roots}
    queue = deque(root for root in roots if root)
    if callers and len(seen | callers) <= _MAX_COMPOSED:
        for caller in sorted(callers):
            if add(caller):
                queue.append(caller)
    skipped: set[str] = set()
    while queue:
        caller = queue.popleft()
        for callee in callees_of.get(caller, ()):
            if callee in seen or callee not in contracts:
                continue
            if skip is not None and skip(callee):
                skipped.add(callee)
                continue
            if max_contracts is not None and len(searchable) >= max_contracts:
                continue
            add(callee)
            queue.append(callee)
    dropped = sorted({callee for caller, callee in pairs
                      if caller in seen and callee not in seen} - skipped)
    closure = set(searchable)
    # A base contract is part of the target even though it is not a callee.
    frontier = list(searchable)
    while frontier:
        name = frontier.pop()
        surface = contracts.get(name)
        if surface is None:
            continue
        for base in surface.bases:
            if base in contracts and base not in closure:
                closure.add(base)
                frontier.append(base)
    return (closure,
            [name for name in dropped if name not in closure],
            sorted(name for name in skipped if name not in closure))


def _referenced_type_surfaces(
    composed: dict[str, ContractSurface],
    available: dict[str, ContractSurface],
    assumed: tuple[str, ...] = (),
) -> dict[str, ContractSurface]:
    """The interface a composed contract *names as a type*, kept in the map.

    A cast (``IERC20(pool.token)``) names the type whose code runs, and the
    composition closure follows calls, not types -- so the interface was dropped
    and 47 receivers on one real protocol became "cannot be resolved". Only an
    interface (or a token the canonical assumption already replaced) is added
    back: a concrete sibling would make a base-typed receiver ambiguous.
    """
    names: set[str] = set()
    for surface in composed.values():
        names.update(_bare_type(typ) for _name, typ in dict(surface.state_types).items())
        for func in surface.functions:
            names.update(_bare_type(decl) for decl in func.params)
            for match in re.finditer(r"\b([A-Z][A-Za-z0-9_]*)\s*\(", func.body or ""):
                names.add(match.group(1))
    out: dict[str, ContractSurface] = {}
    for name in names:
        surface = available.get(name)
        if surface is None or name in composed:
            continue
        if getattr(surface, "kind", "") == "interface" or name in assumed:
            out[name] = surface
    return out


def _child_instance_markers(targets: dict[str, SynthesizedTarget]) -> set[str]:
    """The ``T#2`` names a synthesized target deploys (a ``new T(...)`` marker)."""
    names: set[str] = set()

    def add(value: object) -> None:
        if (isinstance(value, tuple) and len(value) == 2 and value[0] == "str"
                and isinstance(value[1], str)):
            text = value[1].strip("\"'")
            if text.endswith("#2"):
                names.add(text)

    def scan(model: object) -> None:
        for item in getattr(model, "ordered", ()) or ():
            add(getattr(item, "value", None))
        add(getattr(model, "return_expr", None))
        for expr in getattr(model, "return_exprs", ()) or ():
            add(expr)

    for target in targets.values():
        for model in target.op_models():
            scan(model)
        for model in getattr(target, "_callables", {}).values():
            scan(model)
    return names


def _creation_seeds(reports: dict[str, "SynthesisReport"]
                    ) -> tuple[dict[str, dict], dict[str, tuple[str, ...]],
                               list[str]]:
    """Group every applied creation's bound constructor state by child marker.

    Two creations of one type with different seeds are ambiguous: the model keeps
    a single instance per type, so it cannot apply both. Such a marker is left
    unseeded and named -- a guess between two real deployments would be worse than
    the honest gap.

    A creation whose arguments are the creating function's own parameters has no
    fixed value to seed: its value-typed slots are declared deployment inputs of
    the child instance (``deploy_inputs``), offered to the operations whose guard
    reads them, and its pointer/authority slots stay at the third-party default.
    """
    seeds: dict[str, dict] = {}
    inputs: dict[str, set[str]] = {}
    unseeded: dict[str, set[str]] = {}
    conflicted: set[str] = set()
    for report in reports.values():
        for binding in getattr(report, "creations", ()) or ():
            if not binding.applied:
                continue
            marker = binding.effect.marker
            values = dict(binding.seed)
            if marker in seeds and seeds[marker] != values:
                conflicted.add(marker)
            else:
                seeds.setdefault(marker, values)
            inputs.setdefault(marker, set()).update(binding.deploy_inputs)
            unseeded.setdefault(marker, set()).update(binding.unseeded)
    notes: list[str] = []
    for marker in sorted(unseeded):
        notes.append(
            f"{marker}: the creation's caller-chosen pointer/authority slot(s) "
            f"{', '.join(sorted(unseeded[marker]))} stay at the third-party "
            "default; a guessed value would hand the caller a privilege the "
            "deployment did not give it")
    for marker in sorted(conflicted):
        seeds.pop(marker, None)
        inputs.pop(marker, None)
        notes.append(
            f"{marker}: more than one creation of the same type passes different "
            "constructor arguments; the model keeps one instance, so none is "
            "applied and the child's constructor state is not asserted")
    return seeds, {m: tuple(sorted(v)) for m, v in inputs.items()}, notes


def _apply_creation_inputs(target, inputs: tuple[str, ...]) -> None:
    """Declare a creation's caller-chosen slots as the child's deployment inputs."""
    if inputs:
        target.deploy_inputs = tuple(sorted(set(target.deploy_inputs)
                                            | set(inputs)))


def _carries_bodies(surface: ContractSurface) -> bool:
    return any((func.body or "").strip() for func in surface.functions)


def _merge_declarations(declarations: dict[str, ContractSurface],
                        bodies: dict[str, ContractSurface]
                        ) -> dict[str, ContractSurface]:
    """``bodies`` wins, except where it carries no function bodies at all.

    A compiled surface is the better reader of the code it contains, but a
    compiler AST can arrive with every body empty -- and it then shadowed the
    declaration source that had them. Measured on a live bridge: the compiled
    ``AccessControl`` had ``hasRole``/``_checkRole`` with empty bodies, so
    ``_checkRole`` was never recognised as a guard-only helper, ``onlyRole`` was
    never lowered, and an ``onlyRole(ADMIN)`` function was modelled **unguarded**
    and reported reachable by an unprivileged actor.
    """
    merged = dict(declarations)
    for name, surface in bodies.items():
        prior = merged.get(name)
        if (prior is not None and _carries_bodies(prior)
                and not _carries_bodies(surface)):
            continue
        merged[name] = surface
    return merged


def _prefer_bodies(surfaces: dict[str, ContractSurface],
                   alternatives: dict[str, ContractSurface]
                   ) -> dict[str, ContractSurface]:
    """Replace a surface that carries no bodies with one that does.

    The companion of :func:`_merge_declarations`, for the contract being
    modelled rather than the base it inherits: a compiled surface can arrive
    with every body empty, and synthesising it models nothing -- no guard, no
    effect -- which reads as a clean target.
    """
    out: dict[str, ContractSurface] = {}
    for name, surface in surfaces.items():
        alt = alternatives.get(name)
        if alt is not None and _carries_bodies(alt) and not _carries_bodies(surface):
            out[name] = alt
        else:
            out[name] = surface
    return out


def build_protocol(
    contracts: dict[str, ContractSurface],
    *,
    links: tuple[Link, ...] = (),
    name: str = "protocol",
    infer_links: bool = False,
    graph: CallGraph | None = None,
    roots: tuple[str, ...] = (),
    max_contracts: Optional[int] = None,
    skip: Optional[Callable[[str], bool]] = None,
    declarations: Optional[dict[str, ContractSurface]] = None,
    assumed_tokens: tuple[str, ...] = (),
) -> tuple[ProtocolTarget, ProtocolReport]:
    """Synthesize each contract and compose them with explicit and/or inferred links.

    ``roots`` restricts the composition to those contracts' link closure. It is
    how a named target is investigated without every unrelated sibling in the
    tree inflating the search; empty composes every supplied contract.

    ``declarations`` is a *readable* surface set that is never composed: the
    inherited bases, libraries and interfaces a project imports from its
    dependencies. Reading them is what lets ``onlyOwner``/``onlyRole`` and
    ``SafeCast`` resolve; composing them would make a dependency a target, and a
    library's own behaviour is not the protocol's attack surface.

    ``assumed_tokens`` names the interfaces a caller composed a standard ERC20
    for (``token_interface.assume_referenced_erc20``). The composition seeds
    actor balances in them, so a pull-based operation is fundable; without it the
    token is composed but every actor starts at zero and the first
    ``transferFrom`` reverts.
    """
    all_contracts = dict(contracts)
    declarations = dict(declarations or {})
    contracts, assumed_notes, assumed = assume_standard_erc20(all_contracts)
    contracts = _prefer_bodies(contracts, {**all_contracts, **declarations})
    graph_supplied = graph is not None
    if graph is None:
        # Resolve inheritance before inferring edges: a state variable declared
        # in a base contract (the DAO's ``ManagedAccount rewardAccount`` lives in
        # ``DAOInterface``) must resolve to its contract, or the reentrancy call
        # ``rewardAccount.payOut`` is an unresolved receiver and the callback is
        # never composed.
        resolution = _merge_declarations(declarations, contracts)
        # The rewrite the synthesiser applies must reach the graph too: a
        # registrar replaced by the check it schedules is no longer an
        # unresolved receiver, and the check's own calls are edges from the
        # operation that runs it.
        from .synthesize import inline_evc_status_checks

        graph = (infer_calls({n: inline_evc_status_checks(
                                  _resolve_inheritance(s, resolution))[0]
                              for n, s in contracts.items()},
                             types=declarations)
                 if infer_links else CallGraph())
    dropped: tuple[str, ...] = ()
    vendored: tuple[str, ...] = ()
    before = dict(contracts)
    if roots:
        closure, left_out, vendored_out = _link_closure(
            tuple(roots), graph, tuple(links), contracts,
            max_contracts=max_contracts, skip=skip)
        dropped = tuple(sorted(left_out))
        vendored = tuple(vendored_out)
        contracts = {n: s for n, s in contracts.items() if n in closure}
        contracts.update(_referenced_type_surfaces(contracts, before, assumed))
        if infer_links and not graph_supplied:
            # The closure keeps the *code* it needs, not the base that declares
            # the functions: re-inferring on the raw narrowed surfaces lost
            # every inherited operation (`Whuffie` is `ERC20Upgradeable` and
            # declares nothing itself), so the link to its `transferFrom`
            # vanished after the closure was computed.
            graph = infer_calls(
                {n: inline_evc_status_checks(_resolve_inheritance(
                        s, _merge_declarations(declarations, before)))[0]
                 for n, s in contracts.items()},
                types=declarations)
    targets: dict[str, SynthesizedTarget] = {}
    reports: dict[str, SynthesisReport] = {}
    unmodelled: dict[str, tuple[str, ...]] = {}
    for contract_name, surface in contracts.items():
        target, report = synthesize(surface, registry=_merge_declarations(declarations, contracts),
                                    constants=_merge_declarations(declarations, all_contracts))
        targets[contract_name] = target
        reports[contract_name] = report
        unmodelled[contract_name] = report.unmodelled_ops
    notes: list[str] = list(assumed_notes)
    if declarations:
        notes.append(
            f"{len(declarations)} imported declaration source(s) were read for "
            "inheritance and constants and not composed as targets "
            f"({', '.join(sorted(declarations)[:8])}"
            f"{', ...' if len(declarations) > 8 else ''})")
    if vendored:
        notes.append(
            f"{len(vendored)} contract(s) reached only through a vendored "
            f"dependency were not composed "
            f"({', '.join(vendored[:8])}{', ...' if len(vendored) > 8 else ''}); "
            "a call into one stays an unresolved link, never a no-op")
    if dropped:
        notes.append(
            f"composition capped at {max_contracts} contract(s): "
            f"{len(dropped)} reachable contract(s) were not composed "
            f"({', '.join(dropped[:8])}{', ...' if len(dropped) > 8 else ''}); "
            "a call into one stays an unresolved link, never a no-op")
        # A call into a contract the cap dropped is not an unresolvable
        # receiver: the composition simply did not enter it. Saying "receiver
        # cannot be resolved" sent the operator looking for a typing bug that
        # does not exist, so the reason names the cap and the remedy.
        cap_note = (f"the composition cap ({max_contracts} contracts) left the "
                    f"callee out; widen with --protocol-max-contracts")
        dropped_ops: dict[str, list[str]] = {}
        for dropped_name in dropped:
            surface = contracts.get(dropped_name)
            if surface is None:
                continue
            for func in surface.functions:
                dropped_ops.setdefault(func.name, []).append(dropped_name)
        for item in list(getattr(graph, "unresolved", ()) or ()):
            owners = dropped_ops.get(str(item.get("callee_op", "")))
            if not owners:
                continue
            reason = str(item.get("reason", ""))
            item["reason"] = f"{reason} ({cap_note}: {', '.join(sorted(set(owners))[:3])})"
    # The same honesty for a callee that is in the tree but *outside* the
    # composed set: the receiver's implementation exists, and telling the
    # operator "cannot be resolved" sent them hunting a typing bug. Name the
    # implementation and the remedy instead.
    outside_ops: dict[str, list[str]] = {}
    composed_names = set(contracts)
    for outside_name, surface in before.items():
        if outside_name in composed_names:
            continue
        for func in surface.functions:
            if not func.declaration_only:
                outside_ops.setdefault(func.name, []).append(outside_name)
    for item in list(getattr(graph, "unresolved", ()) or ()):
        if "outside the composition" in str(item.get("reason", "")):
            continue
        owners = outside_ops.get(str(item.get("callee_op", "")))
        if not owners:
            continue
        reason = str(item.get("reason", ""))
        item["reason"] = (
            f"{reason}; the callee is declared by {', '.join(sorted(set(owners))[:3])}, "
            "which the composition did not include -- name it as a root "
            "(--contract NAME) or widen the closure")
    known = set(targets)
    selected: list[Link] = list(links)
    seen = {(l.caller, l.caller_op, l.callee, l.callee_op) for l in selected}
    for edge in graph.edges:
        key = (edge.caller, edge.caller_op, edge.callee, edge.callee_op)
        if key not in seen:
            seen.add(key)
            selected.append(Link(*key, delegate=edge.delegate))
    notes.extend(graph.notes)
    for link in selected:
        if link.caller not in known or link.callee not in known:
            notes.append(f"link {link.caller}.{link.caller_op} -> "
                         f"{link.callee}.{link.callee_op} names an unknown contract")
        elif (not any(m.name == link.callee_op for m in targets[link.callee].op_models())
              and link.callee_op not in targets[link.callee].contract.state_vars):
            notes.append(f"link callee {link.callee}.{link.callee_op} is not modelled")
    # A proxy delegator's forwarder body (`function mint(...) { delegateAndReturn(); }`)
    # is a stub, so its own op is unmodelled. The delegate link runs the
    # implementation's body in the delegator's storage, so give the forwarder the
    # delegate's model -- the composition then searches it instead of refusing it.
    # Only the same-named forwarder is taken: the delegator shares the
    # implementation's storage layout, so its effects apply unchanged.
    for link in selected:
        if not link.delegate or link.caller_op != link.callee_op:
            continue
        caller_t = targets.get(link.caller)
        callee_t = targets.get(link.callee)
        if caller_t is None or callee_t is None:
            continue
        if caller_t.op_model(link.caller_op) is not None and \
                caller_t.op_model(link.caller_op).modelled:
            continue  # the caller already models this op; the link is a real call
        model = callee_t.op_model(link.callee_op)
        if model is None or not model.modelled:
            continue
        caller_t._op_models[link.caller_op] = model

    from .model_coverage import protocol_coverage

    # The ledger needs the *readable* declarations too, not only the composed
    # contracts: a call into a library the tree carries (``LoanMath.f``) is
    # normalised and inlined by the model, and the ledger only knows that if it
    # can see the library surface. Declarations are never composed as targets.
    coverage = protocol_coverage(
        targets, selected, graph, tree={**declarations, **all_contracts})
    # A source that deploys a contract at run time (``new T(...)``) names the
    # child ``T#2``; register a fresh instance of ``T`` under that name so a
    # call the parent makes on the child runs the child's own code and state.
    # The child is reachable only through that call, never as a top-level
    # transaction, so ``ops()`` leaves it out.
    children: list[str] = []
    # The child's constructor state is the *creation's*, not a zero: apply every
    # in-tree creation's bound constructor values to the instance it deployed.
    # This runs before ``fresh_instance`` copies ``T``'s seed, so the ``T#2``
    # instance inherits the applied state, and again on ``T#2`` for its own args.
    creation_seeds, creation_inputs, creation_notes = _creation_seeds(reports)
    notes.extend(creation_notes)
    # A per-slot instance (``T@Parent:slot``) is a *distinct* deployment: a
    # constructor that deploys the same type into several slots deploys several
    # contracts, so each gets its own instance seeded from its own creation. It
    # stays a top-level target because a factory-deployed contract is a public
    # contract in its own right, not a child reachable only through one call.
    for marker in sorted(creation_seeds):
        if marker.startswith(CREATED_PREFIX) and "@" in marker:
            instance = marker[len(CREATED_PREFIX):]
            typ = instance.split("@", 1)[0]
            if typ in targets and instance not in targets:
                targets[instance] = targets[typ].fresh_instance()
    for marker, seed in creation_seeds.items():
        if marker.startswith(CREATED_PREFIX):
            child = targets.get(marker[len(CREATED_PREFIX):])
            if child is not None:
                child.seed.update(seed)
                _apply_creation_inputs(child, creation_inputs.get(marker, ()))
                if "@" in marker:
                    child.retarget_authority(seed)
    for marker in sorted(_child_instance_markers(targets)):
        parent = marker[:-2]
        if parent in targets and marker not in targets:
            targets[marker] = targets[parent].fresh_instance()
            children.append(marker)
    for marker, seed in creation_seeds.items():
        if marker.endswith("#2") and marker in targets:
            targets[marker].seed.update(seed)
            _apply_creation_inputs(targets[marker],
                                   creation_inputs.get(marker, ()))
            targets[marker].retarget_authority(seed)
    resolved_surfaces = {n: _resolve_inheritance(
        s, _merge_declarations(declarations, contracts))
                         for n, s in contracts.items()}
    ledger_shapes = {
        n: claim_ledger_names(
            dict(surface.state_types),
            {**dict(surface.file_structs), **dict(getattr(surface, "structs", ()))},
        )
        for n, surface in resolved_surfaces.items()
    }
    claim_ledgers = {n: amounts for n, (amounts, _records) in ledger_shapes.items()}
    struct_ledgers = {n: records for n, (_amounts, records) in ledger_shapes.items()}
    protocol = ProtocolTarget(targets, tuple(selected), name,
                              assumed=tuple(sorted({*assumed, *assumed_tokens})),
                              roots=tuple(n for n in roots if n in targets),
                              children=tuple(children),
                              claim_ledgers=claim_ledgers,
                              struct_ledgers=struct_ledgers)
    protocol.model_coverage = coverage.to_dict()
    report = ProtocolReport(
        reports, tuple(selected), unmodelled, tuple(notes), graph.to_dict(),
        model_coverage=protocol.model_coverage,
    )
    return protocol, report
