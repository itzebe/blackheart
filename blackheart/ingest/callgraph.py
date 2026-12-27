"""Infer cross-contract call edges from source, without pretending to be a compiler.

The protocol composer needs to know that ``Vault.deposit`` calls
``Token.mint``. A real compiler answers that from types; this module answers it
from the stripped function bodies with two rules:

* an explicit receiver type -- ``IERC20(token).transfer(...)`` or
  ``Token(token).mint(...)`` -- names the callee contract;
* a bare receiver -- ``token.mint(...)`` -- is resolved only when exactly one
  known contract exposes that function. An ambiguous receiver is reported as
  unresolved, never guessed.

Deployments (``new Helper()``) are recorded separately: a constructor is not a
modelled operation, so it does not become a link. Every inference is a lead; the
operator can still override it with an explicit ``Link``.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from .solidity import ContractSurface
from .synthesize import _strip_comments, normalise_safe_erc20_positional

#: A call on a receiver. ``msg.sender.call(...)`` is not a call on a known
#: contract, so the environment prefixes are excluded before the receiver is
#: read; without that the graph invented a receiver called ``sender``.
#: A cast receiver may itself contain one level of parentheses
#: (``Base(address(this)).pay(...)``); without that the call was invisible and
#: the virtual self-dispatch note disappeared with it.
_CAST_ARGS = r"(?:\([^();{}]*\)|[^();{}])*"
_RECEIVER_CALL = re.compile(
    r"(?<!\bmsg\.)(?<!\btx\.)(?<!\bblock\.)"
    rf"\b([A-Za-z_]\w*)\s*(?:\[[^\[\]]{{0,120}}\])?\s*(\({_CAST_ARGS}\))?"
    r"\s*\.\s*([A-Za-z_]\w*)"
    r"\s*(?:\{[^}]*\})?\s*\(")
_PATH_TAIL = re.compile(
    r"([A-Za-z_]\w*(?:\s*\[[^\[\]]*\])?"
    r"(?:\s*\.\s*[A-Za-z_]\w*(?:\s*\[[^\[\]]*\])?)*)\s*$")


def _full_receiver(text: str, match: "re.Match[str]") -> tuple[str, str]:
    """The full receiver path and operation a ``_RECEIVER_CALL`` match names.

    ``_RECEIVER_CALL`` captures one identifier (with an optional cast/index)
    before ``.op(``. A call on a struct path (``p.splitData[0].newDAO.f()``) or a
    low-level call with options (``x.call.value(v)(...)``) needs what precedes
    the captured segment. When the captured segment is a low-level member, that
    member is the operation and the path before it is the receiver.
    """
    g1, cast, op = match.group(1), (match.group(2) or ""), match.group(3)
    prefix = text[:match.start()].rstrip()
    if prefix.endswith("."):
        prefix = prefix[:-1].rstrip()
    tail = _PATH_TAIL.search(prefix)
    path = tail.group(1) if tail else ""
    # A statement keyword is never a receiver, and it reaches the receiver here:
    # ``return super.paused()`` read as a call on ``return.super``, ``return
    # Math.mulDiv(..)`` on ``return.Math``, ``try IERC1822Proxiable(x).f()`` on
    # ``try.IERC1822Proxiable(x)`` and ``revert ERC1967Utils.E(..)`` on
    # ``revert.ERC1967Utils``. Four real constructs on one live protocol were
    # reported as unresolved receivers invented by the parser, not by the code.
    receiver = (path + "." if path else "") + g1 + cast
    keyword = ""
    while True:
        stripped = re.sub(r"^(%s)\s*\.\s*" % "|".join(sorted(_STATEMENT_KEYWORDS)),
                          "", receiver)
        if stripped == receiver:
            break
        keyword = keyword or receiver.split(".")[0].strip()
        receiver = stripped
    if keyword == "revert":
        # ``revert Lib.Err(x)`` is an abort, not a call: the model already
        # reverts there and no callee code runs.
        return "", ""
    if g1 in _LOW_LEVEL_MEMBERS:
        return (receiver.rsplit(".", 1)[0] if "." in receiver else "", g1) \
            if receiver else ("", op)
    return receiver, op


_LOCAL_DECL_TYPE = re.compile(
    r"\b([A-Za-z_]\w*(?:\[[^\]]*\])?(?:\.[A-Za-z_]\w*)*)\s+"
    r"(?:memory\s+|storage\s+|calldata\s+)?([A-Za-z_]\w*)\s*=(?!=)")


def _local_decl_types(body: str) -> dict[str, str]:
    """Function-local ``name -> declared type`` (struct or contract), first wins.

    A name declared twice with different types is ambiguous and dropped, so a
    path through it stays a gap rather than resolving to a guessed type.
    """
    out: dict[str, str] = {}
    ambiguous: set[str] = set()
    for match in _LOCAL_DECL_TYPE.finditer(body or ""):
        typ, name = match.group(1), match.group(2)
        if typ in _STATEMENT_KEYWORDS or name in _STATEMENT_KEYWORDS:
            continue
        if name in out and out[name] != typ:
            ambiguous.add(name)
        out.setdefault(name, typ)
    for name in ambiguous:
        out.pop(name, None)
    return out
#: ``CToken[] memory assets = accountAssets[who]``: a typed array local whose
#: element is the contract a call on ``assets[i]`` runs.
_ARRAY_LOCAL_DECL = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\[\s*\]\s*"
    r"(?:memory|storage|calldata)\s+([A-Za-z_]\w*)\s*=")


#: ``T[] memory name = ...`` / ``T[] storage name;``: any function-local array,
#: used to recognise the ``push``/``pop`` builtins on a local.
_LOCAL_ARRAY_DECL = re.compile(
    r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\[\s*\]\s*"
    r"(?:memory|storage|calldata)?\s*([A-Za-z_]\w*)\s*[=;]")


def _local_array_names(body: str) -> frozenset[str]:
    """Names of function-local arrays declared in ``body``."""
    return frozenset(m.group(1) for m in _LOCAL_ARRAY_DECL.finditer(body or ""))


#: ``CToken cToken = CToken(addr)`` / ``Comp comp = Comp(x)``: a function-local
#: whose declared type names the code a call on it runs. The scanner's surface
#: carries no local table, so the declaration is read from the body; only a type
#: the tree implements (or that a tree contract implements) is accepted, and a
#: name declared with two different types is ambiguous and returns "".
_LOCAL_CONTRACT_DECL = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s+"
    r"(?:memory\s+|storage\s+|calldata\s+)?([A-Za-z_]\w*)\s*=")


def _local_receiver_type(body: str, name: str,
                         contracts: Mapping[str, "ContractSurface"]) -> str:
    """The contract a function-local ``name`` is declared as, or "".

    ``CToken cToken = CToken(cTokenAddress); cToken.getAccountSnapshot(...)``
    names its callee through the local's type. Only a type the tree carries is
    returned: an unknown type stays a gap rather than a guessed callee.
    """
    root = (name or "").split("[", 1)[0].split(".", 1)[0].split("(", 1)[0].strip()
    if not root:
        return ""
    found: set[str] = set()
    for match in _LOCAL_CONTRACT_DECL.finditer(body or ""):
        if match.group(2) != root:
            continue
        typ = _bare_type(match.group(1))
        if (typ in contracts
                or any(typ in (surface.bases or ())
                       for surface in contracts.values())):
            found.add(typ)
    return found.pop() if len(found) == 1 else ""


def _array_local_element(body: str, name: str, contracts: Mapping[str, "ContractSurface"]) -> str:
    """The contract an array local's elements run, if the source declares one.

    ``assets[i].f()`` names no fixed callee in its text; the element type does.
    A value array (``uint[]``) or a type the tree does not carry returns "" so
    the call keeps today's behaviour -- no invented edge.
    """
    for match in _ARRAY_LOCAL_DECL.finditer(body or ""):
        if match.group(2) != name:
            continue
        element = _bare_type(match.group(1))
        if (element in contracts
                or any(element in (surface.bases or ()) for surface in contracts.values())):
            return element
        return ""
    return ""
#: A statement keyword is never a receiver. Without this the greedy argument
#: group read ``require(IERC165(value_).supportsInterface(...))`` as a call on a
#: contract named ``require(IERC165(value_)`` -- a gap invented by the parser,
#: not by the code, and 9 of them on one real contract.
_STATEMENT_KEYWORDS = frozenset({
    "require", "assert", "if", "else", "while", "for", "return", "emit",
    "revert", "unchecked", "assembly", "try", "catch", "delete", "new", "do",
    "break", "continue", "throw", "function", "modifier", "constructor",
})
_NEW = re.compile(r"\bnew\s+([A-Za-z_]\w*)\s*\(")
#: A bare call ``helper(...)`` -- an internal call the protocol link inference
#: follows so a receiver call inside a helper is attributed to the operation
#: that inlines it (``splitDAO`` -> ``withdrawRewardFor`` -> ``payOut``).
_BARE_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
#: Members of the low-level call syntax, not contract receivers. ``x.call.value(v)()``
#: and ``x.call{value: v}()`` are one call to ``x``; reading the chain as a call
#: to ``value`` invented an unresolved edge and made a guarded twin INCOMPLETE.
_LOW_LEVEL_MEMBERS = frozenset({"call", "delegatecall", "staticcall", "send", "transfer"})
_IGNORED_RECEIVERS = frozenset({
    "msg", "block", "tx", "abi", "super", "this", "address", "type", "payable",
    "string", "bytes", "uint", "int", "bool", "keccak256", "sha256", "ecrecover",
})


@dataclass(frozen=True)
class CallEdge:
    caller: str
    caller_op: str
    callee: str
    callee_op: str
    evidence: str
    kind: str = "inferred"
    #: A ``delegatecall`` runs the callee's code in the *caller's* storage, so the
    #: composition must apply the callee body to the caller's sub-state.
    delegate: bool = False

    def to_dict(self) -> dict:
        return {"caller": self.caller, "caller_op": self.caller_op,
                "callee": self.callee, "callee_op": self.callee_op,
                "evidence": self.evidence, "kind": self.kind,
                "delegate": self.delegate}


@dataclass
class CallGraph:
    edges: tuple[CallEdge, ...] = ()
    deployments: tuple[dict, ...] = ()
    unresolved: tuple[dict, ...] = ()
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"edges": [e.to_dict() for e in self.edges],
                "deployments": list(self.deployments),
                "unresolved": list(self.unresolved),
                "notes": list(self.notes)}


#: Cast arguments that name the calling contract: dispatch is virtual.
_SELF_CAST_ARGS = frozenset({"address(this)", "this"})


_CAST_RECEIVER = re.compile(r"^([A-Za-z_]\w*)\s*\((.*)\)$")


def _split_cast(receiver: str) -> tuple[str, str]:
    """``IERC20(token)`` -> ``("IERC20", "token")``; a plain receiver -> ``(receiver, "")``."""
    match = _CAST_RECEIVER.match(receiver or "")
    if not match:
        return receiver, ""
    return match.group(1), match.group(2).strip()


_TYPE_PREFIXES = ("contract ", "interface ", "library ", "abstract contract ")


def _bare_type(type_name: str) -> str:
    name = (type_name or "").strip()
    for prefix in _TYPE_PREFIXES:
        if name.startswith(prefix):
            return name[len(prefix):].strip()
    return name


def _element_type(type_name: str) -> str:
    """The value type of ``mapping(K => V)`` / ``V[]`` / ``V[N]``, else itself."""
    name = _bare_type(type_name)
    while True:
        if name.startswith("mapping"):
            _, _, rest = name.partition("=>")
            name = rest.strip().rstrip(")").strip()
            continue
        stripped = re.sub(r"\[[^\]]*\]\s*$", "", name).strip()
        if stripped == name:
            return name
        name = stripped


def _inherited(surface: ContractSurface, contracts: Mapping[str, ContractSurface],
               attr: str) -> dict[str, Any]:
    """``state_types``/``structs`` merged across the base chain.

    A contract that declares nothing itself and inherits every variable (the DAO
    is one) had an empty map, so a call through an inherited contract-typed
    variable read as unresolved and every native payment through an inherited
    address read as an unknown external call.
    """
    out: dict[str, Any] = {}
    seen: set[str] = set()

    def visit(current: ContractSurface) -> None:
        if current.name in seen:
            return
        seen.add(current.name)
        for base in getattr(current, "bases", ()) or ():
            name = _bare_type(base)
            if name in contracts:
                visit(contracts[name])
        for key, value in getattr(current, attr, ()) or ():
            out.setdefault(key, value)

    visit(surface)
    return out


def _param_types(func: object) -> dict[str, str]:
    """``("address payable to", "uint x")`` -> ``{"to": "address payable", ...}``."""
    out: dict[str, str] = {}
    for raw in getattr(func, "params", ()) or ():
        tokens = str(raw).split()
        if len(tokens) >= 2:
            out[tokens[-1]] = " ".join(tokens[:-1])
    return out


def _declared_return(surface: ContractSurface, name: str,
                     contracts: Mapping[str, ContractSurface],
                     seen: set[str]) -> str:
    """The bare declared return type of ``name``, walking the base chain."""
    if surface.name in seen:
        return ""
    seen.add(surface.name)
    for func in surface.functions:
        if func.name == name and func.returns:
            return _bare_type(str(func.returns[0]).strip())
    for base in getattr(surface, "bases", ()) or ():
        parent = contracts.get(_bare_type(base))
        if parent is not None:
            found = _declared_return(parent, name, contracts, seen)
            if found:
                return found
    return ""


def declared_receiver_type(receiver: str, surface: ContractSurface,
                           contracts: Mapping[str, ContractSurface],
                           params: Optional[Mapping[str, str]] = None) -> str:
    """The declared type a receiver path names, walking fields and getters.

    ``proposals[_id].splitData[0].newDAO`` is ``DAO``: the root is a state
    mapping of ``Proposal``, the field is ``SplitData[]``, and the field of
    ``SplitData`` is a ``DAO``. ``originalClient.DAOrewardAccount()`` is
    ``ManagedAccount``: the receiver calls a public getter, whose declared type
    is the state variable's. Without the walk a call through a struct field or a
    getter could never name the code that runs, so the ledger called it unknown.
    """

    def state_type(owner: ContractSurface, name: str) -> str:
        return _element_type(str(_inherited(owner, contracts, "state_types").get(name, "")))

    call = re.match(r"^([A-Za-z_]\w*)\s*\(\s*\)$", (receiver or "").strip())
    if call:
        # ``_getEthosAttestation().getServiceAndAccountHash(...)`` runs the code
        # of the helper's *declared return*: an interface here, whose read-only
        # member is a bounded input once the receiver is typed.
        declared = _declared_return(surface, call.group(1), contracts, set())
        if declared:
            return declared
    segments = [seg for seg in _split_path(receiver) if seg]
    if not segments:
        return ""
    owner = surface
    root = segments[0].split("[", 1)[0].split("(", 1)[0].strip()
    current = _element_type((params or {}).get(root, "")) or state_type(owner, root)
    for segment in segments[1:]:
        name = segment.split("[", 1)[0].strip().split("(", 1)[0].strip()
        # A struct field is declared by the surface that declares the struct;
        # a state variable or a getter by the surface that declares the type.
        fields = dict(_inherited(owner, contracts, "structs").get(
            _bare_type(current)) or ())
        if name in fields:
            current = _element_type(fields[name])
        else:
            declared_by = contracts.get(_bare_type(current))
            if declared_by is None:
                return ""
            owner = declared_by
            current = state_type(owner, name)
        if not current:
            return ""
    return _bare_type(current)


_VALUE_ONLY_CALL_TAIL = re.compile(r"[^()]*\)\s*\(\s*\)")


def _value_only_call_text(text: str, match: "re.Match[str]") -> bool:
    """True when the matched call is ``x.call.value(v)()`` with no calldata."""
    if ".value" not in match.group(0):
        return False
    return _VALUE_ONLY_CALL_TAIL.match(text, match.end()) is not None


def _is_address_receiver(receiver: str, surface: ContractSurface,
                         contracts: Mapping[str, ContractSurface],
                         params: Optional[Mapping[str, str]] = None) -> bool:
    """Whether the receiver is an address, so ``transfer``/``send`` pays ether.

    An unknown receiver is *not* address-like: a token whose declared type is not
    in the tree is a contract call and must stay a gap, never be read as a
    payment.
    """
    if _split_cast(receiver)[0] in ("address", "address payable"):
        return True
    declared = declared_receiver_type(receiver, surface, contracts, params).strip()
    return declared in ("address", "address payable")


def _split_path(receiver: str) -> list[str]:
    """Split ``a[i].b[0].c`` on dots that are outside brackets."""
    parts: list[str] = []
    depth = 0
    current = ""
    for char in receiver or "":
        if char == "[":
            depth += 1
        elif char == "]":
            depth = max(0, depth - 1)
        if char == "." and depth == 0:
            parts.append(current)
            current = ""
            continue
        current += char
    if current:
        parts.append(current)
    return parts


def _self_dispatch(caller: str, receiver: str,
                   contracts: dict[str, ContractSurface]) -> bool:
    """Whether ``receiver`` is the caller object cast to a base type.

    ``Base(address(this)).pay()`` runs the most-derived implementation, which is
    the caller's own. It is virtual dispatch inside one contract, not a protocol
    edge, so it must not become a link to ``Base``. A cast to an unrelated type
    is not a self-dispatch and stays unresolved.
    """
    if (receiver or "").strip() in _SELF_CAST_ARGS:
        # A receiver the model already normalised to the caller object: every
        # cast of ``address(this)`` names this contract, whatever the static
        # type, because a cast does not move the code.
        return True
    typ, arg = _split_cast(receiver)
    if arg not in _SELF_CAST_ARGS:
        return False
    surface = contracts.get(caller)
    return surface is not None and (caller == typ or typ in surface.bases)


def _concrete(surface: ContractSurface) -> bool:
    # An abstract contract or an interface is not deployable even when it
    # declares a body, so it never makes a base-typed receiver ambiguous.
    kind = getattr(surface, "kind", "")
    if "abstract" in kind or "interface" in kind:
        return False
    return any(not func.declaration_only for func in surface.functions)


def _own_op(surface: ContractSurface, op: str) -> bool:
    """Whether ``surface`` declares ``op`` with a body (not a declaration)."""
    return any(f.name == op and not f.declaration_only for f in surface.functions)


def _implements_op(contracts: Mapping[str, ContractSurface], name: str, op: str) -> bool:
    """Whether ``name`` or a base implements ``op`` with a body."""
    surface = contracts.get(name)
    if surface is None:
        return False
    if _own_op(surface, op):
        return True
    return any(_implements_op(contracts, base, op)
               for base in (surface.bases or ()))


def _overrides_op(contracts: Mapping[str, ContractSurface], candidate: str,
                  declared: str, op: str) -> bool:
    """Whether ``candidate`` overrides ``declared``'s body for ``op``."""
    surface = contracts.get(candidate)
    if surface is None:
        return False
    if _own_op(surface, op):
        return True
    stack = list(surface.bases or ())
    seen: set[str] = set()
    while stack:
        base = stack.pop()
        if base in seen or base == declared:
            continue
        seen.add(base)
        base_surface = contracts.get(base)
        if base_surface is None:
            continue
        if _own_op(base_surface, op):
            return True
        stack.extend(base_surface.bases or ())
    return False


def _known_ops(contracts: dict[str, ContractSurface]) -> dict[str, set[str]]:
    # A declaration-only interface is not an implementation. Counting it here
    # made a single implementation look ambiguous whenever its interface was in
    # the same scan.
    return {name: {f.name for f in surface.functions
                   if f.externally_callable and not f.declaration_only}
            for name, surface in contracts.items()
            if _concrete(surface)}


def _ops_with_bases(name: str, contracts: dict[str, ContractSurface]) -> set[str]:
    """A contract's externally-callable op names, following its base chain.

    ``CErc20Delegate`` declares only ``_becomeImplementation``/``_resign``; the
    ``mint`` a delegator forwards to it lives in ``CErc20``/``CToken``. A
    delegator's delegate must be judged by the ops it inherits, not only the ones
    it declares.
    """
    ops: set[str] = set()
    seen: set[str] = set()
    stack = [name]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        surface = contracts.get(current)
        if surface is None:
            continue
        ops.update(f.name for f in surface.functions
                   if f.externally_callable and not f.declaration_only)
        stack.extend(surface.bases)
    return ops


def _resolve_delegate(caller: str, op: str,
                      contracts: dict[str, ContractSurface]) -> tuple[str, str]:
    """Resolve the implementation a delegator forwards its calldata to.

    A Compound-style delegator holds its implementation in an ``address`` slot set
    in the constructor, so no declared type names the contract. Two signals, in
    order: the ``<X>Delegator`` -> ``<X>Delegate`` convention, then the unique
    concrete contract implementing the delegator's whole forwarded interface.
    Anything but one answer is an explicit gap -- never a guessed implementation.
    """
    surface = contracts.get(caller)
    if surface is None:
        return "", "delegator is not in the tree"
    if caller.endswith("Delegator"):
        candidate = caller[:-len("Delegator")] + "Delegate"
        if (candidate in contracts and _concrete(contracts[candidate])
                and op in _ops_with_bases(candidate, contracts)):
            return candidate, ""
    forwarded = {f.name for f in surface.functions if f.externally_callable}
    candidates = sorted(
        n for n, s in contracts.items()
        if n != caller and _concrete(s) and not n.endswith("Delegator")
        and op in _ops_with_bases(n, contracts)
        and forwarded and forwarded <= _ops_with_bases(n, contracts))
    if len(candidates) == 1:
        return candidates[0], ""
    if candidates:
        return "", (f"delegator {caller} has {len(candidates)} candidate "
                    f"implementations: {', '.join(candidates)}")
    return "", f"no implementation in the tree forwards {caller}'s interface"


def _transitive_bodies(body: str,
                       bodies: dict[str, str]) -> list[tuple[str, str]]:
    """``(body text, the function that body belongs to)`` for a body and its helpers.

    ``splitDAO`` calls ``withdrawRewardFor``, which calls ``rewardAccount.payOut``;
    the receiver call is in the helper, so a body-only scan misses the link. A
    helper is followed only when the name is a function of the same contract and
    it has not been visited, so a cycle cannot loop.

    The owner name travels with the text because a helper's receiver types come
    from *its* parameters, not the entry function's: ``_addReview(..., IEthosProfile
    ethosProfile)`` calls ``ethosProfile.incrementProfileCount()``, and binding the
    entry function's parameter types to that body left the receiver untyped.
    """
    seen: set[str] = set()
    out = [(body, "")]
    frontier = [(body, "")]
    while frontier:
        text, _owner = frontier.pop()
        for match in _BARE_CALL.finditer(text):
            name = match.group(1)
            if name in bodies and name not in seen:
                seen.add(name)
                out.append((bodies[name], name))
                frontier.append((bodies[name], name))
    return out


def infer_calls(contracts: dict[str, ContractSurface], *,
                types: Optional[Mapping[str, ContractSurface]] = None) -> CallGraph:
    """Infer call edges among the supplied contracts, resolving only uniquely.

    ``types`` is a *readable* surface set used only to resolve a receiver's
    declared type -- the inherited bases a project imports from its
    dependencies. A token declared as an OZ ``ERC20BurnableUpgradeable`` has its
    ``transferFrom`` in that base, so without the declarations ``safeTransferFrom``
    is not recognised as the library wrapper and the edge stays unresolved. The
    callee of an edge is always a composed contract: declarations resolve types,
    they are never targets.
    """
    type_registry: dict[str, ContractSurface] = dict(types or {})
    type_registry.update(contracts)
    known_ops = _known_ops(contracts)
    #: A public state variable is read through a synthesised getter. The read
    #: cannot change state, so it is not a call edge the search must model --
    #: exactly as a view function is outside the state search.
    getter_ops = {var for surface in contracts.values()
                  for var in getattr(surface, "state_vars", ()) or ()}
    by_op: dict[str, list[str]] = {}
    for contract, ops in known_ops.items():
        for op in ops:
            by_op.setdefault(op, []).append(contract)

    def resolve(caller: str, receiver: str, op: str,
                params: Optional[Mapping[str, str]] = None,
                body: str = "") -> tuple[str, str]:
        """Return ``(callee, reason)``; an empty callee is an explicit gap."""
        if receiver in contracts and _concrete(contracts[receiver]):
            return receiver, ""
        cast_type, cast_arg = _split_cast(receiver)
        if cast_arg:
            # A cast names the type whose code runs; the argument does not
            # change the callee (except the self-dispatch handled above).
            declared = cast_type
        else:
            declared = (declared_receiver_type(receiver, contracts[caller],
                                               type_registry, params)
                        or _local_receiver_type(body, receiver, type_registry)
                        or (receiver if receiver in contracts else ""))

        if declared and declared in contracts and _concrete(contracts[declared]):
            # A cast to a type the tree implements runs that type's code. The
            # canonical ERC20 substituted for an unimplemented token interface
            # arrives exactly here, so ``IERC20(pool.token).balanceOf()`` is a
            # modelled call instead of an unresolved receiver.
            return declared, ""
        if declared:
            candidates = sorted(
                name for name, surface in contracts.items()
                if _concrete(surface)
                and (name == declared or declared in surface.bases)
            )
            if len(candidates) == 1:
                return candidates[0], ""
            if candidates:
                # A call through an abstract base whose body implements `op`
                # and that no concrete candidate overrides runs that body:
                # ``CToken.getAccountSnapshot`` is the code every market uses,
                # so it is not ambiguous just because two markets exist.
                if (_implements_op(contracts, declared, op)
                        and not any(_overrides_op(contracts, candidate,
                                                  declared, op)
                                    for candidate in candidates)):
                    return declared, ""
                return "", (f"ambiguous interface/base {declared}: "
                            f"{', '.join(candidates)}")
            if cast_arg:
                # ``IVaultV2(x)`` names the exact interface whose code runs; if
                # no contract in the tree implements it, linking a different
                # contract that merely shares the method name is a false model.
                return "", (f"cast to {declared} has no implementation in the "
                            f"tree")
        candidates = by_op.get(op, [])
        if len(candidates) == 1:
            return candidates[0], ""
        return "", "receiver cannot be resolved to one known contract"

    edges: list[CallEdge] = []
    deployments: list[dict] = []
    unresolved: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    self_dispatches = 0
    for caller, surface in sorted(contracts.items()):
        bodies = {f.name: f.body for f in surface.functions
                  if f.body and not f.declaration_only
                  and f.mutability not in ("view", "pure", "constant")}
        by_name = {f.name: f for f in surface.functions}
        for func in surface.functions:
            if not func.externally_callable:
                continue
            params = _param_types(func)
            for index, (text, owner) in enumerate(
                    _transitive_bodies(func.body, bodies)):
                # A helper's body has the helper's parameters, not the entry
                # function's: binding the wrong type could hide a real call.
                scoped = dict(params) if index == 0 else {}
                if index and owner in by_name:
                    scoped = _param_types(by_name[owner])
                # A comment is whitespace: ``// ... safety check.`` followed by
                # ``if (`` on the next line read as the call ``check.if(...)``.
                text = _strip_comments(text)
                # The positional SafeERC20 rewrite needs the same receiver types
                # as the resolution below -- parameters *and* locals -- so it
                # runs after the scope is built. With an empty scope,
                # ``IERC20 token = IERC20(x); token.safeTransferFrom(..)`` in an
                # inlined helper stayed an unresolved ``IERC20.safeTransferFrom``
                # link and the whole transfer edge was a gap.
                scoped.update(_local_decl_types(text))
                text = normalise_safe_erc20_positional(
                    text, surface, type_registry, scoped)
                for match in _RECEIVER_CALL.finditer(text):
                    if match.group(1) in _STATEMENT_KEYWORDS:
                        continue
                    receiver, op = _full_receiver(text, match)
                    if not receiver:
                        continue
                    # A cast to an environment type (``payable(msg.sender)``,
                    # ``address(this)``) is not a contract receiver.
                    if (receiver in _IGNORED_RECEIVERS
                            or _split_cast(receiver)[0] in _IGNORED_RECEIVERS):
                        continue
                    if receiver in _LOW_LEVEL_MEMBERS:
                        continue
                    if op == "delegatecall":
                        # A proxy delegator runs the implementation's code in its
                        # own storage: ``impl.delegatecall(msg.data)`` in a
                        # function ``f`` dispatches the implementation's ``f``.
                        # Linking ``impl.delegatecall`` (a non-existent op) is a
                        # false edge; link the same-named function so the
                        # delegator's entry points compose the real body.
                        target, reason = resolve(caller, receiver, func.name, scoped, text)
                        if not target:
                            # The delegate is held in an opaque ``address`` slot
                            # (a Compound-style delegator sets it in the
                            # constructor), so no declared type names it. Resolve
                            # it by the delegator's own identity.
                            target, reason = _resolve_delegate(
                                caller, func.name, contracts)
                        if (target and target != caller
                                and func.name in _ops_with_bases(target, contracts)):
                            key = (caller, func.name, target, func.name)
                            if key not in seen:
                                seen.add(key)
                                edges.append(CallEdge(caller, func.name, target, func.name,
                                                      f"{caller}.{func.name}: {receiver}.delegatecall",
                                                      delegate=True))
                        else:
                            unresolved.append({
                                "caller": caller, "caller_op": func.name,
                                "receiver": receiver, "callee_op": "delegatecall",
                                "reason": reason or "delegatecall target has no same-named function"})
                        continue
                    if "[" in match.group(0).split(".", 1)[0]:
                        # ``assets[i].f()``: the element type names the code.
                        # An untyped array keeps today's behaviour (no edge)
                        # rather than inventing a callee from the method name.
                        element = (_array_local_element(func.body, match.group(1),
                                                        contracts)
                                   or _element_type((scoped or {}).get(match.group(1), "")))
                        if not element or not (element in contracts
                                               or any(element in (surface.bases or ())
                                                      for surface in contracts.values())):
                            continue
                        receiver = element
                    # ``x.send(v)`` and ``payable(x).transfer(v)`` move ether:
                    # no callee code runs, and the model implements the payment.
                    # ``x.value(v)``/``x.gas(g)`` are call options on the call
                    # that follows, not calls of their own. Counting either as a
                    # contract call made every contract that pays ether, and the
                    # DAO's ``createTokenProxy.value(...)``, read as unknown.
                    # ``token.transfer(to, amount)`` is *not* one of them: the
                    # receiver's declared type decides, so a token typed in the
                    # tree keeps its edge.
                    if op in ("value", "gas"):
                        continue
                    # ``x.call.value(v)()`` with no calldata pays ``x`` and runs
                    # only its ether intake: a native payment, not ``x.call``.
                    # Linking the non-existent ``Sink.call`` blocked the DAO's
                    # ``extraBalance.call.value(...)()``.
                    if op == "call" and _value_only_call_text(text, match):
                        continue
                    if op in getter_ops:
                        continue
                    if (op in ("send", "transfer")
                            and _is_address_receiver(receiver, surface, contracts,
                                                     scoped)):
                        continue
                    # ``items.push(x)`` on a state array is a built-in array
                    # operation, not a call to another contract. Counting it as
                    # an unresolved receiver made a modelled array ledger look
                    # like a coverage gap, so the guarded twin could never be
                    # compared.
                    root = receiver.split("[", 1)[0]
                    declared_type = _inherited(surface, contracts, "state_types").get(root, "")
                    # ``push``/``pop`` are dynamic-array builtins. A state array
                    # is caught by its declared type; a function-local array
                    # (``uint[] storage s = m[k]; s.pop()``, the Compound
                    # ``exitMarket`` shape) is caught by its declaration, so the
                    # builtin never reads as an unresolved receiver.
                    if (op in ("push", "pop")
                            and (declared_type.endswith("]")
                                 or root in _local_array_names(text))):
                        continue
                    evidence = f"{caller}.{func.name}: {receiver}.{op}()"
                    if _self_dispatch(caller, receiver, contracts):
                        # The caller's own code runs; the composition resolves
                        # the receiver at run time, so no link is needed.
                        self_dispatches += 1
                        continue
                    callee, reason = resolve(caller, receiver, op, scoped, text)
                    if callee and op in ("call", "send", "transfer", "staticcall"):
                        # A low-level call runs the callee's receive/fallback, so
                        # the edge must name an operation the callee models; else
                        # the coverage reports a modelled fallback as unmodelled.
                        ops = _ops_with_bases(callee, contracts)
                        if op not in ops:
                            for fb in ("fallback", "receive"):
                                if fb in ops:
                                    op = fb
                                    break
                    if not callee or callee == caller:
                        if callee == caller:
                            continue
                        unresolved.append({"caller": caller, "caller_op": func.name,
                                           "receiver": receiver, "callee_op": op,
                                           "reason": reason})
                        continue
                    key = (caller, func.name, callee, op)
                    if key in seen:
                        continue
                    seen.add(key)
                    edges.append(CallEdge(caller, func.name, callee, op, evidence))
                for match in _NEW.finditer(text):
                    deployments.append({"caller": caller, "caller_op": func.name,
                                        "contract": match.group(1),
                                        "evidence": f"{caller}.{func.name}: new {match.group(1)}()"})
    notes: list[str] = []
    if self_dispatches:
        notes.append(f"{self_dispatches} virtual self-dispatch call(s) resolve to "
                     "the caller's own implementation at run time")
    if unresolved:
        notes.append(f"{len(unresolved)} call receiver(s) could not be resolved uniquely")
    if deployments:
        notes.append(f"{len(deployments)} deployment(s) recorded; constructors are not "
                     "modelled operations, so they are not links")
    return CallGraph(tuple(edges), tuple(deployments), tuple(unresolved), tuple(notes))


def parse_slither_call_graph(dot: str) -> tuple[CallEdge, ...]:
    """Read Slither's ``all_contracts.call-graph.dot`` into external call edges.

    Slither's node ids are compiler ids (``30_go``), so the contract and function
    names are recovered from the cluster labels and node labels. Edges inside one
    contract are internal calls, not protocol links, and are dropped.
    """
    node_contract: dict[str, str] = {}
    node_func: dict[str, str] = {}
    current = ""
    edges: list[CallEdge] = []
    for line in dot.splitlines():
        label = re.search(r'label\s*=\s*"([^"]+)"', line)
        if label and not re.search(r'\[label\s*=', line):
            current = label.group(1)
        for match in re.finditer(r'"([^"]+)"\s*\[label\s*=\s*"([^"]+)"\]', line):
            node_contract[match.group(1)] = current
            node_func[match.group(1)] = match.group(2)
        for match in re.finditer(r'"([^"]+)"\s*->\s*"([^"]+)"', line):
            left, right = match.group(1), match.group(2)
            caller, callee = node_contract.get(left, ""), node_contract.get(right, "")
            caller_op, callee_op = node_func.get(left, ""), node_func.get(right, "")
            if not all((caller, callee, caller_op, callee_op)) or caller == callee:
                continue
            edges.append(CallEdge(
                caller, caller_op, callee, callee_op,
                f"slither call-graph: {caller}.{caller_op} -> {callee}.{callee_op}",
                kind="compiler",
            ))
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[CallEdge] = []
    for edge in edges:
        key = (edge.caller, edge.caller_op, edge.callee, edge.callee_op)
        if key not in seen:
            seen.add(key)
            unique.append(edge)
    return tuple(unique)


def infer_calls_compiler(
    root: str | Path,
    contracts: dict[str, ContractSurface],
    *,
    runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    timeout: int = 300,
) -> CallGraph:
    """Ask Slither for the compiler call graph, or say why it could not.

    The fallback is never a guessed edge: an absent tool, a failed run or a
    missing dot file returns an empty graph with a named note, and the caller can
    still use the source-regex inference.
    """
    from ..engines.solidity.base import resolve_tool

    found = resolve_tool("slither")
    if found is None:
        return CallGraph(notes=("slither is not installed; compiler call graph unavailable",))
    root_path = Path(root)
    invoke = runner or subprocess.run
    try:
        proc = invoke([found.binary, ".", "--print", "call-graph"],
                      cwd=str(root_path), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CallGraph(notes=(f"slither call graph failed: {exc}",))
    dot_path = root_path / "all_contracts.call-graph.dot"
    if not dot_path.is_file():
        reason = (proc.stderr or proc.stdout or "").strip().splitlines()[:2]
        return CallGraph(notes=("slither produced no all_contracts.call-graph.dot",
                                *reason))
    edges = parse_slither_call_graph(dot_path.read_text(encoding="utf-8", errors="replace"))
    known = {name: {f.name for f in surface.functions} for name, surface in contracts.items()}
    kept = tuple(edge for edge in edges
                 if edge.caller in known and edge.callee in known
                 and edge.caller_op in known[edge.caller]
                 and edge.callee_op in known[edge.callee])
    notes = [f"compiler call graph: {len(kept)} external edge(s)"]
    if len(kept) != len(edges):
        notes.append(f"{len(edges) - len(kept)} edge(s) named a contract or function "
                     "outside the supplied surfaces")
    return CallGraph(kept, (), (), tuple(notes))
