"""Turn a certified source-model witness into a runnable Foundry test.

The existing PoC path starts from runtime bytecode. This module starts from the
*verified source* and the certifier's witness, so the generated test calls the
real contract through its own ABI. It renders only what it can justify:

* the contract is deployed with constructor arguments inferred from the
  surface where the declared types make that unambiguous (a concrete contract
  in the tree becomes a deployed helper; ``uint``/``bool``/``address`` get a
  deterministic literal). Anything the renderer cannot justify is
  ``INCOMPLETE`` with the parameter named -- never guessed;
* each witness step becomes ``vm.prank(actor); target.fn(args);``;
* the invariant is asserted through public getters named by the invariant id
  (``conservation:balance-totalSupply`` -> ``balance(actor)`` and
  ``totalSupply()``); an ``ether:solvency:<mapping>`` witness with a re-entry
  step gets a small callback harness so the callback is exercised on a real EVM.

A rendered test is not a reproduction until it runs. The runner returns
``PASS`` / ``FAIL`` / ``BLOCKED`` / ``INCOMPLETE`` and the caller must not
upgrade it to a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .ingest.synthesize import _ISSUING_OP_NAME
from .models import AttackStep
from .symbolic.poc_runner import PocRunOutcome, run_poc_text
from .toolchain.enforce import CompatibilityRecord

STATUSES = ("RENDERED", "UNSUPPORTED", "INCOMPLETE")

_IDENT = re.compile(r"^[A-Za-z_]\w*$")
_CONSERVATION = re.compile(r"^conservation:([A-Za-z_]\w*)-([A-Za-z_]\w*)$")
_AUTHORIZATION = re.compile(r"^authorization:([A-Za-z_]\w*)$")
_SOLVENCY = re.compile(r"^solvency:([A-Za-z_]\w*)-([A-Za-z_]\w*)$")
_ETHER_SOLVENCY = re.compile(r"^ether:solvency:([A-Za-z_]\w*)$")
_BOUNDED = re.compile(r"^bounded:([A-Za-z_]\w*)-(\d+)$")
#: ``round-trip:<kind>`` -- a deposit must change the value it should change.
_ROUND_TRIP = re.compile(r"^round-trip:([A-Za-z_][\w-]*)$")


@dataclass
class PocCandidate:
    status: str
    solidity: str = ""
    test_name: str = "test_certificate_witness"
    control_test_name: str = ""
    reason: str = ""
    invariant_id: str = ""
    constructor_args: tuple = ()
    deployed_address: str = ""
    proxy: bool = False
    helpers: tuple = ()
    sources: dict[str, str] = field(default_factory=dict, repr=False)

    @property
    def rendered(self) -> bool:
        return self.status == "RENDERED" and bool(self.solidity)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "test_name": self.test_name,
            "control_test_name": self.control_test_name,
            "reason": self.reason,
            "invariant_id": self.invariant_id,
            "solidity_len": len(self.solidity),
            "source_files": sorted(self.sources),
            "constructor_args": list(self.constructor_args),
            "deployed_address": self.deployed_address,
            "proxy": self.proxy,
            "helpers": [name for name, _ in self.helpers],
        }


@dataclass(frozen=True)
class RawSolidity:
    """A value that is already a Solidity expression, rendered verbatim."""

    text: str


def _literal(value: Any) -> str:
    if isinstance(value, RawSolidity):
        return value.text
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    text = str(value)
    if text in ("attacker", "victim"):
        return text
    if text == "admin":
        return "address(0xAD)"
    if text.startswith("0x") and len(text) == 42:
        return f"address(uint160({int(text, 16)}))"
    if text == "0x":
        return "address(0)"
    return str(int(text)) if text.isdigit() else "0"


_PRIMITIVE_PARAM_DEFAULT: dict[str, Any] = {
    "bool": False,
}



def call_param_types(files: dict[str, str]) -> dict[str, dict[str, list[str]]]:
    """Declared parameter types per ``(contract, function)``.

    A witness carries values, not types: an address domain is a small integer,
    so rendering it as ``0`` does not compile (``int_const 0`` is not an
    ``address``). The scanner's surface has the declared types, so a call is
    rendered against them instead of guessed.
    """
    from .ingest.solidity import scan_source

    source = "\n".join(files.values())
    out: dict[str, dict[str, list[str]]] = {}
    for surface in scan_source(source, "source.sol"):
        functions: dict[str, list[str]] = {}
        for fn in getattr(surface, "functions", ()):
            types: list[str] = []
            for param in getattr(fn, "params", ()):
                parts = str(param).split()
                if len(parts) < 2:
                    types = []
                    break
                types.append(parts[0])
            if types or not getattr(fn, "params", ()):
                functions[getattr(fn, "name", "")] = types
        out[surface.name] = functions
    return out


def ether_claim_shape(files: dict[str, str], contract: str,
                      ledger: str) -> tuple[str, str, tuple[tuple[str, str], ...]]:
    """How the contract records an ether claim, or ``("unknown", "", ())``.

    The invariant id names the ledger, not its shape. A public
    ``mapping(address => uint256)`` getter reads as ``ledger(actor)``; an array
    of structs reads as ``ledger(i)`` returning a tuple, and only the field the
    derivation used may be summed -- so a struct with zero or several
    claim-named numeric fields is refused rather than guessed at.
    """
    from .ingest.solidity import scan_source
    from .ingest.synthesize import ETHER_CLAIM_HINTS

    source = "\n".join(files.values())
    for surface in scan_source(source, "source.sol"):
        if surface.name != contract:
            continue
        declared = str(dict(getattr(surface, "state_types", ())).get(ledger, ""))
        if declared.startswith("mapping"):
            return "mapping", "", ()
        struct_name = declared[:-2] if declared.endswith("[]") else ""
        fields = tuple(dict(getattr(surface, "structs", ())).get(struct_name, ()))
        if not fields:
            return "unknown", "", ()
        if any("mapping" in typ or "[" in typ for _name, typ in fields):
            # A public getter omits a nested mapping/array, so the tuple arity
            # no longer matches the struct and the read would be a guess.
            return "unknown", "", ()
        claim = [name for name, _typ in fields
                 if any(hint in name.lower() for hint in ETHER_CLAIM_HINTS)]
        if len(claim) != 1:
            return "unknown", "", ()
        return "array", claim[0], fields
    return "unknown", "", ()


#: The share-supply scalars the round-trip invariant is derived over. Kept in
#: step with ``ingest.synthesize._share_issuance_check``.
_SHARE_SUPPLY_NAMES: tuple[str, ...] = (
    "totalsupply", "totalshares", "supply", "total", "totaltokens",
    "totalbalance", "totals")


def share_supply_getter(files: dict[str, str], contract: str) -> str:
    """The public getter that reads the share supply, or ``""``.

    The round-trip invariant names its *kind*, not its scalar, so the getter is
    read from the contract's own declarations: a public state variable generates
    one, and a zero-argument view function of the same name is one. A private
    scalar with no getter is refused rather than read through a name that would
    not compile.
    """
    from .ingest.solidity import scan_source

    for path, text in files.items():
        if f"contract {contract}" not in text and f"contract {contract}\n" not in text:
            continue
        for surface in scan_source(text, str(path)):
            if surface.name != contract:
                continue
            declared = dict(getattr(surface, "state_types", ()))
            functions = {func.name: func for func in surface.functions}
            for candidate in _SHARE_SUPPLY_NAMES:
                for name in declared:
                    if name.lower() != candidate:
                        continue
                    if _is_public_state(text, name):
                        return name
                func = functions.get(candidate) or next(
                    (f for n, f in functions.items() if n.lower() == candidate), None)
                if func is not None and not func.params:
                    return func.name
    return ""


def _is_public_state(text: str, name: str) -> bool:
    """True when ``name`` is declared ``public`` (so Solidity emits a getter)."""
    pattern = re.compile(
        r"\b(?:uint\d*|int\d*|address|bytes\d*|string|bool)\s+"
        r"(?:immutable\s+)?public\s+(?:immutable\s+)?"
        + re.escape(name) + r"\s*(?:=[^;]*)?;")
    return bool(pattern.search(text))


def _typed_literal(
    value: Any,
    type_name: str,
    resolve: "Callable[[str], str] | None" = None,
) -> str:
    """Render ``value`` as Solidity of the declared ``type_name``.

    ``resolve`` maps an in-tree contract name to the Solidity expression of its
    deployed address, so a witness that names ``VulnerableBank`` in an address
    position is not reduced to ``0``.
    """
    if isinstance(value, RawSolidity):
        return value.text
    name = type_name.strip().rstrip("[]")
    if not name:
        return _literal(value)
    text = str(value)
    if name == "bool":
        return "true" if (value is True or text.lower() == "true") else "false"
    if name == "address" or name == "addresspayable":
        if text in ("attacker", "victim"):
            return text
        if resolve is not None:
            resolved = resolve(text)
            if resolved:
                return resolved
        if text == "admin":
            return "address(0xAD)"
        if text.startswith("0x") and len(text) == 42:
            return f"address(uint160({int(text, 16)}))"
        if text == "0x":
            return "address(0)"
        if text.lstrip("-").isdigit():
            number = int(text)
            return f"address(uint160({number}))" if number >= 0 else _literal(value)
        return _literal(value)
    if name.startswith(("uint", "int")):
        return str(int(text)) if text.lstrip("-").isdigit() else _literal(value)
    if name in ("string", "bytes"):
        return _literal(value)
    if name.startswith("bytes"):
        return "bytes32(0)" if int(name[5:] or 32, 10) else _literal(value)
    return _literal(value)


def _render_args(
    params: dict,
    types: list[str],
    resolve: "Callable[[str], str] | None" = None,
) -> str:
    """Render a step's arguments against its declared types when they line up."""
    values = list(params.values())
    if types and len(types) == len(values):
        return ", ".join(_typed_literal(v, t, resolve) for v, t in zip(values, types))
    return ", ".join(_literal(v) for v in values)


def infer_deployment(
    files: dict[str, str],
    contract: str,
    *,
    _seen: tuple[str, ...] = (),
) -> tuple[list[Any], tuple[tuple[str, list[Any]], ...], str]:
    """Infer constructor arguments and helper deployments from declared types.

    Returns ``(args, helpers, reason)``. An empty ``reason`` means the plan is
    complete; a non-empty one names why it cannot be, so the caller reports
    ``INCOMPLETE`` instead of inventing a value that would compile but lie.

    The rules are deliberately narrow:

    * a parameter whose declared type is a concrete contract in the same tree is
      deployed as a helper (recursively, with a cycle guard);
    * ``uint``/``int`` -> ``1``, ``bool`` -> ``false``, ``string``/``bytes`` ->
      empty, ``bytesN`` -> zero, ``address`` -> a distinct plain address;
    * anything else (an interface with no implementation, an array, a struct)
      is refused.
    """
    from .ingest.deploy import constructor_params
    from .ingest.solidity import scan_source

    source = "\n".join(files.values())
    surfaces = {surface.name: surface for surface in scan_source(source, "source.sol")}
    if contract not in surfaces:
        return [], (), f"contract {contract!r} was not found in the source"
    params = constructor_params(source, contract)
    args: list[Any] = []
    helpers: list[tuple[str, list[Any]]] = []
    for index, decl in enumerate(params):
        parts = decl.split()
        if len(parts) < 2:
            return [], (), f"constructor parameter {decl!r} could not be parsed"
        type_name = parts[0]
        if type_name.endswith("]"):
            return [], (), f"constructor parameter {decl!r} is an array; not inferable"
        surface = surfaces.get(type_name)
        if surface is not None and getattr(surface, "kind", "") == "contract":
            if type_name in _seen or type_name == contract:
                return [], (), f"constructor dependency cycle at {type_name}"
            sub_args, sub_helpers, reason = infer_deployment(
                files, type_name, _seen=(*_seen, contract))
            if reason:
                return [], (), reason
            helpers.extend(sub_helpers)
            helpers.append((type_name, sub_args))
            args.append(RawSolidity(type_name.lower()))
        elif type_name == "address":
            args.append(RawSolidity(f"address(uint160({0x1000 + index}))"))
        elif type_name in _PRIMITIVE_PARAM_DEFAULT:
            args.append(_PRIMITIVE_PARAM_DEFAULT[type_name])
        elif type_name in ("string", "bytes"):
            args.append(RawSolidity('""'))
        elif type_name.startswith("bytes"):
            args.append(RawSolidity("bytes32(0)"))
        elif type_name.startswith(("uint", "int")):
            args.append(1)
        else:
            return [], (), (
                f"constructor parameter {decl!r} has a type the renderer cannot "
                f"infer; supply constructor_args explicitly")
    return args, tuple(helpers), ""


def _actor(name: str) -> Optional[str]:
    return name if name in ("attacker", "victim") else None


def _step_value(step: AttackStep) -> str:
    return _literal(step.params.get("__value__", 0))


def _ordinary_params(step: AttackStep) -> dict:
    return {k: v for k, v in step.params.items() if not k.startswith("__")}


def _action_name(step: AttackStep, contract: str) -> str:
    if "." in step.action:
        prefix, suffix = step.action.split(".", 1)
        if prefix == contract:
            return suffix
    return step.action


def _source_path(name: str, files: dict[str, str], declared: str = "") -> str:
    """The path a generated test can import, not the source text itself."""
    if declared and declared.endswith(".sol") and "\n" not in declared:
        return declared
    for path, text in files.items():
        if path.endswith(".sol") and re.search(
                rf"\bcontract\s+{re.escape(name)}\b", text):
            return path
    return declared


def _poc_sources(files: dict[str, str], *,
                 keep: tuple[str, ...] = ()) -> dict[str, str]:
    """The target's source files, without test/script harnesses.

    A PoC project is standalone. Copying a repository's test tree drags in
    forge-std and its own relative imports, so the generated test fails to
    compile for a reason that has nothing to do with the witness. A target that
    itself lives under ``tests/fixtures`` is kept explicitly; otherwise every
    fixture PoC would lose its own contract.
    """
    kept = {str(path).replace("\\", "/").lstrip("/") for path in keep}
    out: dict[str, str] = {}
    for path, text in files.items():
        clean = str(path).replace("\\", "/").lstrip("/")
        parts = Path(clean).parts
        is_test = (any(part in ("test", "tests", "script", "scripts")
                       for part in parts)
                   or clean.endswith((".t.sol", ".s.sol")))
        if is_test and clean not in kept:
            continue
        out[path] = text
    return out


def _poc_import_path(source_path: str) -> str:
    """The path a generated test imports ``source_path`` from (``../src/...``)."""
    clean = str(source_path).replace("\\", "/").lstrip("/")
    if clean.startswith("src/"):
        clean = clean[4:]
    parts = [part for part in clean.split("/") if part not in ("", ".")]
    if ".." in parts:
        parts = [parts[-1]]
    return "../src/" + "/".join(parts)


_FULL_SLOT_TYPES = re.compile(r"^(?:uint256|uint|int256|address|bytes32)$")
_ONE_SLOT_AGGREGATE = re.compile(r"^(?:mapping\s*\(.*\)|[A-Za-z_]\w*\s*\[\s*\])$", re.S)


def _contract_source(files: dict[str, str], contract: str) -> str:
    """The source text of the file that declares ``contract``, or ``''``."""
    pattern = re.compile(r"\b(?:contract|library)\s+" + re.escape(contract) + r"\b")
    for text in files.values():
        if pattern.search(text):
            return text
    return ""


def _state_declarations(text: str, contract: str) -> list[str]:
    """Top-level ``;``-terminated declarations of ``contract``, in source order."""
    match = re.search(
        r"\b(?:contract|library)\s+" + re.escape(contract) + r"\b[^{]*\{", text)
    if match is None:
        return []
    decls, buf, depth, in_block, j = [], "", 1, False, match.end()
    while j < len(text):
        c = text[j]
        if depth == 1 and not in_block:
            if c == "{":
                in_block = True
                depth += 1
                buf = ""
            elif c == "}":
                break
            elif c == ";":
                decls.append(buf.strip())
                buf = ""
            else:
                buf += c
        else:
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 1:
                    in_block = False
                    buf = ""
        j += 1
    return [re.sub(r"//[^\n]*|/\*.*?\*/", " ", d).strip() for d in decls if d.strip()]


def _authorization_read_expr(files: dict[str, str], contract: str, field: str,
                             var: str) -> Optional[str]:
    """The Solidity expression that reads ``field`` from ``var``, or ``None``.

    A public field is read through its getter. A private scalar is read from its
    storage slot via ``vm.load`` only when every state variable before it is a
    full-slot scalar or a one-slot aggregate (mapping/array); a packing type
    (``bool``/``uint8..128``/``bytes1..31``) or a struct before it would move the
    slot, and a wrong slot reads a different variable, so those are refused.
    """
    decls = _state_declarations(_contract_source(files, contract), contract)
    if not decls:
        return None
    parsed: list[tuple[str, str, bool]] = []
    for decl in decls:
        m = re.match(
            r"^(?P<type>mapping\s*\(.*?\)|[A-Za-z_]\w*(?:\s*\[\s*\])?)\s+"
            r"(?:(?:public|private|internal|constant|immutable|override)\s+)*"
            r"(?P<name>[A-Za-z_]\w*)\b", decl, re.S)
        if m is None:
            return None
        head = decl[: m.start("name")]
        parsed.append((m.group("name"), m.group("type").strip(),
                       bool(re.search(r"\bpublic\b", head))))
    names = [p[0] for p in parsed]
    if field not in names:
        # Not a state variable of this contract (inherited or a getter function);
        # fall back to the getter the caller assumed before this analysis.
        return f"{var}.{field}()"
    idx = names.index(field)
    _fname, ftype, fpublic = parsed[idx]
    if fpublic:
        return f"{var}.{field}()"
    if not _FULL_SLOT_TYPES.match(ftype):
        return None
    for _n, typ, _pub in parsed[:idx]:
        if not (_FULL_SLOT_TYPES.match(typ) or _ONE_SLOT_AGGREGATE.match(typ)):
            return None
    return f"address(uint256(vm.load(address({var}), bytes32(uint256({idx})))))"


def is_renderable(invariant_id: str) -> bool:
    """Whether :func:`render_source_poc` has a renderer for this invariant id.

    Accepts a bare id (``ether:solvency:balances``) and one prefixed by the owning
    contract (``RecipientBank:ether:solvency:balances``), which is how a composed
    certifier names it. A renderable invariant can become a Foundry PoC -- and so
    a *real guarded-control run* an independent reviewer will accept -- where an
    unrenderable one (``share-price-never-falls``) can only ever be
    ``UNSUPPORTED``, leaving the reviewer a witness it must reject.
    """
    inv = (invariant_id or "").strip()

    def _match(text: str) -> bool:
        if (_CONSERVATION.match(text) or _AUTHORIZATION.match(text)
                or _SOLVENCY.match(text) or _ETHER_SOLVENCY.match(text)
                or _BOUNDED.match(text)):
            return True
        rt = _ROUND_TRIP.match(text)
        return bool(rt and rt.group(1) == "share-issuance")

    if _match(inv):
        return True
    if ":" in inv:
        _, _, rest = inv.partition(":")
        if rest and _match(rest):
            return True
    return False


def render_source_poc(
    files: dict[str, str],
    contract: str,
    contract_path: str,
    steps: list[AttackStep],
    invariant_id: str,
    *,
    constructor_args: Optional[list[Any]] = None,
    deployed_address: str = "",
    proxy: bool = False,
    helper_deployments: tuple[tuple[str, list[Any]], ...] = (),
    control_name: str = "",
) -> PocCandidate:
    """Render a Foundry test from the witness, or say why it cannot.

    With ``control_name`` (a guarded twin in the same source map) the file also
    carries ``test_control_rejects``: the same witness replayed against the twin
    with the same violation assertion, which must FAIL. Without it the reviewer
    has no executed evidence that the witness is specific to the vulnerable
    contract, and can only reject the finding.
    """
    conservation = _CONSERVATION.match(invariant_id)
    authorization = _AUTHORIZATION.match(invariant_id)
    solvency = _SOLVENCY.match(invariant_id)
    ether_solvency = _ETHER_SOLVENCY.match(invariant_id)
    bounded = _BOUNDED.match(invariant_id)
    round_trip = _ROUND_TRIP.match(invariant_id)
    if not (conservation or authorization or solvency or ether_solvency
            or bounded or round_trip):
        structural = (
            "a ledger inside a struct (a dotted conservation path) has no public "
            "getter to assert on; "
            if invariant_id.startswith("conservation:") and "." in invariant_id
            else "")
        return PocCandidate(
            "UNSUPPORTED", invariant_id=invariant_id,
            reason=structural +
                   "renderable invariants are conservation:<mapping>-<total>, "
                   "authorization:<field>, solvency:<asset>-<liability>, "
                   "ether:solvency:<mapping>, bounded:<field>-<bound> and "
                   "round-trip:share-issuance",
        )
    if round_trip and round_trip.group(1) != "share-issuance":
        return PocCandidate(
            "UNSUPPORTED", invariant_id=invariant_id,
            reason=f"the round-trip kind {round_trip.group(1)!r} has no renderer; "
                   "only share-issuance is rendered")
    if not _IDENT.match(contract):
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason=f"contract name {contract!r} is not an identifier")
    contract_path = _source_path(contract, files, contract_path)
    _types = call_param_types(files)
    if not contract_path or not contract_path.endswith(".sol"):
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason="the contract path is unknown")
    if conservation:
        mapping, total = conservation.groups()
    if not steps:
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason="the certificate has no witness steps")
    inferred_note = ""
    if constructor_args is None and not deployed_address:
        inferred_args, inferred_helpers, reason = infer_deployment(files, contract)
        if reason:
            return PocCandidate("INCOMPLETE", invariant_id=invariant_id, reason=reason)
        constructor_args = inferred_args
        if not helper_deployments and inferred_helpers:
            helper_deployments = inferred_helpers
            inferred_note = "; constructor arguments and helpers inferred from the surface"
    for helper, _args in helper_deployments:
        if not _IDENT.match(helper):
            return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                                reason=f"helper contract {helper!r} is not an identifier")
    if deployed_address and not (deployed_address.startswith("0x") and len(deployed_address) == 42):
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason="deployed_address must be a 20-byte hex address")

    body: list[str] = []
    reentrant_actors = {step.actor for step in steps if "__reenter__" in step.params}
    actor_vars = {name: name for name in ("attacker", "victim")}
    for _name in reentrant_actors:
        if _name in actor_vars:
            actor_vars[_name] = f"address({_name}Actor)"
    actor_helper_lines: list[str] = []
    value_steps = False
    for step in steps:
        action = _action_name(step, contract)
        if not _IDENT.match(action):
            return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                                reason=f"operation {action!r} is not an identifier")
        actor = _actor(step.actor)
        if actor is None:
            return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                                reason=f"actor {step.actor!r} has no rendered address")
        value = _step_value(step)
        if value != "0":
            value_steps = True
        if ether_solvency and "__reenter__" in step.params:
            # A callback is a call back into the target, not necessarily into the
            # same function: the model's re-entry domain is every modelled
            # operation, and a witness that re-enters another one is real.
            expected = str(step.params["__reenter__"])
            prefix, _, callee = expected.rpartition(".")
            if prefix and prefix != contract:
                return PocCandidate(
                    "UNSUPPORTED", invariant_id=invariant_id,
                    reason=f"a re-entry into {prefix!r} is a cross-contract "
                           "callback the single-contract renderer does not deploy")
            declared = _types.get(contract, {})
            if callee not in declared:
                return PocCandidate(
                    "UNSUPPORTED", invariant_id=invariant_id,
                    reason=f"re-entry target {callee!r} is not an operation of {contract}")
            if declared[callee]:
                # The model carries the caller's own arguments into the callback,
                # not a second set for the callee; inventing them would be a guess.
                return PocCandidate(
                    "UNSUPPORTED", invariant_id=invariant_id,
                    reason=f"a re-entry into the parameterised operation {callee!r} "
                           "carries no arguments in the witness")
            types = list(declared[action])
            call_args = _render_args(
                _ordinary_params(step), types,
                lambda name: "address(target)" if name == contract else "",
            )
            signature = f"{action}({','.join(types)})"
            encoded = f'\"{signature}\"' + (f", {call_args}" if call_args else "")
            body.append(
                f"        {actor}Actor.runReentrant{{value: {value}}}"
                f"(abi.encodeWithSignature({encoded}), "
                f"abi.encodeWithSignature(\"{callee}()\"));")
            continue
        args = _render_args(
            _ordinary_params(step),
            _types.get(contract, {}).get(action, []),
            lambda name: "address(target)" if name == contract else "",
        )
        value_clause = f"{{value: {value}}}" if value != "0" else ""
        body.append(f"        vm.prank({actor_vars.get(step.actor, actor)});")
        body.append(f"        target.{action}{value_clause}({args});")
    calls = "\n".join(body)
    if ether_solvency and reentrant_actors:
        if deployed_address or proxy:
            return PocCandidate(
                "UNSUPPORTED", invariant_id=invariant_id,
                reason="an ether re-entry PoC deploys the target; a fork or proxy "
                       "address is not supported")
        for actor in sorted(reentrant_actors):
            if actor not in actor_vars:
                continue
            actor_vars[actor] = f"address({actor}Actor)"
            actor_helper_lines.append(
                f"        BHReentrantActor {actor}Actor = "
                f"new BHReentrantActor(address(target));")
    deal_line = ""
    if ether_solvency and value_steps:
        deal_lines = ["        vm.deal(address(this), 100 ether);"]
        deal_lines.extend(f"        vm.deal({actor}, 100 ether);"
                          for actor in ("attacker", "victim"))
        deal_lines.extend(f"        vm.deal(address({actor}Actor), 100 ether);"
                          for actor in sorted(reentrant_actors))
        deal_line = "\n".join(deal_lines) + "\n"
    args = ", ".join(_literal(value) for value in (constructor_args or []))
    helper_lines = "\n".join(
        f"        {name} {name.lower()} = new {name}({', '.join(_literal(v) for v in values)});"
        for name, values in helper_deployments)
    if deployed_address:
        target_line = (f"        {contract} target = "
                       f"{contract}(address(uint160({int(deployed_address, 16)})));")
    elif proxy:
        target_line = (
            f"        {contract} implementation = new {contract}({args});\n"
            f"        BHProxy proxy = new BHProxy(address(implementation));\n"
            f"        {contract} target = {contract}(address(proxy));")
    else:
        target_line = f"        {contract} target = new {contract}({args});"
    actor_helpers = "\n".join(actor_helper_lines)

    import_path = _poc_import_path(contract_path)
    proxy_contract = ""
    if proxy:
        proxy_contract = """
contract BHProxy {
    address public implementation;
    constructor(address impl) { implementation = impl; }
    fallback() external payable {
        address impl = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
"""
    reentrant_contract = ""
    if actor_helper_lines:
        reentrant_contract = """
contract BHReentrantActor {
    address public target;
    bytes private reenterCalldata;
    constructor(address t) { target = t; }
    function run(bytes calldata data) external payable { _call(data); }
    function runReentrant(bytes calldata data, bytes calldata reenter) external payable {
        reenterCalldata = reenter;
        _call(data);
        reenterCalldata = "";
    }
    function _call(bytes calldata data) private {
        (bool ok,) = target.call{value: msg.value}(data);
        require(ok, "call failed");
    }
    receive() external payable {
        bytes memory data = reenterCalldata;
        if (data.length > 0) {
            reenterCalldata = "";
            (bool ok,) = target.call(data);
            require(ok, "reentry failed");
        }
    }
}
"""
    if conservation:
        assertion = (
            f"        uint256 observed = target.{mapping}(attacker) + "
            f"target.{mapping}(victim);\n"
            f"        require(observed != target.{total}(), "
            f"\"invariant held: no violation\");")
    elif authorization:
        field = authorization.group(1)
        _auth_expr = _authorization_read_expr(files, contract, field, "target")
        if _auth_expr is None:
            return PocCandidate(
                "INCOMPLETE", invariant_id=invariant_id,
                reason=f"the authorization field {field!r} has no public getter "
                       "and its storage slot is not provably the next one; supply "
                       "a guarded twin or make the field public")
        assertion = (f"        require({_auth_expr} != initialOwner, "
                     f"\"authorization held: owner unchanged\");")
    elif solvency:
        asset, liability = solvency.groups()
        assertion = (f"        require(target.{asset}() < target.{liability}(), "
                     f"\"solvency held: assets cover liabilities\");")
    elif ether_solvency:
        ledger = ether_solvency.group(1)
        kind, field, fields = ether_claim_shape(files, contract, ledger)
        if kind == "mapping":
            assertion = (
                f"        uint256 observed = target.{ledger}({actor_vars['attacker']}) + "
                f"target.{ledger}({actor_vars['victim']});\n"
                f"        require(address(target).balance < observed, "
                f"\"solvency held: assets cover liabilities\");")
        elif kind == "array":
            # A public array of structs generates an element getter and no length
            # getter, so the read is bounded by the witness and stops at the first
            # index the getter rejects. Under-counting can only make the assertion
            # fail to demonstrate, never demonstrate falsely.
            bound = max(4, len(steps) + 2)
            # Every component needs a type in a ``returns`` list; only the claim
            # component needs a name.
            pattern = ", ".join(
                (f"{typ} {name}" if name == field else typ)
                for name, typ in fields)
            assertion = (
                f"        uint256 observed = 0;\n"
                f"        for (uint256 i = 0; i < {bound}; i++) {{\n"
                f"            try target.{ledger}(i) returns ({pattern}) {{\n"
                f"                observed += {field};\n"
                f"            }} catch {{ break; }}\n"
                f"        }}\n"
                f"        require(address(target).balance < observed, "
                f"\"solvency held: assets cover liabilities\");")
        else:
            return PocCandidate(
                "INCOMPLETE", invariant_id=invariant_id,
                reason=f"the claim ledger {ledger!r} is neither a mapping nor an "
                       "array of structs with exactly one claim-named numeric field")
    elif round_trip:
        getter = share_supply_getter(files, contract)
        if not getter:
            return PocCandidate(
                "INCOMPLETE", invariant_id=invariant_id,
                reason=f"no public getter for the share supply of {contract!r} "
                       "(a public scalar or a zero-argument view of the same name)")
        # The model flags *a deposit* that took a positive amount and issued no
        # shares. The rendered test can only read the supply before and after,
        # so it asserts the equivalent total: every positive-amount issuing step
        # must add at least one share. A witness with no such step would satisfy
        # any weaker form for a reason unrelated to the defect, so it is refused.
        issuing = sum(1 for step in steps
                      if _ISSUING_OP_NAME.search(step.action)
                      and any(isinstance(v, int) and not isinstance(v, bool) and v > 0
                              for v in step.params.values()))
        if not issuing:
            return PocCandidate(
                "INCOMPLETE", invariant_id=invariant_id,
                reason="the witness carries no positive-amount deposit, so a "
                       "deposit that issued no shares would prove nothing")
        assertion = (f"        require(target.{getter}() < supplyBefore + {issuing}, "
                     f"\"invariant held: every deposit issued shares\");")
    else:
        field, bound = bounded.groups()
        assertion = (f"        require(target.{field}() > {bound}, "
                     f"\"bound held: field within bound\");")

    snapshot = ""
    if authorization:
        snapshot = f"        address initialOwner = {_auth_expr};\n"
    elif round_trip:
        snapshot = (f"        uint256 supplyBefore = "
                    f"target.{share_supply_getter(files, contract)}();\n")

    control_function = ""
    control_test_name = ""
    control_import = ""
    control_import_line = ""
    control_sources: tuple[str, ...] = ()
    if control_name and control_name != contract:
        control_reason = ""
        if deployed_address or proxy:
            # The witness runs against an existing address; there is no twin
            # deployed beside it to run the control against.
            control_reason = ("a fork or proxy target cannot deploy a guarded twin; "
                              "the control test is not rendered")
        elif not _IDENT.match(control_name):
            control_reason = f"control name {control_name!r} is not an identifier"
        else:
            control_path = _source_path(control_name, files, "")
            if not control_path:
                control_reason = (f"the guarded twin {control_name!r} has no source "
                                  "in the PoC's file map")
            else:
                twin_args, twin_helpers, twin_reason = infer_deployment(
                    files, control_name)
                if twin_reason:
                    control_reason = (f"the guarded twin {control_name!r} cannot be "
                                      f"deployed: {twin_reason}")
                else:
                    def _to_control(text: str) -> str:
                        text = text.replace("target.", "control.").replace(
                            "address(target)", "address(control)")
                        for actor in ("attacker", "victim"):
                            text = text.replace(f"{actor}Actor",
                                                f"{actor}ControlActor")
                        return text

                    twin_helper_lines = "\n".join(
                        f"        {name} {name.lower()} = new {name}"
                        f"({', '.join(_literal(v) for v in values)});"
                        for name, values in twin_helpers)
                    control_function = f"""
    function test_control_rejects() public {{
        address attacker = address(0xA11CE);
        address victim = address(0xB0B);
{twin_helper_lines}
        {control_name} control = new {control_name}({', '.join(_literal(v) for v in twin_args)});
{_to_control(actor_helpers)}
{_to_control(deal_line)}{_to_control(snapshot)}{_to_control(calls)}
{_to_control(assertion)}
    }}
"""
                    control_test_name = "test_control_rejects"
                    # The twin may live in another file: importing it from the
                    # target's file would not compile.
                    if _poc_import_path(control_path) == import_path:
                        control_import = f", {control_name}"
                    else:
                        control_import_line = (
                            f'\nimport {{ {control_name} }} from '
                            f'"{_poc_import_path(control_path)}";')
                    control_sources = (control_path,)
        if control_reason:
            control_note = "; " + control_reason
        else:
            control_note = "; the guarded twin is replayed as test_control_rejects"
    else:
        control_note = ""
    if control_name and control_name != contract:
        inferred_note += control_note

    helper_names = "".join(f", {name}" for name, _ in helper_deployments) + control_import
    # A pre-0.8 target needs a pre-0.8 PoC: a ``^0.8`` pragma cannot compile
    # beside a ``^0.4`` source, and the 0.8-only cheatcode cast is rejected
    # there. Rubixi 2016 (^0.4.15) is the case that exposed it; the interface,
    # the ``constant`` and the calls are identical across the two eras.
    source_text = files.get(contract_path, "")
    pragma_match = re.search(r"pragma\s+solidity\s+([^;]+);", source_text)
    target_pragma = pragma_match.group(1).strip() if pragma_match else ""
    if target_pragma and not re.search(r"0\.[89]\b", target_pragma):
        pragma = target_pragma
        vm_address = 'address(uint160(uint256(keccak256("hevm cheat code"))))'
    else:
        pragma = "^0.8.20"
        vm_address = 'address(bytes20(uint160(uint256(keccak256("hevm cheat code")))))'
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity {pragma};

// Generated by BLACKHEART from a certified source-model witness.
// It calls the verified source through its ABI and asserts the invariant.
// Constructor arguments come from the declared surface or from the caller; a
// case that cannot be completed is INCOMPLETE, not a reproduction.

import {{{contract}{helper_names}}} from "{import_path}";{control_import_line}
{proxy_contract}{reentrant_contract}

interface Vm {{
    function prank(address sender) external;
    function deal(address who, uint256 amount) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
}}

contract BlackheartCertificateTest {{
    Vm private constant vm =
        Vm({vm_address});

    function test_certificate_witness() public {{
        address attacker = address(0xA11CE);
        address victim = address(0xB0B);
{helper_lines}
{target_line}
{actor_helpers}
{deal_line}{snapshot}{calls}
{assertion}
    }}
{control_function}}}
"""
    return PocCandidate("RENDERED", solidity=solidity, invariant_id=invariant_id,
                        control_test_name=control_test_name,
                        constructor_args=tuple(constructor_args or ()),
                        deployed_address=deployed_address, proxy=proxy,
                        helpers=tuple(helper_deployments),
                        sources=_poc_sources(files, keep=(contract_path, *control_sources)),
                        reason="rendered from the source model" + inferred_note)


def _protocol_var(name: str) -> str:
    """A stable Solidity variable name for a contract in a protocol PoC."""
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not clean or clean[0].isdigit():
        clean = "c_" + clean
    return clean[0].lower() + clean[1:]


def _protocol_import_path(contract_path: str) -> str:
    clean_path = contract_path.replace("\\", "/").lstrip("/")
    if clean_path.startswith("src/"):
        clean_path = clean_path[4:]
    parts = [part for part in clean_path.split("/") if part not in ("", ".")]
    if ".." in parts:
        parts = [parts[-1]]
    return "../src/" + "/".join(parts)


def _split_protocol_invariant(invariant_id: str,
                              contracts: dict[str, Any]) -> tuple[str, str]:
    """Split ``Token:conservation:balance-totalSupply`` into its contract.

    A single-contract invariant has no contract prefix; a composed protocol
    prefixes it so two contracts can declare the same property.
    """
    prefix, sep, rest = invariant_id.partition(":")
    if sep and prefix in contracts and rest:
        return prefix, rest
    return "", invariant_id


def _plan_protocol_deploys(
    concrete: dict[str, Any],
    files: dict[str, str],
    args_by_contract: dict[str, list[Any]],
) -> tuple[list[str], dict[str, list[str]], str]:
    """Order deployments by constructor dependency and fill what can be filled.

    A constructor parameter that names another deployed contract is satisfied
    with that contract's variable. Any other missing argument is refused rather
    than rendered as ``new X()``, which would not compile -- a PoC that cannot
    build is not a PoC.
    """
    from .ingest.deploy import constructor_params

    source = "\n".join(files.values())
    types: dict[str, list[str]] = {}
    for name in concrete:
        types[name] = [p.split()[0].rstrip("[]")
                       for p in constructor_params(source, name) if p.split()]
    deps = {name: [t for t in ts if t in concrete and t != name]
            for name, ts in types.items()}

    order: list[str] = []
    remaining = {name: list(d) for name, d in deps.items()}
    while remaining:
        ready = sorted(name for name, d in remaining.items() if not d)
        if not ready:
            return [], {}, "constructor dependency cycle: " + ", ".join(sorted(remaining))
        for name in ready:
            order.append(name)
            del remaining[name]
        for d in remaining.values():
            d[:] = [x for x in d if x not in order]

    var_of = {name: _protocol_var(name) for name in concrete}
    rendered_args: dict[str, list[str]] = {}
    for name in order:
        params = constructor_params(source, name)
        supplied = list(args_by_contract.get(name, []))
        if len(supplied) > len(params):
            return [], {}, (f"{name} constructor takes {len(params)} argument(s), "
                            f"{len(supplied)} supplied")
        args: list[str] = []
        for index, decl in enumerate(params):
            ptype = decl.split()[0].rstrip("[]")
            if index < len(supplied):
                rendered_arg = _literal(supplied[index])
                value = supplied[index]
                if (ptype in var_of and isinstance(value, str)
                        and value.startswith("0x") and len(value) == 42):
                    rendered_arg = f"{ptype}({rendered_arg})"
                args.append(rendered_arg)
                continue
            if ptype in var_of:
                args.append(var_of[ptype])
            else:
                return [], {}, f"{name} constructor needs argument {decl!r}"
        rendered_args[name] = args
    return order, rendered_args, ""


def _seed_funding(
    steps: list[AttackStep],
    concrete: dict[str, Any],
    seeds: dict[str, dict],
) -> tuple[list[str], Optional[str]]:
    """Render a model-side token seed as a real funding step in the PoC.

    A witness can rely on a holding the model *seeded* (``balanceOf[attacker]``)
    instead of carrying an explicit ``mint`` step. The Foundry test deploys a
    fresh token, so that holding does not exist on-chain and the first
    ``transferFrom`` reverts. Mint each seeded holder enough to cover the
    witness's own amounts, through the token's public ``mint``; a seeded token
    with no public mint is refused, never rendered into a test that reverts for
    a reason unrelated to the vulnerability.
    """
    if not seeds:
        return [], None
    magnitude = 1
    for step in steps:
        for value in step.params.values():
            if (isinstance(value, int) and not isinstance(value, bool)
                    and value > magnitude):
                magnitude = value
    fund = magnitude * (len(steps) + 1)
    witness_mints: set[str] = set()
    for step in steps:
        if step.action.split(".")[-1] == "mint":
            witness_mints.add(step.action.split(".")[0])
            witness_mints.add(step.target_contract.split(":")[-1])
    lines: list[str] = []
    for name, seed in seeds.items():
        if name not in concrete or not isinstance(seed, dict) or not seed:
            continue
        ledger = next((v for v in seed.values() if isinstance(v, dict) and v), None)
        if not ledger:
            continue
        holders = [h for h in ledger if _actor(h)]
        if not holders or name in witness_mints:
            continue
        surface = concrete[name]
        has_mint = any(
            getattr(fn, "name", "") == "mint"
            and getattr(fn, "visibility", "") in ("external", "public")
            and len(getattr(fn, "params", ())) == 2
            for fn in getattr(surface, "functions", ()))
        if not has_mint:
            return [], (
                f"the witness relies on a seeded holding of {name!r}, which has "
                "no public mint(address,uint256) to fund it in the PoC; supply a "
                "funding step or a mintable token")
        var = _protocol_var(name)
        for holder in holders:
            actor = _actor(holder)
            lines.append(f"        vm.prank({actor});")
            lines.append(f"        {var}.mint({actor}, {fund});")
    return lines, None


def _protocol_body(
    steps: list[AttackStep],
    files: dict[str, str],
    concrete: dict[str, Any],
    target_name: str,
    invariant_id: str,
    _types: dict[str, dict[str, list[str]]],
    seeds: Optional[dict[str, dict]] = None,
) -> tuple[list[str], str, str, "Optional[PocCandidate]"]:
    """The call sequence, the pre-state snapshot and the violation assertion.

    The rendered test asserts the *violation*, so a reproduced witness makes the
    test PASS (``require`` fails when the protocol is sound). That is what lets
    the guarded twin be a control: the same test on it must FAIL.
    """
    conservation = _CONSERVATION.match(invariant_id)
    authorization = _AUTHORIZATION.match(invariant_id)
    solvency = _SOLVENCY.match(invariant_id)
    bounded = _BOUNDED.match(invariant_id)
    funding, funding_error = _seed_funding(steps, concrete, seeds or {})
    if funding_error is not None:
        return [], "", "", PocCandidate(
            "UNSUPPORTED", invariant_id=invariant_id, reason=funding_error)
    body: list[str] = list(funding)
    for step in steps:
        action = step.action
        contract = step.target_contract
        if "." in action:
            prefix, suffix = action.split(".", 1)
            if prefix in concrete:
                # The certifier names the composed target ("protocol") in every
                # step; the action's own prefix is the concrete contract.
                if contract not in concrete:
                    contract = prefix
                action = suffix
        if not contract:
            # A witness that names no contract -- a single-contract model, or the
            # solver's bare operation name -- belongs to the target the caller
            # resolved, never to a control deployed beside it.
            contract = target_name
        if contract not in concrete:
            return [], "", "", PocCandidate(
                "UNSUPPORTED", invariant_id=invariant_id,
                reason=f"step {step.index} names contract {contract!r}, which is not "
                       "a deployed concrete contract",
            )
        if not _IDENT.match(action):
            return [], "", "", PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                                reason=f"operation {action!r} is not an identifier")
        actor = _actor(step.actor)
        if actor is None:
            return [], "", "", PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                                reason=f"actor {step.actor!r} has no rendered address")
        ordinary = {k: v for k, v in step.params.items() if not k.startswith("__")}
        args = _render_args(
            ordinary,
            _types.get(contract, {}).get(action, []),
            lambda name: (f"address({_protocol_var(name)})"
                          if name in concrete else ""),
        )
        value = _step_value(step)
        value_clause = f"{{value: {value}}}" if value != "0" else ""
        body.append(f"        vm.prank({actor});")
        body.append(f"        {_protocol_var(contract)}.{action}{value_clause}({args});")

    var = _protocol_var(target_name)
    if conservation:
        mapping, total = conservation.groups()
        assertion = (
            f"        uint256 observed = {var}.{mapping}(attacker) + "
            f"{var}.{mapping}(victim);\n"
            f"        require(observed != {var}.{total}(), "
            f"\"invariant held: no violation\");")
        snapshot = ""
    elif authorization:
        field = authorization.group(1)
        _auth_expr = _authorization_read_expr(files, target_name, field, var)
        if _auth_expr is None:
            return [], "", "", PocCandidate(
                "INCOMPLETE", invariant_id=invariant_id,
                reason=f"the authorization field {field!r} has no public getter "
                       "and its storage slot is not provably the next one; supply "
                       "a guarded twin or make the field public")
        snapshot = f"        address initialOwner = {_auth_expr};\n"
        assertion = (f"        require({_auth_expr} != initialOwner, "
                     f"\"authorization held: owner unchanged\");")
    elif solvency:
        asset, liability = solvency.groups()
        snapshot = ""
        if liability in concrete and liability != target_name:
            token = concrete[liability]
            target = concrete[target_name]
            if not ("balanceOf" in getattr(token, "state_vars", ())
                    or any(fn.name == "balanceOf" for fn in getattr(token, "functions", ()))):
                return [], "", "", PocCandidate(
                    "UNSUPPORTED", invariant_id=invariant_id,
                    reason=f"cross-contract solvency needs {liability}.balanceOf(address)")
            if not (asset in getattr(target, "state_vars", ())
                    or any(fn.name == asset for fn in getattr(target, "functions", ()))):
                return [], "", "", PocCandidate(
                    "UNSUPPORTED", invariant_id=invariant_id,
                    reason=f"cross-contract solvency needs {target_name}.{asset}(address)")
            token_var = _protocol_var(liability)
            # The model's predicate is "held covers the sum of every recorded
            # claim". A rendered test can only sum the accounts it actually
            # credits, so it sums the actors its own steps use -- the witness
            # that reproduced the violation names them. Asserting on `attacker`
            # alone was wrong whenever the witness's actor was `victim`: the
            # claim it broke belonged to the account that deposited, and the
            # test failed on a real violation.
            claimants: list[str] = []
            for step in steps:
                rendered = _actor(step.actor)
                if rendered and rendered not in claimants:
                    claimants.append(rendered)
            claims = " + ".join(f"{var}.{asset}({name})" for name in claimants)
            if not claims:
                claims = f"{var}.{asset}(attacker)"
            assertion = (
                f"        require({token_var}.balanceOf(address({var})) < "
                f"{claims}, "
                f"\"assets still cover liabilities: no violation\");")
        else:
            assertion = (f"        require({var}.{asset}() < {var}.{liability}(), "
                         f"\"assets still cover liabilities: no violation\");")
    else:
        field, bound = bounded.groups()
        snapshot = ""
        assertion = (f"        require({var}.{field}() > {bound}, "
                     f"\"bound held: field within bound\");")
    return body, snapshot, assertion, None


def render_protocol_poc(
    files: dict[str, str],
    contracts: dict[str, Any],
    steps: list[AttackStep],
    invariant_id: str,
    *,
    constructor_args: Optional[dict[str, list[Any]]] = None,
    control_name: str = "",
    seeds: Optional[dict[str, dict]] = None,
    default_target: str = "",
) -> PocCandidate:
    """Render a multi-contract witness as one Foundry test.

    With ``control_name`` (a guarded twin in the same tree) the file also carries
    ``test_control_rejects``: the same steps and the same violation assertion
    against the control, which must FAIL. A control that passes means the witness
    is not specific to the vulnerability.

    Each concrete contract is deployed once, then every step calls the contract
    named by ``target_contract`` or the ``Contract.function`` prefix. A witness
    that names an interface, an unknown contract, or an unrenderable invariant
    is ``UNSUPPORTED`` -- never silently reduced to a single-contract test.
    """
    if not contracts:
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason="the protocol has no contracts to deploy")
    if not steps:
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason="the certificate has no witness steps")
    target_name, assertion_id = _split_protocol_invariant(invariant_id, contracts)
    if not target_name:
        # An invariant with no contract prefix (a single-contract model) leaves
        # the target to the caller, which knows which contract the witness came
        # from. Without it the resolution below can only guess, and a control
        # deployed beside the target was once chosen -- the target test then
        # asserted on the safe contract and failed for the wrong reason.
        target_name = default_target
    conservation = _CONSERVATION.match(assertion_id)
    authorization = _AUTHORIZATION.match(assertion_id)
    solvency = _SOLVENCY.match(assertion_id)
    ether_solvency = _ETHER_SOLVENCY.match(assertion_id)
    bounded = _BOUNDED.match(assertion_id)
    round_trip = _ROUND_TRIP.match(assertion_id)
    if round_trip and not target_name:
        # The supply asserted belongs to the contract the witness calls. With one
        # such contract that is unambiguous; two is a guess, so it is refused.
        named = {step.target_contract.split(":")[-1] for step in steps
                 if step.target_contract} & set(contracts)
        if len(named) != 1:
            return PocCandidate(
                "UNSUPPORTED", invariant_id=invariant_id,
                reason="round-trip names no contract prefix and the witness does "
                       f"not single one out ({len(named)} candidate(s))")
        target_name = next(iter(named))
    if ether_solvency or round_trip:
        if not target_name:
            return PocCandidate(
                "UNSUPPORTED", invariant_id=invariant_id,
                reason=f"{assertion_id.split(':')[0]} needs a contract prefix")
        surface = contracts.get(target_name)
        if surface is None:
            return PocCandidate(
                "UNSUPPORTED", invariant_id=invariant_id,
                reason=f"ether:solvency names unknown contract {target_name!r}")
        surface_path = _source_path(target_name, files,
                                    getattr(surface, "path", ""))
        if not surface_path:
            return PocCandidate(
                "UNSUPPORTED", invariant_id=invariant_id,
                reason=f"ether:solvency names unknown contract {target_name!r}")
        normalized = []
        for step in steps:
            action = step.action
            if "." in action:
                prefix, suffix = action.split(".", 1)
                if prefix in contracts:
                    action = suffix
            normalized.append(AttackStep(
                index=step.index, actor=step.actor, action=action,
                params=dict(step.params), target_contract=step.target_contract))
        return render_source_poc(
            files, target_name, surface_path, normalized, assertion_id,
            constructor_args=(constructor_args or {}).get(target_name, []),
            control_name=control_name)
    if not (conservation or authorization or solvency or bounded):
        return PocCandidate(
            "UNSUPPORTED", invariant_id=invariant_id,
            reason="renderable protocol invariants are conservation:<mapping>-<total>, "
                   "authorization:<field>, solvency:<asset>-<liability> and "
                   "bounded:<field>-<bound>",
        )

    _types = call_param_types(files)
    needed: set[str] = {target_name} if target_name else set()
    wanted_control = bool(control_name) and control_name != target_name
    if wanted_control and control_name in contracts:
        needed.add(control_name)
    for step in steps:
        if step.target_contract:
            needed.add(step.target_contract)
        if "." in step.action:
            prefix = step.action.split(".", 1)[0]
            if prefix in contracts:
                needed.add(prefix)
    if solvency and solvency.group(2) in contracts:
        # cross-contract solvency: the second name is the asset contract whose
        # balance backs the target's claims, so it must be deployed too.
        needed.add(solvency.group(2))

    # Close over constructor dependencies: a needed contract's constructor may
    # name another concrete contract, which must then be deployed first.
    from .ingest.deploy import constructor_params as _constructor_params

    source_all = "\n".join(files.values())
    changed = True
    while changed:
        changed = False
        for name in list(needed):
            if name not in contracts:
                continue
            for decl in _constructor_params(source_all, name):
                ptype = decl.split()[0].rstrip("[]")
                if ptype in contracts and ptype not in needed:
                    needed.add(ptype)
                    changed = True
    needed.discard("")

    concrete: dict[str, Any] = {}
    for name, surface in contracts.items():
        if needed and name not in needed:
            continue
        if not _IDENT.match(name):
            return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                                reason=f"contract name {name!r} is not an identifier")
        if str(getattr(surface, "kind", "contract")) == "interface":
            continue
        if not getattr(surface, "path", ""):
            return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                                reason=f"contract {name!r} has no source path")
        concrete[name] = surface
    if not concrete:
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason="the protocol has no concrete contract to deploy")
    if target_name and target_name not in concrete:
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason=f"invariant names non-concrete contract {target_name!r}")
    if not target_name:
        # An invariant with no contract prefix does not name the contract whose
        # property it asserts. The witness does: the steps call it. Asserting on
        # whichever contract happens to come first in the file read the wrong
        # contract's state -- a sound sibling made the witness test FAIL, and a
        # vulnerable sibling could make a sound target look violated.
        called = []
        for step in steps:
            name = (step.target_contract.split(":")[-1]
                    if step.target_contract else "")
            if not name and "." in step.action:
                prefix = step.action.split(".", 1)[0]
                if prefix in concrete:
                    name = prefix
            if name and name not in called:
                called.append(name)
        # The guarded twin is never the target: a target test that deploys the
        # control asserts on the safe contract and fails for a reason unrelated
        # to the vulnerability.
        fallback = next((n for n in concrete if n != control_name),
                        next(iter(concrete)))
        target_name = called[0] if len(called) == 1 else fallback

    args_by_contract = constructor_args or {}
    order, rendered_args, deploy_error = _plan_protocol_deploys(
        concrete, files, args_by_contract)
    if deploy_error:
        return PocCandidate("UNSUPPORTED", invariant_id=invariant_id,
                            reason=deploy_error)
    imports: dict[str, list[str]] = {}
    deploy_lines: list[str] = []
    for name in order:
        surface = concrete[name]
        path = _source_path(name, files, getattr(surface, "path", ""))
        imports.setdefault(_protocol_import_path(path), []).append(name)
        deploy_lines.append(
            f"        {name} {_protocol_var(name)} = new {name}"
            f"({', '.join(rendered_args[name])});"
        )

    body, snapshot, assertion, error = _protocol_body(
        steps, files, concrete, target_name, assertion_id, _types, seeds=seeds)
    if error is not None:
        return error

    control_function = ""
    control_test_name = ""
    if wanted_control and control_name in concrete:
        # The patched tree renames every declaration (Token -> TokenControl,
        # Bank -> BankControl), so the control test must run the whole witness
        # against the control contracts -- a setup step left on the target token
        # would approve the wrong token and fail for a reason unrelated to the
        # patch.
        control_of = {name: f"{name}Control" for name in concrete
                      if f"{name}Control" in concrete}
        if target_name and control_name in concrete:
            control_of[target_name] = control_name
        remapped = []
        for step in steps:
            action = step.action
            contract = step.target_contract.split(":")[-1] if step.target_contract else ""
            if "." in action:
                prefix, suffix = action.split(".", 1)
                if prefix in control_of:
                    action = f"{control_of[prefix]}.{suffix}"
                    contract = control_of[prefix]
            elif contract in control_of:
                contract = control_of[contract]
            params = {
                key: (control_of[value] if isinstance(value, str) and value in control_of
                      else value)
                for key, value in step.params.items()
            }
            remapped.append(AttackStep(
                index=step.index, actor=step.actor, action=action,
                params=params, target_contract=contract))
        cbody, csnapshot, cassertion, cerror = _protocol_body(
            remapped, files, concrete, control_name, assertion_id, _types,
            seeds=seeds)
        if cerror is None:
            control_test_name = "test_control_rejects"
            control_function = f"""
    function {control_test_name}() public {{
        address attacker = address(0xA11CE);
        address victim = address(0xB0B);
{chr(10).join(deploy_lines)}
{csnapshot}{chr(10).join(cbody)}
{cassertion}
    }}
"""

    import_lines = "\n".join(
        f"import {{{', '.join(sorted(names))}}} from \"{path}\";"
        for path, names in sorted(imports.items())
    )
    # A pre-0.8 target needs a pre-0.8 PoC (see render_source_poc): a ``^0.8``
    # pragma cannot compile beside a ``^0.4`` source, and the 0.8-only cheatcode
    # cast is rejected there. Rubixi 2016 (^0.4.15) is the case that exposed it.
    first_pragma = next(
        (getattr(surface, "pragma", "") or "" for surface in (contracts or {}).values()
         if getattr(surface, "pragma", "")), "")
    if first_pragma and not re.search(r"0\.[89]\b", first_pragma):
        pragma = first_pragma
        vm_address = 'address(uint160(uint256(keccak256("hevm cheat code"))))'
    else:
        pragma = "^0.8.20"
        vm_address = 'address(bytes20(uint160(uint256(keccak256("hevm cheat code")))))'
    solidity = f"""// SPDX-License-Identifier: MIT
pragma solidity {pragma};

// Generated by BLACKHEART from a certified multi-contract witness.
// Each contract is deployed once; calls are routed by the witness's contract.

{import_lines}

interface Vm {{
    function prank(address sender) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
}}

contract BlackheartProtocolTest {{
    Vm private constant vm =
        Vm({vm_address});

    function test_protocol_witness() public {{
        address attacker = address(0xA11CE);
        address victim = address(0xB0B);
{chr(10).join(deploy_lines)}
{snapshot}{chr(10).join(body)}
{assertion}
    }}
{control_function}}}
"""
    return PocCandidate("RENDERED", solidity=solidity,
                        test_name="test_protocol_witness",
                        control_test_name=control_test_name,
                        invariant_id=invariant_id,
                        sources=_poc_sources(
                            files,
                            keep=tuple(_source_path(
                                name, files, getattr(surface, "path", ""))
                                for name, surface in concrete.items())),
                        reason="rendered from the multi-contract source model")


def execute_source_poc(
    candidate: PocCandidate,
    *,
    compatibility: Optional[CompatibilityRecord],
    target_component: str,
    repository: str,
    commit: str = "",
    timeout: int = 600,
    runner: Any = None,
    fork_url: str = "",
    fork_block: Optional[int] = None,
) -> PocRunOutcome:
    """Run a rendered candidate under the gate; unsupported candidates do not run."""
    if not candidate.rendered:
        return PocRunOutcome("INCOMPLETE", candidate.reason or candidate.status,
                             candidate.test_name)
    outcome = run_poc_text(
        candidate.solidity, test_name=candidate.test_name,
        compatibility=compatibility, target_component=target_component,
        repository=repository, commit=commit, timeout=timeout, runner=runner,
        sources=candidate.sources, fork_url=fork_url, fork_block=fork_block,
    )
    control_name = getattr(candidate, "control_test_name", "")
    if not control_name or outcome.status != "PASS":
        return outcome
    # The same attack on the guarded twin must FAIL. A control that passes means
    # the assertion fires on a contract the program considers sound, so the
    # witness is not specific to the target and must not be reported as one.
    control = run_poc_text(
        candidate.solidity, test_name=control_name,
        compatibility=compatibility, target_component=target_component,
        repository=repository, commit=commit, timeout=timeout, runner=runner,
        sources=candidate.sources, fork_url=fork_url, fork_block=fork_block,
    )
    if control.status == "PASS":
        return PocRunOutcome(
            "CONTROL_ALSO_VULNERABLE",
            "the witness also holds on the guarded twin "
            f"({control_name} passed); the control does not reject it, so the "
            "violation is not specific to the target",
            candidate.test_name, control.output, control.project_dir,
            control=control)
    if control.status == "FAIL":
        return PocRunOutcome(
            "PASS", f"{outcome.detail}; the guarded twin rejected it "
                    f"({control_name} failed as required)",
            candidate.test_name, outcome.output, outcome.project_dir,
            control=control)
    return PocRunOutcome(
        outcome.status,
        f"{outcome.detail}; the control did not run ({control.status}: "
        f"{control.detail})",
        candidate.test_name, outcome.output, outcome.project_dir,
        control=control)
