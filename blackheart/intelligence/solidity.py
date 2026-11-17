"""Solidity source intelligence: parse real compiler AST into a typed model.

Mission §4 ("Stage Two — Unfamiliar Target Intelligence") requires BLACKHEART to
understand an unfamiliar contract *before* it decides how to attack it, and to
build that understanding from the target's own source rather than from a
hand-written ``SystemModel`` supplied by a human. This module is the front-end
that does so.

It reads the **authoritative** Solidity AST produced by ``solc`` -- not a
regular-expression approximation -- so every claim it makes is anchored to a
compiler node with a real source location (``file:line``). The parser is
deliberately conservative and epistemic:

  * a fact the AST proves is emitted with its provenance (the declaration it was
    read from);
  * a fact the AST does not show is *not invented* -- the operation is emitted
    with the guard blank, and downstream code treats the missing guard as an
    *assumption to attack*, never as "no guard exists".

Nothing here executes anything or asserts a vulnerability. It is extraction: the
input is source, the output is structured, provenance-tagged data.

Why solc and not a hand-rolled parser: Solidity's grammar (inheritance, modifier
resolution, overload resolution, ``using for``, libraries) is large and evolving;
a regex parser would silently mis-read a construct and hand the engine a model of
a system that does not exist -- exactly the failure the doctrine forbids. ``solc``
is the reference implementation and is already required by the EVM harness.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


# --------------------------------------------------------------------------- #
# What the parser produces (typed, provenance-tagged, no judgement)
# --------------------------------------------------------------------------- #

@dataclass
class SolFunction:
    """One callable function (or constructor) as the compiler sees it."""

    contract: str
    name: str
    kind: str                                   # "function" | "constructor" | "receive" | "fallback"
    visibility: str = ""                        # public | external | internal | private
    mutability: str = ""                        # view | pure | payable | nonpayable
    state_mutability: str = ""
    params: tuple[str, ...] = ()                # ABI type strings
    returns: tuple[str, ...] = ()
    modifiers: tuple[str, ...] = ()             # applied modifier names
    is_constructor: bool = False
    is_abstract: bool = False
    implemented: bool = True
    provenance: str = ""                        # "path:line"
    selector: str = ""
    #: True when a modifier other than a plain visibility/ordering one is applied
    #: (i.e. the function body is gated by *something* the parser cannot resolve
    #: to a role). This is an assumption to attack, not a proven guard.
    has_modifier_gate: bool = False
    #: Names of inline guards found in the body: calls to internal ``_require*``
    #: helpers, the ``require`` builtin, and explicit ``revert`` statements. A
    #: function can be gated without any modifier (``_requireSenderIsTimelock()``
    #: at the top of the body), and a model that records only applied modifiers
    #: reports such a function as unguarded -- an assumption to attack that is
    #: really a guard. Recording the guard name keeps it an *assumption about the
    #: role*, not a proven absence of one.
    inline_guards: tuple[str, ...] = ()

    def signature(self) -> str:
        return f"{self.name}({','.join(self.params)})"

    @property
    def has_inline_gate(self) -> bool:
        return bool(self.inline_guards)

    def to_dict(self) -> dict:
        return {
            "contract": self.contract, "name": self.name, "kind": self.kind,
            "visibility": self.visibility, "mutability": self.mutability,
            "params": list(self.params), "returns": list(self.returns),
            "modifiers": list(self.modifiers), "is_constructor": self.is_constructor,
            "is_abstract": self.is_abstract, "implemented": self.implemented,
            "provenance": self.provenance, "selector": self.selector,
            "has_modifier_gate": self.has_modifier_gate,
            "inline_guards": list(self.inline_guards),
            "has_inline_gate": self.has_inline_gate,
            "signature": self.signature(),
        }


@dataclass
class SolStateVar:
    contract: str
    name: str
    type_string: str
    visibility: str = ""
    constant: bool = False
    immutable: bool = False
    provenance: str = ""
    #: storage layout hint: "slot" | "mapping" | "dynamic_array" | "scalar" | "unknown"
    layout: str = "unknown"

    def to_dict(self) -> dict:
        return {
            "contract": self.contract, "name": self.name, "type": self.type_string,
            "visibility": self.visibility, "constant": self.constant,
            "immutable": self.immutable, "provenance": self.provenance,
            "layout": self.layout,
        }


@dataclass
class SolExternalCall:
    """A call site that leaves the contract (a trust boundary)."""

    contract: str
    function: str
    kind: str                                   # "call" | "delegatecall" | "staticcall" | "transfer" | "send" | "create"
    target_expr: str = ""
    provenance: str = ""
    #: True when the call's return value is used (checked); False when ignored.
    return_checked: Optional[bool] = None

    def to_dict(self) -> dict:
        return {
            "contract": self.contract, "function": self.function, "kind": self.kind,
            "target_expr": self.target_expr, "provenance": self.provenance,
            "return_checked": self.return_checked,
        }


@dataclass
class SolContract:
    name: str
    kind: str = "contract"                      # contract | interface | library | abstract
    abstract: bool = False
    bases: tuple[str, ...] = ()
    provenance: str = ""
    functions: list[SolFunction] = field(default_factory=list)
    state_vars: list[SolStateVar] = field(default_factory=list)
    modifiers: tuple[str, ...] = ()
    uses_events: tuple[str, ...] = ()
    external_calls: list[SolExternalCall] = field(default_factory=list)
    #: custom errors / require strings seen in the body (reason cues)
    revert_reasons: tuple[str, ...] = ()
    documentation: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name, "kind": self.kind, "abstract": self.abstract,
            "bases": list(self.bases), "provenance": self.provenance,
            "functions": [f.to_dict() for f in self.functions],
            "state_vars": [s.to_dict() for s in self.state_vars],
            "modifiers": list(self.modifiers),
            "external_calls": [c.to_dict() for c in self.external_calls],
            "revert_reasons": list(self.revert_reasons),
            "documentation": self.documentation[:400],
        }


@dataclass
class SoliditySourceIntelligence:
    """The full extraction result for a compilation, with honest provenance."""

    root: str = ""
    compiler: str = ""
    files: list[str] = field(default_factory=list)
    contracts: dict[str, SolContract] = field(default_factory=dict)
    source_id_to_path: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "root": self.root, "compiler": self.compiler, "files": list(self.files),
            "contracts": {k: c.to_dict() for k, c in self.contracts.items()},
            "errors": list(self.errors), "notes": list(self.notes),
        }


class SourceExtractionError(RuntimeError):
    """Raised when the source cannot be compiled/parsed at all."""


# --------------------------------------------------------------------------- #
# AST helpers
# --------------------------------------------------------------------------- #

def _loc(node: dict) -> str:
    """Turn a compiler ``src`` ("start:length:file") into "file:line" if we can."""
    src = node.get("src", "")
    parts = src.split(":")
    if len(parts) == 3:
        return f"offset:{parts[0]}"  # resolved to a path by the caller when possible
    return ""


def _type_string(node: Optional[dict]) -> str:
    if not node:
        return ""
    return (node.get("typeDescriptions") or {}).get("typeString", "") or ""


def _abi_param_types(parameter_list: Optional[dict]) -> tuple[str, ...]:
    out: list[str] = []
    for p in (parameter_list or {}).get("parameters", []):
        out.append(_type_string(p))
    return tuple(out)


def _is_modifier_gate(modifiers: list[dict]) -> bool:
    """A non-trivial modifier applied to a function is an unresolved gate.

    ``onlyOwner``/``onlyByOwnGov``/``nonReentrant`` and every other named modifier
    are a gate the parser cannot reduce to a role from the AST alone; the model
    records the modifier name and treats the guard as an assumption. Visibility is
    handled separately.
    """
    return bool(modifiers)


#: Internal helpers that are, by convention, access checks. A call to one of
#: these from a function body gates the function exactly as a modifier would, and
#: a model that records only applied modifiers calls such a function unguarded.
_GUARD_HELPER_PREFIXES = ("_require", "_check", "_only", "require", "check")


def _is_guard_helper(name: str) -> bool:
    low = (name or "").lower()
    return any(low.startswith(p) for p in _GUARD_HELPER_PREFIXES)


def _extract_inline_guards(body: Optional[dict]) -> tuple[str, ...]:
    """Names of inline guards in a function body, in first-seen order.

    Detects three forms that gate a function without any modifier:

      * a call to an internal guard helper (``_requireSenderIsTimelock()``,
        ``_requireSenderIsLendingPoolOrRedemptionQueue()``);
      * the ``require(...)`` builtin;
      * an explicit ``revert`` statement.

    The names are recorded, not resolved to roles: an unresolved guard is an
    *assumption to attack*, so this makes the assumption visible rather than
    leaving the function looking unguarded.
    """
    found: list[str] = []
    seen: set[str] = set()

    def add(name: str) -> None:
        if name and name not in seen:
            seen.add(name)
            found.append(name)

    def visit(node: dict) -> None:
        kind = node.get("nodeType")
        if kind == "FunctionCall":
            expr = node.get("expression", {}) or {}
            if isinstance(expr, dict):
                if expr.get("nodeType") == "Identifier":
                    nm = expr.get("name", "")
                    if nm == "require":
                        add("require")
                    elif _is_guard_helper(nm):
                        add(nm)
                elif expr.get("nodeType") == "MemberAccess":
                    nm = expr.get("memberName", "")
                    if _is_guard_helper(nm):
                        add(nm)
        elif kind == "RevertStatement":
            err = node.get("errorCall", {}) or {}
            expr = err.get("expression", {}) if isinstance(err, dict) else {}
            nm = ""
            if isinstance(expr, dict):
                nm = expr.get("name", "") or expr.get("memberName", "")
            add(f"revert {nm}".strip())

    if body:
        _walk(body, visit)
    return tuple(found)


# --------------------------------------------------------------------------- #
# Compiler invocation
# --------------------------------------------------------------------------- #

def find_solc(version: Optional[str] = None) -> Optional[str]:
    """Locate a ``solc`` binary: PATH, then the Foundry ``svm`` store.

    ``svm`` keeps each compiler under ``~/.local/share/svm/<version>/solc-<version>``
    (Linux XDG) or ``~/Library/.../svm`` (macOS). We search the standard data dirs
    and, when ``version`` is given, prefer that exact version.
    """
    found = shutil.which("solc")
    if found:
        return found
    candidates: list[Path] = []
    for base in (
        Path.home() / ".local" / "share" / "svm",
        Path.home() / "Library" / "Application Support" / "svm",
        Path.home() / ".svm",
    ):
        if base.is_dir():
            candidates.extend(sorted(base.glob("*/solc-*")))
    if version:
        exact = [c for c in candidates if c.name.endswith(f"-{version}")]
        if exact:
            return str(exact[0])
    return str(candidates[-1]) if candidates else None


def _run_solc_standard_json(solc: str, payload: dict, *, cwd: Path,
                            timeout: float = 180.0) -> dict:
    proc = subprocess.run(
        [solc, "--standard-json", "--base-path", ".", "--include-path", "lib",
         "--allow-paths", "."],
        input=json.dumps(payload), cwd=str(cwd),
        capture_output=True, text=True, timeout=timeout,
    )
    out = proc.stdout.strip()
    if not out:
        raise SourceExtractionError(
            f"solc produced no output (exit {proc.returncode}): {proc.stderr[:400]}"
        )
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise SourceExtractionError(f"solc output was not JSON: {exc}") from exc


def _standard_json_input(entry_files: list[str], remappings: list[str]) -> dict:
    return {
        "language": "Solidity",
        "sources": {f: {"urls": [f]} for f in entry_files},
        "settings": {
            "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"], "": ["ast"]}},
            "remappings": remappings,
            "optimizer": {"enabled": True, "runs": 200},
        },
    }


def _read_remappings(root: Path) -> list[str]:
    remap_file = root / "remappings.txt"
    if not remap_file.exists():
        return []
    out = []
    for line in remap_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def _read_solc_version(root: Path) -> Optional[str]:
    """Read the compiler version the project pins (foundry.toml ``solc``)."""
    cfg = root / "foundry.toml"
    if not cfg.exists():
        return None
    for line in cfg.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("solc") and "=" in line:
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #

def _extract_function(fn: dict, contract: str, path: str, line_of) -> SolFunction:
    kind = fn.get("kind", "function")
    modifiers = tuple(m.get("modifierName", {}).get("name", "")
                      for m in fn.get("modifiers", []) if m.get("modifierName"))
    is_ctor = kind == "constructor" or fn.get("name") == ""
    name = fn.get("name", "") or ("constructor" if is_ctor else kind)
    return SolFunction(
        contract=contract,
        name=name,
        kind=kind,
        visibility=fn.get("visibility", ""),
        state_mutability=fn.get("stateMutability", ""),
        mutability=fn.get("stateMutability", ""),
        params=_abi_param_types(fn.get("parameters")),
        returns=_abi_param_types(fn.get("returnParameters")),
        modifiers=modifiers,
        is_constructor=is_ctor,
        is_abstract=not fn.get("implemented", True),
        implemented=fn.get("implemented", True),
        provenance=f"{path}:{line_of(fn)}",
        selector=fn.get("functionSelector", ""),
        has_modifier_gate=_is_modifier_gate(fn.get("modifiers", [])),
        inline_guards=_extract_inline_guards(fn.get("body")),
    )


def _walk(node: Any, visit) -> None:
    """Depth-first walk of an AST subtree, calling ``visit`` on every dict node."""
    if isinstance(node, dict):
        visit(node)
        for v in node.values():
            _walk(v, visit)
    elif isinstance(node, list):
        for v in node:
            _walk(v, visit)


_CALL_KINDS = {
    "FunctionCall": "call",
    "FunctionCallOptions": "call",
}


def _extract_external_calls(contract_node: dict, contract: str, path: str,
                            line_of) -> list[SolExternalCall]:
    """Find call sites that leave the contract (low-level + member calls).

    Only low-level primitives (``call``/``delegatecall``/``staticcall``/
    ``transfer``/``send``) and member calls on an address-typed expression are
    recorded: an internal call to a sibling function is not a trust boundary, and
    recording it would inflate the surface with noise.
    """
    out: list[SolExternalCall] = []
    for fn in contract_node.get("nodes", []):
        if fn.get("nodeType") != "FunctionDefinition":
            continue
        fname = fn.get("name", "") or fn.get("kind", "")
        for node in (fn.get("body") or {}).get("statements", []):
            _walk(node, lambda n: _maybe_call(n, contract, fname, path, line_of, out))
    return out


def _maybe_call(n: dict, contract: str, fname: str, path: str, line_of, out: list) -> None:
    if n.get("nodeType") != "FunctionCall":
        return
    expr = n.get("expression", {})
    if expr.get("nodeType") != "MemberAccess":
        return
    member = expr.get("memberName", "")
    receiver_type = _type_string(expr.get("expression"))
    if member in ("call", "delegatecall", "staticcall", "transfer", "send"):
        # low-level primitive: the receiver is an address, the trust boundary is
        # the raw value transfer / arbitrary calldata.
        out.append(SolExternalCall(
            contract=contract, function=fname, kind=member,
            target_expr=receiver_type or member,
            provenance=f"{path}:{line_of(n)}",
        ))
        return
    # typed external call: `oracle.price()` -- the receiver's *declared type*
    # names the dependency, which is what the trust surface needs.
    if receiver_type.startswith("contract ") or receiver_type.startswith("interface "):
        out.append(SolExternalCall(
            contract=contract, function=fname, kind="external",
            target_expr=receiver_type, provenance=f"{path}:{line_of(n)}",
        ))


def _extract_revert_reasons(contract_node: dict) -> tuple[str, ...]:
    reasons: list[str] = []
    for fn in contract_node.get("nodes", []):
        if fn.get("nodeType") != "FunctionDefinition":
            continue
        _walk(fn.get("body") or {}, lambda n: reasons.append(n["value"])
              if n.get("nodeType") == "Literal" and isinstance(n.get("value"), str)
              and (n.get("kind") == "string") else None)
    # dedupe, keep order, cap
    seen: list[str] = []
    for r in reasons:
        if r not in seen and len(r) < 120:
            seen.append(r)
    return tuple(seen[:25])


def _layout_of(type_string: str) -> str:
    if type_string.startswith("mapping"):
        return "mapping"
    if "[]" in type_string:
        return "dynamic_array"
    if type_string.startswith("struct"):
        return "struct"
    return "scalar"


def parse_solc_output(result: dict, *, root: Path) -> SoliditySourceIntelligence:
    """Turn a solc standard-JSON result into typed source intelligence."""
    intel = SoliditySourceIntelligence(root=str(root))
    id_to_path = {v: k for k, v in (result.get("source_id_to_path") or {}).items()}

    def line_of(node: dict) -> str:
        src = node.get("src", "")
        return src.split(":")[0] if src else "?"

    for path, src in (result.get("sources") or {}).items():
        intel.files.append(path)
        ast = src.get("ast")
        if not ast:
            for err in src.get("errors", []):
                intel.errors.append(f"{path}: {err.get('message', err)}")
            continue
        for node in ast.get("nodes", []):
            if node.get("nodeType") != "ContractDefinition":
                continue
            contract = SolContract(
                name=node.get("name", ""),
                kind=node.get("contractKind", "contract"),
                abstract=bool(node.get("abstract", False)),
                bases=tuple(b.get("baseName", {}).get("name", "")
                            for b in node.get("baseContracts", [])),
                provenance=f"{path}:{line_of(node)}",
                documentation=((node.get("documentation") or {}).get("text", "") or "")[:400],
            )
            for member in node.get("nodes", []):
                mt = member.get("nodeType")
                if mt == "FunctionDefinition":
                    contract.functions.append(_extract_function(member, contract.name,
                                                                path, line_of))
                elif mt == "VariableDeclaration" and member.get("stateVariable"):
                    ts = _type_string(member)
                    contract.state_vars.append(SolStateVar(
                        contract=contract.name, name=member.get("name", ""),
                        type_string=ts, visibility=member.get("visibility", ""),
                        constant=bool(member.get("constant", False)),
                        immutable=bool(member.get("mutability") == "immutable"),
                        provenance=f"{path}:{line_of(member)}",
                        layout=_layout_of(ts),
                    ))
                elif mt == "ModifierDefinition":
                    contract.modifiers = contract.modifiers + (member.get("name", ""),)
            contract.external_calls = _extract_external_calls(node, contract.name, path, line_of)
            contract.revert_reasons = _extract_revert_reasons(node)
            intel.contracts[contract.name] = contract

    for err in result.get("errors", []):
        if err.get("severity") == "error":
            intel.errors.append(err.get("formattedMessage", err.get("message", "")))
        elif err.get("severity") == "warning" and "unused" not in err.get("message", "").lower():
            intel.notes.append(err.get("formattedMessage", err.get("message", "")))
    return intel


def extract_from_project(root: str | Path, *,
                         entry_files: Optional[list[str]] = None,
                         solc: Optional[str] = None,
                         version: Optional[str] = None) -> SoliditySourceIntelligence:
    """Compile a project and extract its typed source intelligence.

    ``entry_files`` defaults to every ``.sol`` under ``src/``. A project with no
    ``src/`` is an error: extraction must never silently return "no contracts".
    """
    root = Path(root).resolve()
    if not root.is_dir():
        raise SourceExtractionError(f"not a directory: {root}")
    solc = solc or find_solc(version or _read_solc_version(root))
    if not solc:
        raise SourceExtractionError(
            "no solc found; install Foundry (foundryup) or put solc on PATH"
        )
    if entry_files is None:
        src_dir = root / "src"
        if not src_dir.is_dir():
            raise SourceExtractionError(f"no src/ directory under {root}")
        entry_files = sorted(str(p.relative_to(root)) for p in src_dir.rglob("*.sol"))
    if not entry_files:
        raise SourceExtractionError(f"no .sol entry files under {root}")

    payload = _standard_json_input(entry_files, _read_remappings(root))
    result = _run_solc_standard_json(solc, payload, cwd=root)
    result["source_id_to_path"] = result.get("source_id_to_path") or {}
    intel = parse_solc_output(result, root=root)
    intel.compiler = Path(solc).name
    return intel


# --------------------------------------------------------------------------- #
# Deployed-bytecode intelligence (when source is unavailable)
# --------------------------------------------------------------------------- #

def _keccak_selector(signature: str) -> str:
    """Compute a 4-byte function selector without a keccak dependency.

    ``sha3`` in hashlib is NOT keccak256, so this uses the same trick as the rest
    of the package: when a real keccak is unavailable we do not fake it. Callers
    that need selectors should supply a table (from an ABI or a compiled artifact);
    this helper is only used where a correct implementation is present.
    """
    raise NotImplementedError(
        "keccak256 is not available in the stdlib; supply selectors from an ABI "
        "or a compiled artifact instead of computing them"
    )


@dataclass
class BytecodeIntelligence:
    """What can honestly be learned from deployed bytecode alone."""

    address: str = ""
    chain: str = ""
    code_size: int = 0
    is_contract: bool = False
    selectors: tuple[str, ...] = ()            # PUSH4 constants that look like selectors
    delegatecall_present: bool = False
    selfdestruct_present: bool = False
    create_present: bool = False
    call_present: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "address": self.address, "chain": self.chain, "code_size": self.code_size,
            "is_contract": self.is_contract, "selectors": list(self.selectors),
            "delegatecall_present": self.delegatecall_present,
            "selfdestruct_present": self.selfdestruct_present,
            "create_present": self.create_present, "call_present": self.call_present,
            "notes": list(self.notes),
        }


#: EVM opcodes worth flagging in raw bytecode (trust-boundary cues).
_OP_DELEGATECALL = 0xF4
_OP_CALL = 0xF1
_OP_STATICCALL = 0xFA
_OP_CREATE = 0xF0
_OP_CREATE2 = 0xF5
_OP_SELFDESTRUCT = 0xFF
_OP_PUSH4 = 0x63


def analyse_bytecode(code: str, *, address: str = "", chain: str = "") -> BytecodeIntelligence:
    """Static read of deployed bytecode -- honest about what it cannot show.

    Selector recovery from bytecode is *heuristic*: a PUSH4 constant is only
    *candidate* selector material, and the function's behaviour, guards and
    arguments are not recoverable without decompilation. The record says so in
    ``notes`` rather than pretending the bytecode is equivalent to source.
    """
    hexcode = code[2:] if code.startswith("0x") else code
    try:
        raw = bytes.fromhex(hexcode)
    except ValueError:
        raw = b""
    intel = BytecodeIntelligence(
        address=address, chain=chain, code_size=len(raw), is_contract=len(raw) > 0,
    )
    selectors: list[str] = []
    i = 0
    while i < len(raw):
        op = raw[i]
        if op == _OP_DELEGATECALL:
            intel.delegatecall_present = True
        elif op == _OP_CALL:
            intel.call_present = True
        elif op in (_OP_CREATE, _OP_CREATE2):
            intel.create_present = True
        elif op == _OP_SELFDESTRUCT:
            intel.selfdestruct_present = True
        elif op == _OP_PUSH4 and i + 4 < len(raw):
            sel = raw[i + 1:i + 5]
            if sel not in (b"\x00\x00\x00\x00",):
                selectors.append("0x" + sel.hex())
            i += 4
        i += 1
    intel.selectors = tuple(dict.fromkeys(selectors))[:64]
    if not intel.is_contract:
        intel.notes.append("address has no code (EOA or undeployed)")
    intel.notes.append(
        "selectors are heuristic PUSH4 candidates; guards, arguments and behaviour "
        "are NOT recoverable from bytecode alone and are recorded as UNKNOWN"
    )
    return intel


# --------------------------------------------------------------------------- #
# Deployment verification
# --------------------------------------------------------------------------- #

@dataclass
class DeploymentFact:
    """One deployment claim checked against a real chain, with its evidence."""

    label: str
    address: str
    chain: str
    code_size: int = 0
    verified: bool = False
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "label": self.label, "address": self.address, "chain": self.chain,
            "code_size": self.code_size, "verified": self.verified, "detail": self.detail,
        }


def verify_deployment(rpc_url: str, address: str, *, label: str = "",
                      chain: str = "ethereum", timeout: float = 20.0) -> DeploymentFact:
    """Confirm a contract address really holds code on the named chain.

    This performs a single read-only ``eth_getCode`` against a public RPC. It does
    not sign, broadcast, or touch state -- it is an observation, not a test.
    """
    import urllib.request

    fact = DeploymentFact(label=label or address, address=address, chain=chain)
    payload = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "eth_getCode",
        "params": [address, "latest"],
    }).encode()
    req = urllib.request.Request(
        rpc_url, data=payload, headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read())
    except Exception as exc:  # noqa: BLE001 - a network failure is an observation
        fact.detail = f"rpc error: {exc}"
        return fact
    code = (body.get("result") or "0x")
    size = max(0, len(code) // 2 - 1)
    fact.code_size = size
    fact.verified = size > 0
    fact.detail = (f"{size} bytes of code at {address} on {chain}" if fact.verified
                   else "no code at address (EOA or wrong chain)")
    return fact
