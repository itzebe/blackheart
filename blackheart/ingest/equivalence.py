"""Check that a source build is equivalent to a deployment, beyond raw bytes.

A metadata-stripped runtime match proves the bytes match. It does not prove the
ABI the source claims is the ABI the deployment dispatches. This module adds the
cheap, honest checks that can be made without a decompiler:

* recompile the source and compare the runtime with the deployed runtime;
* derive function selectors from the compiled ABI and from the deployed
  dispatcher's ``PUSH4`` values;
* report selectors the source claims but the deployment never dispatches, and
  selectors the deployment dispatches that the source does not claim.

``PUSH4`` scanning is a heuristic: an immediate value that happens to look like a
selector can be a false positive. A missing source selector is therefore a strong
signal, while an extra deployed selector is reported, not treated as a failure.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from .solc import compile_sources
from .verified import bind_runtime

STATUSES = ("EQUIVALENT", "METADATA_ONLY", "SELECTOR_MISMATCH",
            "LAYOUT_MISMATCH", "AST_MISMATCH", "BYTECODE_MISMATCH", "INCOMPLETE",
            "NO_COMPILER")


@dataclass
class EquivalenceReport:
    status: str
    detail: str = ""
    binding: dict = field(default_factory=dict)
    source_selectors: list[str] = field(default_factory=list)
    deployed_selectors: list[str] = field(default_factory=list)
    missing_in_deployment: list[str] = field(default_factory=list)
    extra_in_deployment: list[str] = field(default_factory=list)
    compiler: str = ""
    artifact: str = ""
    layout: dict = field(default_factory=dict)
    ast_fingerprint: str = ""
    layout_match: Optional[bool] = None
    ast_match: Optional[bool] = None

    @property
    def equivalent(self) -> bool:
        return self.status == "EQUIVALENT"

    def to_dict(self) -> dict:
        return {"status": self.status, "equivalent": self.equivalent,
                "detail": self.detail, "binding": dict(self.binding),
                "bytecode_match": str(self.binding.get("status") or ""),
                "source_selectors": list(self.source_selectors),
                "deployed_selectors": list(self.deployed_selectors),
                "missing_in_deployment": list(self.missing_in_deployment),
                "extra_in_deployment": list(self.extra_in_deployment),
                "compiler": self.compiler, "artifact": self.artifact,
                "layout": dict(self.layout), "ast_fingerprint": self.ast_fingerprint,
                "layout_match": self.layout_match, "ast_match": self.ast_match}


def selector_from_signature(signature: str) -> str:
    """A Solidity function selector. Keccak is not stdlib, so this is imported lazily."""
    from ..deployed import keccak256

    return keccak256(signature.encode("utf-8"))[:4].hex()


def _canonical_arg_type(arg: dict) -> str:
    """The canonical ABI type of an input, expanding tuples at every depth.

    ``permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)``
    nests a tuple inside a tuple; a selector computed from ``(tuple,address,
    uint256)`` is a different, wrong value, so the components are expanded
    recursively (and the array suffix, e.g. ``tuple[]``, is preserved).
    """
    typ = str(arg.get("type", ""))
    if typ.startswith("tuple"):
        components = arg.get("components") or []
        inner = ",".join(_canonical_arg_type(c) for c in components
                         if isinstance(c, dict))
        return "(" + inner + ")" + typ[len("tuple"):]
    return typ


def selectors_from_abi(abi: list[dict]) -> set[str]:
    out: set[str] = set()
    for item in abi:
        if not isinstance(item, dict) or item.get("type") != "function":
            continue
        name = item.get("name")
        if not name:
            continue
        inputs = item.get("inputs") or []
        if not all(isinstance(arg, dict) for arg in inputs):
            continue
        types = [_canonical_arg_type(arg) for arg in inputs]
        out.add(selector_from_signature(f"{name}({','.join(types)})"))
    return out


def selectors_in_bytecode(code: bytes) -> set[str]:
    """``PUSH4`` immediates in a runtime blob, as a selector heuristic."""
    out: set[str] = set()
    data = bytes(code)
    for i, op in enumerate(data[:-4]):
        if op == 0x63:  # PUSH4
            out.add(data[i + 1:i + 5].hex())
    return out


def dispatches_by_selector(code: bytes) -> bool:
    """True when the runtime has solc's calldata-selector dispatcher idiom.

    solc reads the 4-byte selector as ``CALLDATALOAD(0) >> 224`` -- the bytes
    ``0x35 0x60 0xe0 0x1c`` (CALLDATALOAD; PUSH1 0xe0; SHR) -- and dispatches on
    it. For more than a handful of functions it builds a sorted binary search,
    so the smallest (and sometimes largest) selector is reached by an ``LT``/
    ``GT`` fall-through and is never a ``PUSH4`` immediate; the ``PUSH4`` scan
    therefore under-counts. A real solc dispatcher always carries this idiom,
    while hand-crafted bytecode usually does not, so a byte-identical match to a
    runtime that has it proves every ABI selector is dispatched. ``PUSH``
    immediates are skipped so a ``0x35`` inside pushed data is not mistaken for
    the opcode.
    """
    data = bytes(code)
    i, n = 0, len(data)
    while i < n:
        op = data[i]
        if 0x60 <= op <= 0x7F:  # PUSH1..PUSH32 -- skip the immediate
            i += 1 + (op - 0x5F)
            continue
        if (op == 0x35 and i + 3 < n and data[i + 1] == 0x60
                and data[i + 2] == 0xE0 and data[i + 3] == 0x1C):
            return True
        i += 1
    return False


def _choose_artifact(artifacts: dict[str, Any], deployed: bytes):
    """The artifact the deployment could be, or the closest one and a named gap.

    A tree compiles many contracts, and only one of them is deployed. Comparing
    the runtime against the *largest* artifact compares it against a different
    contract and reports a byte offset in code the deployment never had
    (measured: a 1,575-byte bank against a 2,846-byte token). When nothing
    binds, the closest candidate by size is the honest one to show, and the
    caller is told which contract it was.
    """
    best = None
    best_gap = None
    for artifact in artifacts.values():
        raw = artifact.runtime_bytecode or artifact.bytecode
        text = raw[2:] if str(raw).startswith(("0x", "0X")) else str(raw)
        try:
            code = bytes.fromhex(text)
        except ValueError:
            continue
        if bind_runtime(code, deployed).bound:
            return artifact, code
        gap = abs(len(code) - len(deployed))
        if best_gap is None or gap < best_gap:
            best, best_gap = (artifact, code), gap
    return best if best is not None else (None, b"")


_AST_DROP = frozenset({
    "src", "id", "documentation", "scope", "referencedDeclaration",
    "typeIdentifier", "exportedSymbols",
})


def _canonical_ast(node: Any) -> Any:
    """Drop compiler-local ids and source offsets, keep semantic fields."""
    if isinstance(node, dict):
        return {key: _canonical_ast(value) for key, value in sorted(node.items())
                if key not in _AST_DROP}
    if isinstance(node, list):
        return [_canonical_ast(value) for value in node]
    return node


def ast_fingerprint(ast: dict) -> str:
    """A stable semantic digest of a Solidity AST.

    Compiler ids, source offsets and documentation are removed; node types,
    names, operators, literals, visibility and type strings remain. The digest
    is not an equivalence proof for arbitrary compiler versions, so callers
    report it as evidence and never as a bytecode-level guarantee.
    """
    if not ast:
        return ""
    payload = json.dumps(_canonical_ast(ast), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def storage_signature(layout: dict) -> tuple[tuple[str, str, int, str], ...]:
    """Stable ``(label, slot, offset, type)`` rows from a solc storage layout."""
    rows = []
    for item in (layout or {}).get("storage") or []:
        if not isinstance(item, dict):
            continue
        rows.append((str(item.get("label", "")), str(item.get("slot", "")),
                     int(item.get("offset", 0) or 0), str(item.get("type", ""))))
    return tuple(sorted(rows))


def check_equivalence(
    files: dict[str, str],
    deployed_runtime: bytes,
    *,
    compiler: str = "",
    expected_abi: Optional[list[dict]] = None,
    expected_storage_layout: Optional[dict] = None,
    expected_ast: Optional[dict | str] = None,
    runner: Any = None,
    timeout: int = 180,
    optimizer: Optional[bool] = None,
    optimizer_runs: Optional[int] = None,
    via_ir: Optional[bool] = None,
    evm_version: str = "",
    bytecode_hash: str = "",
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
    project_root: str | Path | None = None,
    constructor_args: bytes = b"",
    chain_id: int = 0,
    contract_address: str = "",
) -> EquivalenceReport:
    """Compile, bind and compare the source's selectors with the deployment's.

    A contract with an ``immutable`` bakes the value into its runtime code, so a
    plain recompile cannot match it: the constructor has to run with the same
    arguments. When that is needed and no arguments are supplied the status is
    ``IMMUTABLES_UNRECONCILED``, never a generic byte mismatch -- the operator
    must be able to tell "you did not run the constructor" from "the source is
    different".
    """
    if not files:
        return EquivalenceReport("INCOMPLETE", "no source files")
    if not deployed_runtime:
        return EquivalenceReport("INCOMPLETE", "no deployed runtime was supplied")
    requested = compiler
    if not requested and (expected_storage_layout is not None or expected_ast is not None):
        from ..engines.solidity.base import resolve_tool
        if resolve_tool("solc") is not None:
            requested = "solc"
    outcome = compile_sources(
        files, compiler=requested, timeout=timeout, runner=runner,
        optimizer=optimizer, optimizer_runs=optimizer_runs, via_ir=via_ir,
        evm_version=evm_version, bytecode_hash=bytecode_hash,
        include_paths=include_paths,
        remappings=remappings, project_root=project_root)
    if not outcome.ok:
        status = "NO_COMPILER" if outcome.status == "NO_COMPILER" else "INCOMPLETE"
        return EquivalenceReport(status, outcome.reason, compiler=outcome.tool)
    artifact, code = _choose_artifact(outcome.artifacts, deployed_runtime)
    if artifact is None:
        return EquivalenceReport("INCOMPLETE", "the compiler produced no usable artifact",
                                 compiler=outcome.tool)
    binding = bind_runtime(code, deployed_runtime)
    immutables: dict[str, list[str]] = {}
    if not binding.bound:
        from .immutables import declared_immutables, runtime_after_constructor

        immutables = declared_immutables(files)
        if immutables:
            created = ""
            if artifact.bytecode:
                creation = bytes.fromhex(
                    artifact.bytecode[2:] if artifact.bytecode.startswith("0x")
                    else artifact.bytecode)
                # The constructor is run even with no arguments: a no-argument
                # constructor can still bake an immutable from block.chainid or
                # address(this), so the run must supply the deployed context or
                # the value reproduces as zero and the binding is lost.
                env = {"chainid": int(chain_id)} if chain_id else None
                try:
                    address_int = int(contract_address, 16) if contract_address else 0xBEEF
                except ValueError:
                    address_int = 0xBEEF
                runtime, reason = runtime_after_constructor(
                    creation, constructor_args, env=env, address=address_int)
                if runtime:
                    binding = bind_runtime(runtime, deployed_runtime)
                    created = binding.detail
                else:
                    created = reason
            else:
                created = "the compiler produced no creation bytecode"
            if not binding.bound:
                names = sorted({n for group in immutables.values() for n in group})
                detail = (f"{created or binding.detail}; the source declares "
                          f"immutable {', '.join(names)} and the constructor value "
                          "could not be reproduced"
                )
                return EquivalenceReport(
                    "IMMUTABLES_UNRECONCILED", detail, binding.to_dict(),
                    [], [], [], [], outcome.tool, artifact.contract,
                )
    source_selectors = selectors_from_abi(artifact.abi)
    own_selectors = set(source_selectors)
    if expected_abi is not None:
        source_selectors |= selectors_from_abi(expected_abi)
    deployed_selectors = selectors_in_bytecode(deployed_runtime)
    missing = sorted(source_selectors - deployed_selectors) if deployed_selectors else []
    if missing and binding.bound and dispatches_by_selector(code):
        # A byte-identical match to a runtime that dispatches by selector proves
        # every selector the source itself declares is dispatched: solc reaches
        # the smallest/largest of a sorted dispatcher through an LT/GT
        # fall-through, never a PUSH4, so a PUSH4 miss there is the heuristic,
        # not an absent selector. A selector present only in the deployed ABI
        # (not the source) is still reported, because the source does not
        # compile it.
        missing = [s for s in missing if s not in own_selectors]
    extra = sorted(deployed_selectors - source_selectors) if source_selectors else []
    layout = dict(artifact.storage_layout or {})
    layout_match: Optional[bool] = None
    ast_match: Optional[bool] = None
    fingerprint = ast_fingerprint(artifact.ast or {})
    detail = binding.detail
    if not binding.bound:
        status = "BYTECODE_MISMATCH"
    elif binding.status == "METADATA_ONLY":
        # Two builds that differ only in the CBOR trailer are the same code, but
        # the trailer records the compiler input, so a stripped-tail match is a
        # bytecode binding -- never a proof that this source is that source.
        status = "METADATA_ONLY"
        detail += ("; only the metadata tail differs, which binds the code but "
                   "is not an equivalence proof")
    elif missing:
        status = "SELECTOR_MISMATCH"
        detail += f"; {len(missing)} source selector(s) are not dispatched"
    else:
        status = "EQUIVALENT"
        detail += "; source selectors are dispatched"
        if not deployed_selectors:
            detail += " (no PUSH4 selector was recovered; bytecode-only check)"
    if expected_storage_layout is not None:
        if not layout:
            status = "INCOMPLETE"
            detail += "; the compiler produced no storage layout to compare"
        else:
            layout_match = storage_signature(layout) == storage_signature(
                expected_storage_layout)
            if not layout_match:
                status = "LAYOUT_MISMATCH"
                detail += "; storage layout differs from the expected layout"
    if expected_ast is not None:
        if not fingerprint:
            status = "INCOMPLETE"
            detail += "; the compiler produced no AST to compare"
        else:
            wanted = expected_ast if isinstance(expected_ast, str) else ast_fingerprint(
                expected_ast)
            ast_match = fingerprint == wanted
            if not ast_match:
                status = "AST_MISMATCH"
                detail += "; the AST fingerprint differs from the expected source"
    return EquivalenceReport(
        status, detail, binding.to_dict(), sorted(source_selectors),
        sorted(deployed_selectors), missing, extra, outcome.tool,
        artifact.contract, layout, fingerprint, layout_match, ast_match,
    )
