"""Choose the contract that is actually deployed, from its own dispatch table.

A repository holds many contracts and a deployment is one of them. Picking by
name, by size or by "looks like the entry point" is a guess, and a guess is how
an engagement spends a day on a library. The deployment answers the question
itself: a runtime contract dispatches on a finite set of 4-byte selectors, and
each candidate in the tree declares a finite set of function signatures. The
candidate whose signatures cover the deployed dispatch table *is* the deployed
contract.

The comparison is evidence, not a score with a threshold: ``coverage`` is the
share of dispatched selectors the candidate declares and ``precision`` is the
share of the candidate's selectors that are actually dispatched (a base contract
covers the table too, but a child that adds functions is more precise). A tie is
``AMBIGUOUS`` -- two identical implementations in a tree are a real ambiguity,
never a coin flip.

A proxy dispatches nothing itself, so it is ``NO_DISPATCH`` with the reason and
the implementation address; resolving that address and asking again is the next
step, not a guess. Nothing here executes, sends a transaction, or promotes a
lead: it is a selection, and the pipeline still has to model and certify.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .ingest.equivalence import selector_from_signature, selectors_in_bytecode
from .ingest.solidity import ContractSurface, ingest

MATCH = "MATCH"
AMBIGUOUS = "AMBIGUOUS"
NO_MATCH = "NO_MATCH"
NO_DISPATCH = "NO_DISPATCH"
NO_SOURCE = "NO_SOURCE"
BLOCKED = "BLOCKED"

#: Solidity's aliases for the canonical ABI types. ``deposit(uint)`` hashes as
#: ``deposit(uint256)`` -- the selector the compiler dispatches -- so a
#: signature read from source is canonicalised before it is hashed. Without
#: this, a contract declaring ``uint`` (the common spelling) could never match
#: its own dispatch table.
_ALIASES = {"uint": "uint256", "int": "int256", "byte": "bytes1"}
_ALIAS_RE = re.compile(r"(?<![\w$.])(uint|int|byte)(?![\w$])")


def canonical_signature(signature: str) -> str:
    """A source signature as the ABI hashes it."""
    return _ALIAS_RE.sub(lambda m: _ALIASES[m.group(1)], signature)


#: Visibilities that put a function in the dispatch table. An internal or
#: private function has no selector, so counting one would overstate coverage.
_DISPATCHED = {"public", "external"}


def contract_selectors(surface: ContractSurface) -> tuple[str, ...]:
    """The selectors a contract declares, from its own canonical signatures."""
    out: set[str] = set()
    for fn in surface.functions:
        if fn.is_constructor or fn.declaration_only:
            continue
        if fn.visibility not in _DISPATCHED:
            continue
        if not fn.signature:
            continue
        out.add(selector_from_signature(canonical_signature(fn.signature)))
    return tuple(sorted(out))


_MAPPING_KEY_RE = re.compile(r"mapping\s*\(\s*([^=)]+?)\s*=>")


def getter_selectors(surface: ContractSurface) -> dict[str, str]:
    """The selectors a public state variable's generated getter dispatches.

    ``uint public total`` and ``mapping(address => uint) public balanceOf`` are
    in the dispatch table exactly as a function is, but they are not functions
    in the recovered surface. Ignoring them made the selection miss on nearly
    every real contract -- the table held the getters and no candidate could
    declare them -- so a dispatched selector is explained by a state variable's
    getter when its name and arity are that variable's. A public struct's getter
    returns its members as a tuple and takes no key; a mapping's takes its key;
    an array's takes an index.
    """
    out: dict[str, str] = {}
    for name, typ in surface.state_types:
        typ = typ.strip()
        signature = ""
        if typ.startswith("mapping"):
            key = _MAPPING_KEY_RE.match(typ)
            if key:
                signature = f"{name}({canonical_signature(key.group(1).strip())})"
        elif typ.endswith("]"):
            signature = f"{name}(uint256)"
        elif typ:
            signature = f"{name}()"
        if signature:
            out[selector_from_signature(signature)] = name
    return out


@dataclass
class Candidate:
    contract: str
    path: str
    line: int
    selectors: tuple[str, ...]
    matched: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    extra: tuple[str, ...] = ()
    #: Dispatched selectors explained by a public state variable's getter.
    getters: tuple[str, ...] = ()
    coverage: float = 0.0
    precision: float = 0.0

    @property
    def score(self) -> float:
        return self.coverage + self.precision / 1000.0

    def to_dict(self) -> dict:
        return {
            "contract": self.contract, "path": self.path, "line": self.line,
            "selectors": len(self.selectors), "matched": len(self.matched),
            "missing": list(self.missing), "extra": list(self.extra),
            "getters": list(self.getters),
            "coverage": round(self.coverage, 4),
            "precision": round(self.precision, 4),
        }


@dataclass
class Selection:
    status: str
    chosen: str = ""
    reason: str = ""
    chain: str = ""
    address: str = ""
    deployed: tuple[str, ...] = ()
    candidates: tuple[Candidate, ...] = ()
    source_root: str = ""
    #: Set when the address is a proxy: the implementation whose code should be
    #: read next. A proxy's own dispatch table says nothing about the logic.
    implementation: str = ""

    @property
    def ok(self) -> bool:
        return self.status == MATCH

    def to_dict(self) -> dict:
        return {
            "status": self.status, "chosen": self.chosen, "reason": self.reason,
            "chain": self.chain, "address": self.address,
            "deployed_selectors": list(self.deployed),
            "implementation": self.implementation,
            "candidates": [c.to_dict() for c in self.candidates],
            "source_root": self.source_root,
        }

    def render(self) -> str:
        lines = [f"{self.status}"
                 + (f" {self.chosen}" if self.chosen else "")
                 + (f" ({self.address})" if self.address else ""),
                 f"deployed selectors: {len(self.deployed)}"]
        if self.reason:
            lines.append(f"reason: {self.reason}")
        for cand in self.candidates[:8]:
            lines.append(
                f"  {cand.contract:28} {cand.path}:{cand.line}  "
                f"coverage={cand.coverage:.2f} precision={cand.precision:.2f} "
                f"({len(cand.matched)}/{len(self.deployed)} dispatched)")
            if cand.missing:
                lines.append(f"    missing: {', '.join(cand.missing[:6])}")
        if self.implementation:
            lines.append(f"implementation: {self.implementation}")
        return "\n".join(lines)


def _as_code(runtime_code: str | bytes) -> bytes:
    if isinstance(runtime_code, bytes):
        return runtime_code
    text = (runtime_code or "").strip()
    if text.startswith("0x"):
        text = text[2:]
    try:
        return bytes.fromhex(text)
    except ValueError:
        return b""


def with_inherited(surfaces):
    """Each candidate as the deployed contract dispatches it: bases included.

    A child's own declarations are not its dispatch table -- every inherited
    public function is dispatched too. Scoring a child on its declared functions
    alone under-counts it against its base, which is exactly the wrong answer
    (the base is not deployed). The merge is the synthesiser's own
    ``_resolve_inheritance``, so the selectors scored are the ones the model
    will execute.
    """
    from .ingest.solidity import tree_registry
    from .ingest.synthesize import _resolve_inheritance

    registry = tree_registry(surfaces)
    return tuple(_resolve_inheritance(s, registry) for s in surfaces)


def rank_candidates(
    surfaces: tuple[ContractSurface, ...] | list[ContractSurface],
    deployed: set[str],
) -> tuple[Candidate, ...]:
    """Score every candidate against the deployment's dispatch table."""
    out: list[Candidate] = []
    for surface in surfaces:
        selectors = contract_selectors(surface)
        getters = getter_selectors(surface)
        if not selectors and not getters:
            continue
        declared = set(selectors) | set(getters)
        matched = sorted(deployed & declared)
        cand = Candidate(
            contract=surface.name, path=surface.path, line=surface.line,
            selectors=selectors, matched=tuple(matched),
            getters=tuple(sorted(getters[s] for s in matched
                                 if s in getters and s not in set(selectors))),
            missing=tuple(sorted(deployed - declared)),
            extra=tuple(sorted(declared - deployed)),
            coverage=len(matched) / len(deployed) if deployed else 0.0,
            precision=len(matched) / len(declared) if declared else 0.0,
        )
        out.append(cand)
    out.sort(key=lambda c: (-c.score, c.contract))
    return tuple(out)


def select_contract(
    source: str | Path,
    *,
    runtime_code: str | bytes = "",
    chain: str = "",
    address: str = "",
    surfaces: Optional[tuple[ContractSurface, ...]] = None,
    implementation: str = "",
) -> Selection:
    """Pick the contract whose declared selectors cover the deployment's dispatch."""
    if surfaces is None:
        if not Path(source).exists():
            return Selection(BLOCKED, reason=f"no such source tree: {source}",
                             chain=chain, address=address)
        surfaces = ingest(source).contracts
    surfaces = with_inherited(surfaces)
    root = str(source)
    if not surfaces:
        return Selection(NO_SOURCE, reason="the tree declares no contract",
                         chain=chain, address=address, source_root=root,
                         implementation=implementation)

    code = _as_code(runtime_code)
    if not code:
        return Selection(BLOCKED, chain=chain, address=address,
                         reason="no deployed runtime code: pass --runtime FILE or "
                                "--chain/--address so the dispatch table is real",
                         source_root=root, implementation=implementation)

    deployed = selectors_in_bytecode(code)
    if not deployed:
        return Selection(NO_DISPATCH, chain=chain, address=address,
                         implementation=implementation, source_root=root,
                         reason="the runtime dispatches no selector: a proxy or a "
                                "contract with no public function"
                                + (f"; read the implementation at {implementation}"
                                   if implementation else ""))

    ranked = rank_candidates(surfaces, deployed)
    if not ranked:
        return Selection(NO_MATCH, chain=chain, address=address,
                         deployed=tuple(sorted(deployed)), source_root=root,
                         implementation=implementation,
                         reason="no contract in the tree declares a public function")

    best = ranked[0]
    tied = [c for c in ranked if c.score == best.score]
    if best.coverage < 1.0:
        return Selection(
            NO_MATCH, chain=chain, address=address, deployed=tuple(sorted(deployed)),
            candidates=ranked, source_root=root, implementation=implementation,
            reason=(f"the best candidate {best.contract!r} declares "
                    f"{len(best.matched)}/{len(deployed)} dispatched selectors; "
                    f"missing {', '.join(best.missing[:6])}"))
    if len(tied) > 1:
        return Selection(
            AMBIGUOUS, chain=chain, address=address, deployed=tuple(sorted(deployed)),
            candidates=ranked, source_root=root, implementation=implementation,
            reason=("these contracts cover the same dispatch table equally: "
                    + ", ".join(c.contract for c in tied)))
    return Selection(
        MATCH, chosen=best.contract, chain=chain, address=address,
        deployed=tuple(sorted(deployed)), candidates=ranked, source_root=root,
        implementation=implementation,
        reason=(f"{best.contract!r} covers all {len(deployed)} dispatched "
                f"selectors ({len(best.extra)} undeployed extra"
                + (f"; {len(best.getters)} explained by a public getter: "
                   + ", ".join(best.getters) if best.getters else "") + ")"))


def select_from_deployment(
    source: str | Path,
    address: str,
    *,
    chain: str = "mainnet",
    rpc_url: Optional[str] = None,
    fetch: Optional[Any] = None,
) -> Selection:
    """Read the deployment read-only, then select against its own dispatch table."""
    if fetch is None:
        from .deployment_fetch import fetch_contract

        fetch = fetch_contract
    result = fetch(address, chain=chain, rpc_url=rpc_url)
    if not result.ok or result.contract is None:
        return Selection(BLOCKED, chain=chain, address=address,
                         reason=f"the deployment could not be read: {result.status} "
                                f"{result.reason}".strip())
    contract = result.contract
    code, implementation = contract.code, ""
    if contract.proxy and contract.implementation:
        implementation = contract.implementation
        inner = fetch(contract.implementation, chain=chain, rpc_url=rpc_url)
        if inner.ok and inner.contract is not None:
            code = inner.contract.code
        else:
            return Selection(NO_DISPATCH, chain=chain, address=address,
                             implementation=implementation,
                             reason="the address is a proxy and its implementation "
                                    f"could not be read: {inner.status}")
    return select_contract(source, runtime_code=code, chain=chain,
                           address=address, implementation=implementation)
