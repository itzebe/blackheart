"""Derive 4-byte selector clashes from real function signatures.

A selector clash is one 4-byte selector produced by two *different* canonical
signatures. When a proxy's own function and an implementation function share a
selector, the proxy dispatches what the implementation would have received to
its own handler, so the implementation function is shadowed -- and if the proxy's
handler is the weaker of the two, the proxy's privilege becomes reachable.

The selector is computed, never assumed: ``keccak256(canonical_signature)[:4]``.
A function whose canonical signature the reader cannot spell is counted as
skipped, because a selector that was not computed is not a selector that was
checked.
"""

from __future__ import annotations

import re

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from ..deployed import keccak256


def selector(canonical_signature: str) -> int:
    """The 4-byte selector of an ABI-canonical signature (``f(uint256,address)``)."""
    return int.from_bytes(keccak256(canonical_signature.encode("utf-8"))[:4], "big")


def selector_hex(canonical_signature: str) -> str:
    return f"0x{selector(canonical_signature):08x}"


@dataclass(frozen=True)
class SelectorClash:
    selector: int
    first: str
    second: str
    contracts: tuple[str, ...] = ()

    @property
    def hex(self) -> str:
        return f"0x{self.selector:08x}"

    def render(self) -> str:
        where = f" [{', '.join(self.contracts)}]" if self.contracts else ""
        return (f"selector clash {self.hex}: {self.first} <-> {self.second}{where}"
                f" -- one selector, two signatures; whichever contract dispatches"
                f" first shadows the other")


@dataclass
class SelectorClashReport:
    root: str
    clashes: list[SelectorClash] = field(default_factory=list)
    #: Functions whose canonical signature could not be spelled, so no selector
    #: was computed for them. A non-zero count means the sweep was partial.
    skipped: list[str] = field(default_factory=list)
    functions_read: int = 0

    @property
    def complete(self) -> bool:
        return not self.skipped

    def render(self) -> str:
        lines = [f"selector clash sweep: {self.root}",
                 f"  functions read: {self.functions_read}",
                 f"  clashes: {len(self.clashes)}"]
        if self.skipped:
            lines.append(f"  NOT CHECKED (no canonical signature): {len(self.skipped)}")
            for item in self.skipped[:10]:
                lines.append(f"    {item}")
        for clash in self.clashes:
            lines.append("  " + clash.render())
        if not self.clashes:
            lines.append("  no clash in the signatures that were read")
        return "\n".join(lines)


def find_clashes(entries: Iterable[tuple[str, str]]) -> list[SelectorClash]:
    """Clashes among ``(canonical_signature, contract)`` pairs.

    Two entries with the same signature are the same function seen twice (an
    interface beside its implementation) and are not a clash: only a selector
    that maps to two *different* signatures is one.
    """
    by_selector: dict[int, tuple[str, set[str]]] = {}
    clashes: list[SelectorClash] = []
    for signature, contract in entries:
        sig = signature.strip()
        if not sig:
            continue
        sel = selector(sig)
        existing = by_selector.get(sel)
        if existing is None:
            by_selector[sel] = (sig, {contract})
            continue
        first, contracts = existing
        contracts.add(contract)
        if sig == first:
            continue
        clashes.append(SelectorClash(sel, first, sig, tuple(sorted(contracts))))
    return clashes


_TYPE_DECL = re.compile(
    r"\b(?:contract|interface|library)\s+([A-Za-z_$][\w$]*)", re.MULTILINE)


def _declaration_dirs(root: Path) -> list[Path]:
    """The directories a declaration may live in: the tree, plus what it imports.

    A type imported from ``lib/`` or ``node_modules/`` is a *declaration*, never
    a composed target, so its name has to be readable or every function it types
    stays unchecked. The remappings are read from the tree and its ancestors,
    because a project is often scanned at ``contracts/`` while ``remappings.txt``
    sits one level up (Across).
    """
    from ..ingest.import_resolve import read_remappings

    dirs: list[Path] = [root]
    for base in [root, *root.parents][:4]:
        for _prefix, target in read_remappings(base):
            path = (base / target).resolve()
            if path.is_dir():
                dirs.append(path)
        for name in ("lib", "node_modules"):
            path = base / name
            if path.is_dir():
                dirs.append(path)
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in dirs:
        if path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def _type_name_index(root: Path) -> frozenset[str]:
    """Every contract/interface/library name the tree and its imports declare."""
    names: set[str] = set()
    for base in _declaration_dirs(root):
        for path in base.rglob("*.sol"):
            try:
                names.update(_TYPE_DECL.findall(
                    path.read_text(encoding="utf-8", errors="replace")))
            except OSError:
                continue
    return frozenset(names)


def scan_tree(root: str | Path) -> SelectorClashReport:
    """Compute every function's selector in a Solidity tree and report clashes."""
    from .guard_asymmetry import iter_solidity_files
    from .solidity import canonicalise_signatures, scan_source

    base = Path(root)
    report = SelectorClashReport(root=str(base))
    surfaces: list = []
    rels: dict[int, str] = {}
    for path in iter_solidity_files(base):
        rel = str(path.relative_to(base)) if base.is_dir() else path.name
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            report.skipped.append(f"{rel}: unreadable")
            continue
        for contract in scan_source(text, rel):
            surfaces.append(contract)
            rels[id(contract)] = rel
    # Canonicalise over the union, not per file: a struct or contract type
    # declared in another file (or in a vendored dependency) resolves here.
    contracts = _type_name_index(base) if base.is_dir() else frozenset()
    surfaces = list(canonicalise_signatures(surfaces, contracts=contracts))

    entries: list[tuple[str, str]] = []
    for contract in surfaces:
        if contract.kind != "contract":
            continue
        rel = rels.get(id(contract), getattr(contract, "source_path", "?"))
        for fn in contract.functions:
            # A constructor, receive and fallback have no selector at all, so
            # they are not an unchecked function -- counting them would make
            # every tree with a constructor read as an incomplete sweep.
            if fn.is_constructor or fn.name in ("receive", "fallback"):
                continue
            canonical = (fn.canonical_signature or "").strip()
            if not canonical:
                report.skipped.append(f"{rel}:{fn.line} {contract.name}.{fn.signature}")
                continue
            entries.append((canonical, contract.name))
    report.functions_read = len(entries)
    report.clashes = find_clashes(entries)
    return report
