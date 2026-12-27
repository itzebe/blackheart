"""Digest a whole source tree into the surfaces an exploit needs.

A digest is an inventory, not a verdict. It records what the tree is written in,
where value moves, which gates stand in front of those moves, and which
chain-specific primitives it contains. It never says the code is vulnerable: a
sink is a *name the code uses*, and proving that value reaches it is the dataflow
pass's job, not this table's.

The chain primitives come from :mod:`blackheart.chains.matrix`, so the digest and
the matrix cannot disagree about what a chain's own bug class is.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..chains.matrix import ChainReport, chains_for, scan_chains
from ..scan.engine import EXCLUDE_DIRS, EXTENSIONS, SKIP_ROLES

#: Value-moving operations, by chain. A sink is a shape, not a proven flow.
SINKS: dict[str, tuple[tuple[str, str], ...]] = {
    "evm": (
        (r"\.(transfer|transferFrom|safeTransfer|safeTransferFrom)\s*\(", "token transfer"),
        (r"\.(approve|increaseAllowance)\s*\(", "allowance grant"),
        (r"\bdelegatecall\b", "delegatecall"),
        (r"\bselfdestruct\b", "selfdestruct"),
        (r"\.(withdraw|redeem|liquidate|borrow|repay|mint|burn)\s*\(", "vault/loan operation"),
    ),
    "solana": (
        (r"\btry_borrow_mut_lamports\s*\(", "lamport mutation"),
        (r"\binvoke_signed\s*\(", "signed CPI"),
        (r"\binvoke\s*\(", "CPI"),
        (r"\bsystem_instruction::transfer\b", "lamport transfer"),
        (r"\btoken::(transfer|mint_to|burn)\b", "token operation"),
    ),
    "ton": (
        (r"\bsend_raw_message\b", "message send"),
        (r"\bSendParameters\b", "message send"),
    ),
    "cosmos": (
        (r"\b(bankKeeper|bank)\.(Send|SendCoins|MintCoins|BurnCoins|InputOutputCoins)\b",
         "bank send"),
        (r"\bSendCoinsFromModuleToAccount\b", "module send"),
    ),
    "aptos": (
        (r"\bmove_from\s*<", "resource take"),
        (r"\bmove_to\s*<", "resource store"),
        (r"\bcoin::(transfer|transfer_from|withdraw|deposit)\b", "coin transfer"),
        (r"\baptos_account::transfer\b", "coin transfer"),
        (r"\btransfer::(transfer|public_transfer|share)\b", "object transfer"),
    ),
    "sui": (
        (r"\btransfer::public_transfer\b", "object transfer"),
        (r"\btransfer::transfer\b", "object transfer"),
        (r"\bcoin::take\b", "coin take"),
        (r"\bbalance::split\b", "balance split"),
    ),
    "stellar": (
        (r"\btoken::(transfer|transfer_from)\b", "token transfer"),
        (r"\brequire_auth\b", "auth gate"),
    ),
}

#: The controls a value path is expected to pass through. Presence is a signal,
#: not proof: a gate that is declared and never reached protects nothing.
GATES: dict[str, tuple[tuple[str, str], ...]] = {
    "evm": (
        (r"\bonlyOwner\b|\bonlyRole\b|\bonlyAdmin\b", "role modifier"),
        (r"\bmsg\.sender\b", "caller check"),
        (r"\bnonReentrant\b", "reentrancy guard"),
        (r"\bwhenNotPaused\b|\bpaused\b", "pause gate"),
        (r"\binitializer\b", "initializer guard"),
    ),
    "solana": (
        (r"\bis_signer\b|\bsigners?\b", "signer check"),
        (r"\bhas_one\b", "owner constraint"),
        (r"\bSigner<'info>", "signer type"),
        (r"\bconstraint\s*=", "account constraint"),
        (r"\bowner\s*==", "owner check"),
    ),
    "ton": (
        (r"\bsender_address\(\)", "sender check"),
        (r"\bthrow_unless\b|\bthrow_if\b", "throw guard"),
    ),
    "cosmos": (
        (r"\bGetSigner\b|\bGetSigners\b", "signer resolution"),
        (r"\bValidateBasic\b", "message validation"),
    ),
    "aptos": (
        (r"&signer\b", "signer parameter"),
        (r"\bassert!\s*\(\s*signer", "signer assertion"),
        (r"\bfriend\b", "module visibility"),
    ),
    "sui": (
        (r"\bctx\.sender\(\)", "sender check"),
        (r"\bassert!\s*\(\s*.*sender", "sender assertion"),
        (r"\bTxContext\b", "tx context"),
    ),
    "stellar": (
        (r"\brequire_auth\b", "auth requirement"),
        (r"\brequire_auth_for_args\b", "auth with args"),
    ),
}

#: A digest of a large tree is a report, not a dump; past this many surfaces the
#: count is kept but the examples stop, and ``truncated`` says so.
MAX_SURFACES = 4000


@dataclass
class Surface:
    chain: str
    kind: str          # "sink" | "gate"
    label: str
    path: str
    line: int
    evidence: str

    def to_dict(self) -> dict:
        return {"chain": self.chain, "kind": self.kind, "label": self.label,
                "path": self.path, "line": self.line, "evidence": self.evidence}


@dataclass
class Digest:
    root: str
    files: int = 0
    unreadable: int = 0
    #: Directories the walk could not enter; a partial walk is not a digest.
    unreadable_dirs: tuple[str, ...] = ()
    by_language: dict[str, int] = field(default_factory=dict)
    surfaces: list[Surface] = field(default_factory=list)
    chain_report: ChainReport | None = None
    truncated: bool = False

    def sinks(self, chain: str = "") -> list[Surface]:
        return [s for s in self.surfaces
                if s.kind == "sink" and (not chain or s.chain == chain)]

    def gates(self, chain: str = "") -> list[Surface]:
        return [s for s in self.surfaces
                if s.kind == "gate" and (not chain or s.chain == chain)]

    @property
    def chains(self) -> list[str]:
        return list(self.chain_report.chains_detected) if self.chain_report else []

    @property
    def verdict(self) -> str:
        return "SURFACES" if self.surfaces else "NO_SURFACES"

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files": self.files,
            "unreadable": self.unreadable,
            "unreadable_dirs": list(self.unreadable_dirs),
            "languages": dict(sorted(self.by_language.items())),
            "chains": self.chains,
            "sinks": len(self.sinks()),
            "gates": len(self.gates()),
            "surfaces": [s.to_dict() for s in self.surfaces],
            "truncated": self.truncated,
            "chain_report": self.chain_report.to_dict() if self.chain_report else {},
            "verdict": self.verdict,
            "note": ("a digest is an inventory; a sink or a gate is a name the "
                     "code uses, not a proven path"),
        }


def _iter_code_files(root: Path, skipped: list[str] | None = None):
    """Code files under ``root``, pruning excluded directories at the walk.

    Pruning matters: a vendored ``node_modules`` or ``target`` tree can hold more
    files than the code it hides, and listing them only to filter them costs
    seconds on every run. ``skipped`` collects the directories the walk could not
    enter, so a tree that was only partly read is reported as such.
    """
    if root.is_file():
        if root.suffix.lower() in EXTENSIONS:
            yield root
        return

    def _onerror(error: OSError) -> None:
        if skipped is not None and getattr(error, "filename", None):
            skipped.append(str(error.filename))

    for directory, dirnames, filenames in os.walk(root, onerror=_onerror):
        dirnames[:] = sorted(
            name for name in dirnames
            if name not in EXCLUDE_DIRS and name.casefold() not in SKIP_ROLES
            and not (Path(directory) / name).is_symlink())
        for name in sorted(filenames):
            path = Path(directory) / name
            if path.suffix.lower() in EXTENSIONS and path.is_file():
                yield path


def digest(root: str | Path) -> Digest:
    """Inventory a source tree: languages, sinks, gates and chain primitives."""
    root = Path(root).expanduser()
    if not root.exists():
        raise FileNotFoundError(str(root))
    skipped: list[str] = []
    report = Digest(root=str(root), chain_report=scan_chains(root),
                    unreadable_dirs=())
    for path in _iter_code_files(root, skipped):
        report.files += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            report.unreadable += 1
            continue
        language = EXTENSIONS[path.suffix.lower()]
        report.by_language[language] = report.by_language.get(language, 0) + 1
        chains = chains_for(path, text)
        if not chains:
            continue
        lines = text.splitlines()
        for chain in chains:
            for kind, table in (("sink", SINKS), ("gate", GATES)):
                for pattern, label in table.get(chain, ()):
                    match = re.search(pattern, text)
                    if match is None:
                        continue
                    if len(report.surfaces) >= MAX_SURFACES:
                        report.truncated = True
                        break
                    number = text.count("\n", 0, match.start()) + 1
                    evidence = lines[number - 1].strip()[:160] if number <= len(lines) else ""
                    report.surfaces.append(Surface(chain, kind, label, str(path),
                                                   number, evidence))
    report.unreadable_dirs = tuple(sorted(set(skipped)))
    return report


def render(report: Digest) -> str:
    languages = ", ".join(f"{name} {count}"
                          for name, count in sorted(report.by_language.items())) or "none"
    lines = [
        f"source digest: {report.root}",
        f"files: {report.files} code files ({report.unreadable} unreadable, "
        f"{len(report.unreadable_dirs)} unreadable directories)  "
        f"languages: {languages}",
        f"chains: {', '.join(report.chains) or 'none detected'}",
        f"sinks: {len(report.sinks())}  gates: {len(report.gates())}"
        + ("  (examples truncated)" if report.truncated else ""),
    ]
    grouped: dict[tuple[str, str, str], list[Surface]] = {}
    for surface in report.surfaces:
        grouped.setdefault((surface.chain, surface.kind, surface.label), []).append(surface)
    for (chain, kind, label), hits in sorted(grouped.items()):
        first = hits[0]
        lines.append(f"  [{chain}] {kind:4} {label:22} x{len(hits):<4} "
                     f"{first.path}:{first.line}")
    if report.chain_report is not None:
        lines.append(f"chain-matrix: {report.chain_report.verdict} "
                     f"({len(report.chain_report.compound_leads)} compound candidate(s))")
    lines.append("An inventory, not a verdict: a sink or a gate is a name the code "
                 "uses, not a proven path.")
    return "\n".join(lines)
