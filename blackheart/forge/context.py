"""The attack context: a compact, high-signal view of a whole tree.

The frontier models reason well because they see the whole relevant context at
once. BLACKHEART cannot call them, so it builds the same context locally: every
entry point, the guard in front of it, the value sink it reaches, the invariants
the model derives, and the lines a change touched. It adds no engine -- the
surfaces come from :mod:`blackheart.ingest`, the invariants from
:mod:`blackheart.ingest.synthesize`, the delta from :mod:`blackheart.delta_audit`.

The artifact is for an operator or a model to read, never a verdict. A sink with
no guard is a lead, not a finding.
"""

from __future__ import annotations

import re

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from ..assurance.certify import CertifyConfig, certify
from ..control import load_source_tree
from ..delta_audit import compute_delta
from ..ingest.protocol import build_protocol
from ..ingest.solidity import ContractSurface, FunctionSurface, scan_source
from ..ingest.synthesize import synthesize

#: A guard is a named modifier or a sender comparison the reader can see. A bare
#: ``msg.sender`` is not a guard, and neither is a comment. The label is what the
#: artifact prints; the pattern is what the body is searched for.
GUARD_PATTERNS: tuple[tuple[str, str], ...] = (
    ("onlyOwner", r"onlyOwner"),
    ("onlyRole", r"onlyRole"),
    ("onlyAdmin", r"onlyAdmin"),
    ("onlyMinter", r"onlyMinter"),
    ("onlyGovernance", r"onlyGovernance"),
    ("onlyOperator", r"onlyOperator"),
    ("_checkOwner", r"_checkOwner"),
    ("_checkRole", r"_checkRole"),
    ("hasRole", r"hasRole"),
    ("msg.sender == owner", r"msg\.sender\s*==\s*owner"),
    ("msg.sender != owner", r"msg\.sender\s*!=\s*owner"),
    ("tx.origin ==", r"tx\.origin\s*=="),
)

#: A sink is where value leaves, a privilege changes, or code runs elsewhere.
SINK_PATTERNS: dict[str, str] = {
    "native-call": r"\.call\s*[\{(]",
    "send": r"\.send\s*\(",
    "transfer": r"\.transfer\s*\(",
    "transferFrom": r"\.transferFrom\s*\(",
    "delegatecall": r"\.delegatecall\s*\(",
    "mint": r"\.mint\s*\(",
    "burn": r"\.burn\s*\(",
    "selfdestruct": r"selfdestruct\s*\(",
    "sstore": r"\bsstore\s*\(",
    "push": r"\.push\s*\(",
}


def _guards(function: FunctionSurface) -> list[str]:
    tokens: list[str] = list(function.modifiers)
    for label, pattern in GUARD_PATTERNS:
        if re.search(pattern, function.body):
            tokens.append(label)
    return list(dict.fromkeys(tokens))


def _sinks(function: FunctionSurface) -> list[dict]:
    found: list[dict] = []
    for kind, pattern in SINK_PATTERNS.items():
        match = re.search(pattern, function.body)
        if match is None:
            continue
        line = function.line + function.body[:match.start()].count("\n")
        found.append({"kind": kind, "line": line})
    return found


@dataclass
class ContractContext:
    """One contract's entry points, guards, sinks, invariants and gaps."""

    name: str
    path: str
    kind: str = "contract"
    entry_points: list[dict] = field(default_factory=list)
    invariants: list[str] = field(default_factory=list)
    modelled_ops: list[str] = field(default_factory=list)
    unmodelled_ops: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    state_vars: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: ``CERTIFIED`` / ``NO_VIOLATION`` / ``INCOMPLETE`` / ``BLOCKED`` when the
    #: caller asked for a certification; empty when the context is a reading only.
    verdict: str = ""
    invariant: str = ""
    witness: list[dict] = field(default_factory=list)

    @property
    def sinks(self) -> list[dict]:
        return [sink for entry in self.entry_points for sink in entry["sinks"]]

    @property
    def unguarded(self) -> list[dict]:
        return [entry for entry in self.entry_points if not entry["guards"]]

    def to_dict(self) -> dict:
        return {
            "name": self.name, "path": self.path, "kind": self.kind,
            "entry_points": list(self.entry_points),
            "invariants": list(self.invariants),
            "modelled_ops": list(self.modelled_ops),
            "unmodelled_ops": list(self.unmodelled_ops),
            "gaps": list(self.gaps),
            "state_vars": list(self.state_vars),
            "notes": list(self.notes),
            "verdict": self.verdict,
            "invariant": self.invariant,
            "witness": list(self.witness),
        }

    def render(self) -> str:
        lines = [f"### {self.name}  ({self.path})"]
        if not self.entry_points:
            lines.append("  no externally callable entry point")
        for entry in self.entry_points:
            guards = ", ".join(entry["guards"]) or "none"
            sinks = ", ".join(f"{s['kind']}:{s['line']}" for s in entry["sinks"]) or "none"
            lines.append(
                f"- `{entry['signature']}` {entry['mutability'] or 'nonpayable'}"
                f" — guards: {guards}; sinks: {sinks}")
        if self.invariants:
            lines.append("  invariants: " + ", ".join(self.invariants))
        model = f"  model: {len(self.modelled_ops)}/{len(self.modelled_ops) + len(self.unmodelled_ops)} operations"
        if self.unmodelled_ops:
            model += " (unmodelled: " + ", ".join(self.unmodelled_ops[:6]) + ")"
        lines.append(model)
        if self.gaps:
            lines.append(f"  gaps: {len(self.gaps)} unmodelled statement(s)")
        if self.verdict:
            detail = (f" — {self.invariant} ({len(self.witness)} step(s))"
                      if self.invariant else "")
            lines.append(f"  verdict: {self.verdict}{detail}")
        return "\n".join(lines)


@dataclass
class AttackContext:
    """The whole tree, packed for a reader or a model."""

    source: str
    contracts: list[ContractContext] = field(default_factory=list)
    #: Invariants derived from a protocol composition, which a single-contract
    #: model cannot see (a token link is a composition, not a local invariant).
    protocol_invariants: list[str] = field(default_factory=list)
    #: The composed target's verdict, when ``certify`` was requested.
    protocol_verdict: str = ""
    protocol_invariant: str = ""
    protocol_witness: list[dict] = field(default_factory=list)
    changed_files: list[str] = field(default_factory=list)
    changed_functions: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def entry_points(self) -> list[dict]:
        return [entry for contract in self.contracts for entry in contract.entry_points]

    @property
    def value_sinks(self) -> list[dict]:
        return [sink for contract in self.contracts for sink in contract.sinks]

    @property
    def unguarded(self) -> list[dict]:
        return [entry for contract in self.contracts for entry in contract.unguarded]

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "contracts": [contract.to_dict() for contract in self.contracts],
            "protocol_invariants": list(self.protocol_invariants),
            "protocol_verdict": self.protocol_verdict,
            "protocol_invariant": self.protocol_invariant,
            "protocol_witness": list(self.protocol_witness),
            "changed_files": list(self.changed_files),
            "changed_functions": list(self.changed_functions),
            "notes": list(self.notes),
            "counts": {
                "contracts": len(self.contracts),
                "entry_points": len(self.entry_points),
                "value_sinks": len(self.value_sinks),
                "unguarded_entry_points": len(self.unguarded),
            },
        }

    def render(self) -> str:
        lines = [f"# Attack context — {self.source}", ""]
        lines.extend(f"- {note}" for note in self.notes)
        if self.changed_files:
            lines.append("")
            lines.append("## Changed surface")
            for path in self.changed_files:
                lines.append(f"- `{path}`")
            if self.changed_functions:
                lines.append("  functions: " + ", ".join(self.changed_functions))
        if self.protocol_invariants:
            lines.append("")
            lines.append("## Protocol invariants")
            lines.extend(f"- {invariant}" for invariant in self.protocol_invariants)
            if self.protocol_verdict:
                detail = (f" — {self.protocol_invariant} "
                          f"({len(self.protocol_witness)} step(s))"
                          if self.protocol_invariant else "")
                lines.append(f"- verdict: {self.protocol_verdict}{detail}")
        lines.append("")
        lines.append("## Contracts")
        for contract in self.contracts:
            lines.append(contract.render())
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"


def build_context(
    source: str | Path,
    *,
    contract: str = "",
    changed: Iterable[str] = (),
    since: str = "",
    include_tests: bool = False,
    protocol: bool = False,
    certify: bool = False,
    depth: int = 3,
    max_sequences: int = 200_000,
) -> AttackContext:
    """Build the attack context of a Solidity tree.

    ``contract`` narrows the artifact to one contract. ``since`` derives the
    changed surface from a git ref; ``changed`` names paths directly (used when
    the caller already knows what moved). A tree that yields no surface is
    returned empty with the reason, never guessed at.

    ``certify`` runs the bounded-exhaustive certifier on each contract and on the
    composed protocol, so the artifact carries a verdict and a witness instead of
    only a reading. A bounded negative is still a bound, not safety; the verdict
    says ``INCOMPLETE`` when the search was truncated or the model is incomplete.
    """
    root = Path(source)
    files = load_source_tree(root, include_tests=include_tests)
    surfaces: list[ContractSurface] = []
    scan_notes: list[str] = []
    for relative, text in files.items():
        try:
            surfaces.extend(scan_source(text, relative))
        except Exception as exc:  # a file the lexer cannot read is a gap
            scan_notes.append(
                f"scan failed on {relative}: {type(exc).__name__}: {exc}")
    registry = {surface.name: surface for surface in surfaces}
    if contract:
        surfaces = [surface for surface in surfaces if surface.name == contract]
    contexts: list[ContractContext] = []
    for surface in sorted(surfaces, key=lambda item: (item.name, item.path)):
        contexts.append(_contract_context(
            surface, registry, certify=certify, depth=depth,
            max_sequences=max_sequences))
    changed_files: list[str] = list(changed)
    changed_functions: list[str] = []
    notes: list[str] = list(scan_notes)
    protocol_invariants: list[str] = []
    protocol_verdict = ""
    protocol_invariant = ""
    protocol_witness: list[dict] = []
    if protocol and registry:
        try:
            composed, _ = build_protocol(
                registry, infer_links=True,
                roots=(contract,) if contract else ())
            protocol_invariants = [spec.inv_id for spec in composed.invariants()]
            notes.append(
                f"protocol composition: {len(protocol_invariants)} invariant(s)")
            if certify:
                (protocol_verdict, protocol_invariant, protocol_witness,
                 cert_note) = _certify_target(composed, depth, max_sequences)
                if cert_note:
                    notes.append(cert_note)
        except Exception as exc:
            notes.append(
                f"protocol composition failed: {type(exc).__name__}: {exc}")
    if since:
        delta = compute_delta(str(root), since)
        changed_files = list(delta.files)
        changed_functions = list(delta.functions)
        notes.append(delta.detail)
    elif changed_files:
        notes.append(f"{len(changed_files)} changed path(s) supplied by the caller")
    if not contexts:
        notes.append("no Solidity contract surface was recovered from this tree")
    else:
        notes.append(
            f"{len(contexts)} contract(s), "
            f"{sum(len(c.entry_points) for c in contexts)} entry point(s), "
            f"{sum(len(c.sinks) for c in contexts)} value sink(s)")
    if certify:
        notes.append(
            f"certification: bounded to depth {depth} and {max_sequences} "
            "sequences; a bounded negative is not safety")
    return AttackContext(
        source=str(root), contracts=contexts,
        protocol_invariants=protocol_invariants,
        protocol_verdict=protocol_verdict,
        protocol_invariant=protocol_invariant,
        protocol_witness=protocol_witness,
        changed_files=changed_files, changed_functions=changed_functions,
        notes=notes)


def _contract_context(
    surface: ContractSurface, registry: dict[str, ContractSurface],
    *, certify: bool = False, depth: int = 3,
    max_sequences: int = 200_000,
) -> ContractContext:
    entry_points: list[dict] = []
    for function in surface.functions:
        if not function.externally_callable or function.declaration_only:
            continue
        entry_points.append({
            "name": function.name,
            "signature": function.signature,
            "visibility": function.visibility,
            "mutability": function.mutability,
            "line": function.line,
            "guards": _guards(function),
            "sinks": _sinks(function),
        })
    invariants: list[str] = []
    modelled: list[str] = []
    unmodelled: list[str] = []
    gaps: list[str] = []
    notes: list[str] = []
    verdict = ""
    invariant = ""
    witness: list[dict] = []
    try:
        target, report = synthesize(surface, registry=registry)
        invariants = [spec.inv_id for spec in target.invariants()]
        modelled = list(report.modelled_ops)
        unmodelled = list(report.unmodelled_ops)
        gaps = list(report.unmodelled_statements)
        if certify:
            verdict, invariant, witness, cert_note = _certify_target(
                target, depth, max_sequences)
            if cert_note:
                notes.append(cert_note)
    except Exception as exc:  # a contract that will not model is a named gap
        notes.append(f"model not derivable: {type(exc).__name__}: {exc}")
    return ContractContext(
        name=surface.name, path=surface.path, kind=surface.kind,
        entry_points=entry_points, invariants=invariants,
        modelled_ops=modelled, unmodelled_ops=unmodelled, gaps=gaps,
        state_vars=list(surface.state_vars), notes=notes,
        verdict=verdict, invariant=invariant, witness=witness)


def _certify_target(
    target: object, depth: int, max_sequences: int,
) -> tuple[str, str, list[dict], str]:
    """Certify one target, and say exactly what the verdict rests on.

    ``CERTIFIED`` carries the invariant and the witness. ``NO_VIOLATION`` is
    claimed only when the search was exhaustive over a complete model; a
    truncated search or an incomplete model is ``INCOMPLETE``, never clean.
    """
    try:
        declared = list(target.invariants())  # type: ignore[attr-defined]
    except Exception:
        declared = []
    if not declared:
        return ("INCOMPLETE", "", [],
                "the model derives no invariant; nothing was certified")
    try:
        certificate = certify(target, CertifyConfig(
            max_depth=depth, max_sequences=max_sequences,
            price_findings=False))
    except Exception as exc:
        return ("BLOCKED", "", [],
                f"certification failed: {type(exc).__name__}: {exc}")
    if certificate.violations:
        first = certificate.violations[0]
        return ("CERTIFIED", str(first.get("invariant_id", "")),
                list(first.get("minimal_sequence") or []), "")
    complete = bool((certificate.model_coverage or {}).get("complete", True))
    if not complete or not certificate.exhaustive:
        return ("INCOMPLETE", "", [],
                "the certification bound was truncated or the model is "
                "incomplete; this is not a clean result")
    return ("NO_VIOLATION", "", [], "")
