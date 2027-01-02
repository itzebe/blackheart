"""Answer "what is wrong in this code that nobody has named yet".

Three things are needed and none of them is a catalogue:

1. **A property space.** A class is a state relation the author relied on,
   violated by a reachable sequence, so :mod:`blackheart.relations` generates
   the relations from the target's own algebra.
2. **An oracle.** Behaviour cannot be its own judge -- a defect masks the
   relation that would catch it -- so the reference is resolved *outside* the
   target, automatically: the guarded twin in the tree, another contract in the
   tree that implements the same operations, or a registered model in the corpus
   that implements them. Whatever is missing is **provisioned**: peers are
   derived on demand, and a proven patch is rendered into a control.
3. **A verdict that names its own blindness.** A violated relation the target's
   own invariants already express is ``NAMED``; one no model expresses but an
   independent implementation holds is ``UNNAMED`` -- the question answered; one
   with no oracle is ``UNVERIFIED``; a tree from which no model can be derived is
   ``BLIND``.

This module adds no search engine and no model. It composes
``derive_model_target``, ``relations``, ``model_coverage`` and ``patch``, and it
writes leads, never findings.
"""

from __future__ import annotations

import hashlib
import re

from dataclasses import dataclass, field
from typing import Any, Optional

from .discover import (
    Relation,
    _flatten,
    discover,
    generate_relations,
)

#: A peer must expose a large share of the target's operations to be a reference
#: for it. Below this the interfaces are different things that both move value.
PEER_OVERLAP = 0.6

#: Verdicts, strongest first.
VERDICTS = ("DECLARED", "NAMED", "UNNAMED", "UNVERIFIED", "BLIND")


@dataclass
class Reference:
    """One independent implementation used as the oracle for a relation set."""

    name: str
    origin: str                      # "control" | "peer:tree" | "peer:corpus"
    overlap: float = 0.0
    #: rel_id -> "HOLDS" / "CANDIDATE" / "MISSING" (the peer does not carry it).
    status: dict[str, str] = field(default_factory=dict)
    states: int = 0

    def to_dict(self) -> dict:
        return {"name": self.name, "origin": self.origin,
                "overlap": round(self.overlap, 3), "states": self.states,
                "holds": sorted(r for r, s in self.status.items() if s == "HOLDS")}


@dataclass
class UnnamedVerdict:
    relation: Relation
    status: str                 # one of VERDICTS
    sequence: tuple[tuple[str, str], ...] = ()
    #: The witness with its parameters, replayed on the real source by ``--execute``.
    steps: tuple[dict, ...] = ()
    before: dict = field(default_factory=dict)
    after: dict = field(default_factory=dict)
    declared_covered: bool = False
    oracle: str = ""            # the reference that holds it, or ""
    category: str = ""          # the modelled objective the kind maps to
    detail: str = ""
    #: ``--execute``: the real-source rung. BOUND means the target broke the
    #: relation and the guarded twin rejected the same sequence.
    execution: str = ""
    execution_detail: str = ""

    def to_dict(self) -> dict:
        return {"relation": self.relation.to_dict(), "status": self.status,
                "sequence": [list(s) for s in self.sequence],
                "steps": [dict(s) for s in self.steps],
                "before": self.before, "after": self.after,
                "declared_covered": self.declared_covered,
                "oracle": self.oracle, "category": self.category,
                "detail": self.detail, "execution": self.execution,
                "execution_detail": self.execution_detail}


@dataclass
class UnnamedReport:
    target: str
    language: str = ""
    verdicts: list[UnnamedVerdict] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    provisioned: list[str] = field(default_factory=list)
    model_complete: bool = True
    gaps: list[str] = field(default_factory=list)
    states: int = 0
    truncated: bool = False
    generated: int = 0
    claims: list[dict] = field(default_factory=list)
    note: str = ""

    def by_status(self, status: str) -> list[UnnamedVerdict]:
        return [v for v in self.verdicts if v.status == status]

    @property
    def declared(self) -> list[UnnamedVerdict]:
        """Relations the author's own prose required, and the code breaks."""
        return self.by_status("DECLARED")

    @property
    def unnamed(self) -> list[UnnamedVerdict]:
        return self.by_status("UNNAMED")

    @property
    def unverified(self) -> list[UnnamedVerdict]:
        return self.by_status("UNVERIFIED")

    @property
    def bounded(self) -> list[UnnamedVerdict]:
        """Relations the real source broke and the guarded twin rejected."""
        return [v for v in self.verdicts if v.execution == "BOUND"]

    @property
    def verdict(self) -> str:
        """One word for the whole run, and it is never "clean"."""
        if self.declared:
            return "DECLARED_BROKEN"
        if self.by_status("UNNAMED"):
            return "UNNAMED_RELATION_BROKEN"
        if self.by_status("NAMED"):
            return "NAMED_CLASS"
        if self.unverified:
            return "UNVERIFIED_LEAD"
        if not self.generated:
            return "BLIND"
        if not self.model_complete or self.truncated:
            return "INCOMPLETE"
        return "NO_RELATION_BROKEN"

    def to_dict(self) -> dict:
        return {"target": self.target, "language": self.language,
                "verdict": self.verdict,
                "model_complete": self.model_complete, "gaps": list(self.gaps),
                "states": self.states, "truncated": self.truncated,
                "generated": self.generated,
                "provisioned": list(self.provisioned),
                "references": [r.to_dict() for r in self.references],
                "verdicts": [v.to_dict() for v in self.verdicts],
                "claims": list(self.claims),
                "declared": [v.relation.rel_id for v in self.declared],
                "unnamed": [v.relation.rel_id for v in self.unnamed],
                "unverified": [v.relation.rel_id for v in self.unverified],
                "bounded": [v.relation.rel_id for v in self.bounded],
                "executions": {v.relation.rel_id: v.execution
                               for v in self.verdicts if v.execution},
                "note": self.note}


# --------------------------------------------------------------------------- #
# Reference resolution (the part that has to be provisioned)
# --------------------------------------------------------------------------- #

def _op_names(target: Any) -> set[str]:
    """Unqualified operation names, so a composed target matches its members.

    A composed model names an operation ``Vault.deposit``; the contract that
    implements it names it ``deposit``. Matching on the qualified name would
    make every composition peerless, which is the opposite of the truth.
    """
    try:
        names = {op.name for op in target.ops()}
    except Exception:
        return set()
    return {name.rsplit(".", 1)[-1] for name in names}


def _overlap(a: set[str], b: set[str]) -> float:
    """How much of the target a candidate implements.

    Dividing by ``min`` instead of ``len(a)`` let a two-function model score 1.00
    against a ten-function vault and be used as its oracle. A reference has to
    implement the target's interface, so the target is the denominator, and a
    handful of shared names is not an interface.
    """
    if not a or not b or len(a & b) < 3:
        return 0.0
    return len(a & b) / len(a)


def _corpus_peers(names: set[str], limit: int = 3) -> list[tuple[str, float]]:
    """Registered models that implement the same operations as this target.

    The corpus is the standards library: 201 executable models, each an
    implementation of some interface. A model that exposes most of the target's
    operations is a reference for it, and it is one the operator never had to
    supply.
    """
    from ..invariants.registry import TARGET_SPECS, make_target

    scored: list[tuple[str, float]] = []
    for spec in TARGET_SPECS:
        try:
            candidate = _op_names(make_target(spec.name))
        except Exception:
            continue
        score = _overlap(names, candidate)
        if score >= PEER_OVERLAP:
            scored.append((spec.name, score))
    scored.sort(key=lambda pair: (-pair[1], pair[0]))
    return scored[:limit]


def _tree_peers(path: str, names: set[str], limit: int = 3,
                skip: str = "") -> list[tuple[str, float]]:
    """Other contracts in the same tree that implement the same operations."""
    from ..ingest.source_model import derive_model_target
    from ..ingest.solidity import tree_registry

    try:
        registry = tree_registry(path)
    except Exception:
        return []
    scored: list[tuple[str, float]] = []
    for contract in registry.values():
        if skip and contract.name == skip:
            continue
        functions = {fn.name for fn in contract.functions if fn.visibility in
                     ("public", "external")}
        score = _overlap(names, functions)
        if score < PEER_OVERLAP:
            continue
        try:
            peer = derive_model_target(path, contract=contract.name).target
        except Exception:
            continue
        if not _op_names(peer):
            continue
        scored.append((contract.name, score))
    scored.sort(key=lambda pair: (-pair[1], pair[0]))
    return scored[:limit]


def _reference_from(name: str, origin: str, target: Any, relations: list[Relation],
                    *, depth: int, budget: int, overlap: float = 1.0) -> Optional[Reference]:
    try:
        found = discover(target, max_depth=depth, max_states=budget, relations=relations)
    except Exception:
        return None
    reference = Reference(name=name, origin=origin, overlap=overlap,
                          states=found.states_explored)
    # A reference only speaks about a relation over fields it actually carries.
    # A field the peer does not have reads as zero, so "holds" there would let
    # any peer validate anything; the absence is recorded as MISSING and is
    # never used as an oracle.
    try:
        present = set(_flatten(target.snapshot(target.reset())))
    except Exception:
        present = set()
    for verdict in found.verdicts:
        carried = verdict.relation.kind == "liveness" or all(
            field in present for field in verdict.relation.fields)
        reference.status[verdict.relation.rel_id] = verdict.status if carried else "MISSING"
    return reference


# --------------------------------------------------------------------------- #
# The investigation
# --------------------------------------------------------------------------- #

def investigate(*, path: str = "", contract: str = "", target: Any = None,
                name: str = "", control: Any = None,
                depth: int = 3, budget: int = 20_000,
                peers: int = 3, provision: bool = True,
                cap: int = 24) -> UnnamedReport:
    """Derive the model, generate its relations, resolve an oracle, classify.

    ``provision`` is the "auto create what is missing" step: when no guarded twin
    is supplied, the tree's other implementations are derived, then the corpus is
    searched for an implementation of the same interface. Nothing is guessed: a
    peer whose operation set does not overlap the target's is not a reference.
    """
    report = UnnamedReport(target=name or contract or path or "target")
    if target is None:
        from ..ingest.source_model import derive_model_target

        try:
            derived = derive_model_target(path, contract=contract)
        except Exception as exc:
            report.model_complete = False
            report.gaps = [str(exc)]
            report.note = ("no model could be derived, so no relation could be "
                           "generated: this is BLIND, not clean")
            return report
        target = derived.target
        report.target = derived.name or report.target
        report.language = derived.language
    if not report.target or report.target == "target":
        report.target = getattr(target, "name", "target")

    relations, note = generate_relations(target, cap=cap)
    if path:
        from .intent import declared_relations, extract_intent

        claims = extract_intent(path)
        report.claims = [claim.to_dict() for claim in claims]
        try:
            present = set(_flatten(target.snapshot(target.reset())))
        except Exception:
            present = set()
        declared = declared_relations(claims, present, relations)
        if declared:
            known = {relation.rel_id for relation in relations}
            relations = relations + [r for r in declared if r.rel_id not in known]
            report.provisioned.append(
                f"mapped {len(declared)} NatSpec claim(s) to a relation family")
    report.generated = len(relations)
    report.note = note
    if not relations:
        report.note = (note + "; " if note else "") + \
            "no relation could be generated from this target's behaviour"
        report.model_complete = False
        report.gaps = ["no relation generatable"]
        return report

    ledger = getattr(target, "coverage", None)
    if ledger is not None and getattr(ledger, "complete", None) is False:
        report.model_complete = False
        try:
            report.gaps = [f"{item.contract}:{item.name} ({item.kind.value})"
                           for item in ledger.unmodelled][:20]
        except Exception:
            report.gaps = ["the model coverage ledger reports gaps"]

    found = discover(target, max_depth=depth, max_states=budget, relations=relations)
    report.states = found.states_explored
    report.truncated = found.truncated

    references: list[Reference] = []
    if control is not None:
        reference = _reference_from("control", "control", control, relations,
                                    depth=depth, budget=budget)
        if reference is not None:
            references.append(reference)
    if provision:
        names = _op_names(target)
        for peer_name, score in (_tree_peers(path, names, limit=peers, skip=contract)
                                 if path else []):
            try:
                from ..ingest.source_model import derive_model_target
                peer_target = derive_model_target(path, contract=peer_name).target
            except Exception:
                continue
            reference = _reference_from(peer_name, "peer:tree", peer_target, relations,
                                        depth=depth, budget=budget, overlap=score)
            if reference is not None:
                references.append(reference)
                report.provisioned.append(f"derived tree peer {peer_name} "
                                          f"(overlap {score:.2f})")
        if not any(r.origin.startswith("peer") or r.origin == "control"
                   for r in references):
            from ..invariants.registry import make_target

            for peer_name, score in _corpus_peers(names, limit=peers):
                try:
                    peer_target = make_target(peer_name)
                except Exception:
                    continue
                reference = _reference_from(peer_name, "peer:corpus", peer_target,
                                            relations, depth=depth, budget=budget,
                                            overlap=score)
                if reference is not None:
                    references.append(reference)
                    report.provisioned.append(f"matched corpus peer {peer_name} "
                                              f"(overlap {score:.2f})")
    report.references = references

    for verdict in found.verdicts:
        if verdict.status != "CANDIDATE":
            continue
        oracle = ""
        for reference in references:
            if reference.status.get(verdict.relation.rel_id) == "HOLDS":
                oracle = f"{reference.origin}:{reference.name}"
                break
        if verdict.relation.rel_id.startswith("declared:"):
            status = "DECLARED"
            detail = ("the author's own NatSpec states this relation in prose, and "
                      "the code breaks it: no catalogue is involved")
            report.verdicts.append(UnnamedVerdict(
                relation=verdict.relation, status=status, sequence=verdict.sequence,
                steps=verdict.steps,
                before=verdict.before, after=verdict.after,
                declared_covered=verdict.declared_covered,
                category=verdict.relation.to_dict().get("catalogue", ""),
                detail=detail))
            continue
        if verdict.declared_covered:
            status = "NAMED"
            detail = "the target's own invariant set already fails on this state"
        elif getattr(verdict.relation, "structural", False):
            # A structural family carries its own oracle: the property is read
            # from the code's own accounting shape (a ledger some operation
            # credits, beside the cash that funds it), not from observed
            # behaviour, so no twin, peer or incident is required to state it.
            status = "UNNAMED"
            detail = ("no declared invariant expresses this relation; it is "
                      "derived from the code's own accounting shape, and the "
                      "search broke it")
        elif oracle:
            status = "UNNAMED"
            detail = ("no declared invariant expresses this relation, and an "
                      f"independent implementation ({oracle}) holds it")
        else:
            status = "UNVERIFIED"
            detail = ("no declared invariant and no reference hold this relation: "
                      "a lead with no oracle")
        report.verdicts.append(UnnamedVerdict(
            relation=verdict.relation, status=status, sequence=verdict.sequence,
            steps=verdict.steps,
            before=verdict.before, after=verdict.after,
            declared_covered=verdict.declared_covered, oracle=oracle,
            category=verdict.relation.to_dict().get("catalogue", ""),
            detail=detail))
    return report


# --------------------------------------------------------------------------- #
# Rendering and recording
# --------------------------------------------------------------------------- #

def render(report: UnnamedReport) -> str:
    lines = [f"unnamed: {report.target} ({report.language or 'model'}) "
             f"verdict {report.verdict}",
             f"  relations {report.generated}, states {report.states}, "
             f"references {len(report.references)}, "
             f"model {'complete' if report.model_complete else 'INCOMPLETE'}"]
    if report.provisioned:
        lines.append("  provisioned: " + "; ".join(report.provisioned))
    for verdict in report.verdicts:
        rel = verdict.relation
        seq = " -> ".join(f"{actor}:{op}" for op, actor in verdict.sequence)
        lines.append(f"  {verdict.status:<11} {rel.kind:<13} {rel.title}"
                     + (f"  [{seq}]" if seq else "")
                     + (f"  (oracle {verdict.oracle})" if verdict.oracle else "")
                     + (f"  => {verdict.execution}" if verdict.execution else ""))
    if report.gaps:
        lines.append("  gaps: " + "; ".join(report.gaps[:5]))
    if report.note:
        lines.append(f"  note: {report.note}")
    lines.append("  a relation is a lead about the model, never a finding")
    return "\n".join(lines)


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").upper()[:40] or "LEAD"


def to_finding_records(report: UnnamedReport, *, repository: str = "") -> tuple:
    """UNNAMED and UNVERIFIED relations as ``UNCONFIRMED`` lead records.

    The id is content-derived, so re-recording the same relation appends a state
    rather than creating a second identity, exactly as the manipulation leads do.
    """
    from ..findings import FindingRecord, FindingVerdict

    records = []
    for verdict in report.unnamed + report.unverified:
        rel = verdict.relation
        digest = hashlib.sha256(
            f"{report.target}|{rel.rel_id}|{verdict.sequence}".encode()
        ).hexdigest()[:10].upper()
        sequence = " -> ".join(f"{actor}:{op}" for op, actor in verdict.sequence)
        records.append(FindingRecord(
            finding_id=f"REL-{_slug(report.target)}-{_slug(rel.kind)}-{digest}",
            title=f"Unnamed relation broken: {rel.title}",
            target=report.target,
            component=rel.kind,
            status=FindingVerdict.UNCONFIRMED.value,
            category=verdict.category or rel.kind,
            severity="info",
            security_boundary="unprivileged",
            why_controls_failed=(f"{verdict.detail}. Sequence: {sequence}. "
                                 f"Relation: {rel.rel_id} over "
                                 f"{', '.join(rel.fields)}."),
            attack_sequence=[f"{actor}:{op}" for op, actor in verdict.sequence],
            consequences=("A reachable unprivileged sequence breaks a state "
                          "relation no model of this target expresses."),
            expected_behavior="the relation holds",
            observed_behavior="the relation is broken by the sequence above",
            reviewer="",
            source_refs=[]
            + ([repository] if repository else []),
        ))
    return tuple(records)
