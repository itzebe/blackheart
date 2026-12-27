"""Turn a counterparty poison into a verdict by differential certification.

The engine is small on purpose: it composes two things that already exist and are
tested -- the bounded-exhaustive certifier (:mod:`blackheart.assurance.certify`)
and the token-substitution in :mod:`blackheart.poison.inject`. It adds no search
of its own.

A poison is *assumption-dependent* for a target when an invariant the target holds
in its benign environment breaks once the counterparty misbehaves. The verdict is
`VALIDATED` only when a **control** (a twin whose code handles the misbehaviour)
survives the same poison: behaviour cannot be its own oracle, so a break the
control also suffers proves nothing about the target's own assumption. A poison
that breaks nothing within the bound is `SURVIVED` (or `TRUNCATED`), never "safe".
The result is a lead about the model, never a finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..assurance.certify import CertifyConfig, CoverageCertificate, certify
from .inject import ApplicabilityError, inject_token_variants
from .variants import VARIANTS, CounterpartyVariant

#: Verdicts, strongest first.
VERDICTS = ("VALIDATED", "CONTROL_ALSO_BREAKS", "UNVALIDATED", "SURVIVED",
            "TRUNCATED", "INAPPLICABLE")


def _violated(cert: CoverageCertificate) -> set[str]:
    return {v["invariant_id"] for v in cert.violations}


def _witness(cert: CoverageCertificate, new_ids: set[str]) -> tuple[list[str], dict]:
    """The shortest counterexample of a *newly* broken invariant, as action names."""
    hits = [v for v in cert.violations if v["invariant_id"] in new_ids]
    if not hits:
        return [], {}
    row = min(hits, key=lambda v: v.get("length", 1_000))
    actions = [step.get("action", "?") for step in row.get("minimal_sequence", [])]
    return actions, dict(row.get("observed", {}))


@dataclass
class AssumptionVerdict:
    """One poison applied to one target, judged against its control."""

    poison: str
    verdict: str
    target_breaks: list[str] = field(default_factory=list)
    new_relations: list[str] = field(default_factory=list)
    control_breaks: list[str] = field(default_factory=list)
    witness: list[str] = field(default_factory=list)
    observed: dict = field(default_factory=dict)
    assumption: str = ""
    note: str = ""

    @property
    def validated(self) -> bool:
        return self.verdict == "VALIDATED"

    def to_dict(self) -> dict:
        return {"poison": self.poison, "verdict": self.verdict,
                "target_breaks": list(self.target_breaks),
                "new_relations": list(self.new_relations),
                "control_breaks": list(self.control_breaks),
                "witness": list(self.witness), "observed": dict(self.observed),
                "assumption": self.assumption, "note": self.note}


@dataclass
class AssumptionReport:
    target: str
    control: str = ""
    rows: list[AssumptionVerdict] = field(default_factory=list)
    depth: int = 0
    sequences: int = 0

    @property
    def validated(self) -> list[AssumptionVerdict]:
        return [r for r in self.rows if r.validated]

    def to_dict(self) -> dict:
        return {"target": self.target, "control": self.control,
                "depth": self.depth, "sequences": self.sequences,
                "rows": [r.to_dict() for r in self.rows],
                "validated": [r.poison for r in self.validated]}


#: The environment guarantee each variant removes. A verdict cites it so the
#: operator reads *which* assumption the target leaned on.
ASSUMPTIONS = {
    "fee-on-transfer": "the token delivers exactly the amount it was asked to move",
    "silent-transfer": "a token transfer that reports no error actually moved the funds",
    "rebase-on-transfer": "the token's balances do not rescale between operations",
}


def _relation_candidates(target: Any, depth: int, budget: int) -> set[str]:
    """Relation ids the relation engine flags as candidates on this target."""
    try:
        from ..relations import discover

        report = discover(target, max_depth=depth, max_states=budget)
        return {v.relation.rel_id for v in report.candidates}
    except Exception:  # noqa: BLE001 -- a relation pass that fails is a gap, not a break
        return set()


def _config(depth: int, sequences: int) -> CertifyConfig:
    return CertifyConfig(max_depth=depth, max_sequences=sequences,
                         price_findings=False)


def screen(target: Any, *, control: Any = None,
           poison: Any = "fee-on-transfer", depth: int = 3,
           sequences: int = 60_000, relations: bool = True,
           relation_budget: int = 10_000,
           names: Optional[tuple[str, ...]] = None) -> AssumptionReport:
    """Apply ``poison`` to ``target`` and, if given, to ``control``, and judge.

    ``poison`` is a name in :data:`VARIANTS` or a callable taking the token
    sub-target. A target with no counterparty is reported `INAPPLICABLE` with the
    reason, never treated as clean. With ``relations`` the target's *derived*
    relations (``blackheart.relations``) are also diffed, so a class no declared
    invariant expresses can still be shown to depend on the poisoned assumption.
    """
    make = VARIANTS[poison] if isinstance(poison, str) else poison
    poison_id = poison if isinstance(poison, str) else getattr(
        poison, "__name__", "custom")
    relation_budget = max(1, min(relation_budget, sequences))
    report = AssumptionReport(target=getattr(target, "name", "target"),
                          control=getattr(control, "name", "") if control else "",
                          depth=depth, sequences=sequences)
    cfg = _config(depth, sequences)

    try:
        poisoned, _chosen = inject_token_variants(target, make, names=names)
    except ApplicabilityError as exc:
        report.rows.append(AssumptionVerdict(
            poison=poison_id, verdict="INAPPLICABLE",
            assumption=ASSUMPTIONS.get(poison_id, ""), note=exc.reason))
        return report

    clean = certify(target, cfg)
    base_ids = _violated(clean)
    poisoned_cert = certify(poisoned, cfg)
    new_ids = _violated(poisoned_cert) - base_ids
    new_rel: set[str] = set()
    if relations:
        base_rel = _relation_candidates(target, depth, relation_budget)
        new_rel = _relation_candidates(poisoned, depth, relation_budget) - base_rel
    witness, observed = _witness(poisoned_cert, new_ids)

    row = AssumptionVerdict(
        poison=poison_id, verdict="SURVIVED", target_breaks=sorted(new_ids),
        new_relations=sorted(new_rel), witness=witness, observed=observed,
        assumption=ASSUMPTIONS.get(poison_id, ""))

    if not new_ids and not new_rel:
        if poisoned_cert.truncated_reason and not poisoned_cert.exhaustive:
            row.verdict = "TRUNCATED"
            row.note = ("not found within budget ("
                        f"{poisoned_cert.truncated_reason}); a bounded miss is "
                        "not safety")
        else:
            row.note = "no invariant or relation broke under this poison within the bound"
        report.rows.append(row)
        return report

    if control is None:
        row.verdict = "UNVALIDATED"
        row.note = ("the poison breaks an invariant/relation; supply a control "
                    "twin to show the break depends on this target's code")
        report.rows.append(row)
        return report

    try:
        control_poisoned, _ = inject_token_variants(control, make, names=names)
    except ApplicabilityError as exc:
        row.verdict = "UNVALIDATED"
        row.note = f"control is inapplicable: {exc.reason}"
        report.rows.append(row)
        return report
    control_clean_ids = _violated(certify(control, cfg))
    control_new = _violated(certify(control_poisoned, cfg)) - control_clean_ids
    if relations:
        control_base_rel = _relation_candidates(control, depth, relation_budget)
        control_new_rel = (_relation_candidates(control_poisoned, depth, relation_budget)
                           - control_base_rel)
        control_new |= control_new_rel
    row.control_breaks = sorted(control_new)
    if control_new:
        row.verdict = "CONTROL_ALSO_BREAKS"
        row.note = ("the control breaks under the same poison, so this is not "
                    "the target's own assumption: the defect is in both, or the "
                    "poison is too broad")
    else:
        row.verdict = "VALIDATED"
        row.note = ("the target breaks and the control holds under the same "
                    "poison: the target depends on the removed assumption")
    report.rows.append(row)
    return report


def render(report: AssumptionReport) -> str:
    lines = [f"poison screen: {report.target}"
             + (f"  (control: {report.control})" if report.control else "")
             + f"  depth={report.depth} sequences={report.sequences}"]
    for row in report.rows:
        lines.append(f"  [{row.verdict}] {row.poison}"
                     + (f" -- {row.assumption}" if row.assumption else ""))
        if row.target_breaks:
            lines.append(f"      broke: {', '.join(row.target_breaks)}")
        if row.new_relations:
            lines.append(f"      new relations: {', '.join(row.new_relations)}")
        if row.witness:
            lines.append(f"      witness: {' -> '.join(row.witness)}")
        if row.control_breaks:
            lines.append(f"      control broke: {', '.join(row.control_breaks)}")
        if row.note:
            lines.append(f"      {row.note}")
    if not report.rows:
        lines.append("  (no poison applied)")
    return "\n".join(lines)


__all__ = ["ASSUMPTIONS", "AssumptionReport", "AssumptionVerdict", "VERDICTS",
           "render", "screen"]
