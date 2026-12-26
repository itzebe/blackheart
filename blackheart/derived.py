"""One seam between "a tree" and "a certified round".

Eighteen modules used to compose `derive_model_target` + `certify` + the pipeline
themselves, each reading a slightly different set of attributes from the result.
That is how a defect like `invariant` vs `invariant_id` survives: one copy reads a
key the certifier does not emit, and the empty string looks like "no invariant".

This module is the one place that answers *what does this round prove*. It returns
`RoundOutcome` -- one dataclass, the same shape whether the round came from the
source pipeline (a `ContractSurface`) or from a derived model (JS/TS, Python,
Substrate, Anchor). `from_pipeline` is the only adapter, so a pipeline field rename
breaks here, once, instead of in every caller.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

REPRODUCED = "REPRODUCED"
CONTROL_ALSO_VULNERABLE = "CONTROL_ALSO_VULNERABLE"
NO_VIOLATION = "NO_VIOLATION"
INCOMPLETE = "INCOMPLETE"


@dataclass
class RoundOutcome:
    """What one round of work proved, and what it could not see."""

    status: str
    target: str = ""
    invariant_id: str = ""
    reasons: list[str] = field(default_factory=list)
    confirmed: bool = False
    model_coverage: dict = field(default_factory=dict)
    certificate: dict = field(default_factory=dict)
    poc_control: dict = field(default_factory=dict)
    belief: dict = field(default_factory=dict)
    verification: dict = field(default_factory=dict)
    deployment: dict = field(default_factory=dict)
    finding_status: str = ""
    source: str = "derived"

    @classmethod
    def from_pipeline(cls, result: Any) -> "RoundOutcome":
        """Read a `PipelineResult` once, in one place."""
        return cls(
            status=str(getattr(result, "status", "") or ""),
            target=str(getattr(result, "target", "") or ""),
            invariant_id=str(getattr(result, "invariant_id", "") or ""),
            reasons=list(getattr(result, "reasons", []) or []),
            confirmed=bool(getattr(result, "confirmed", False)),
            model_coverage=dict(getattr(result, "model_coverage", {}) or {}),
            certificate=dict(getattr(result, "certificate", {}) or {}),
            poc_control=dict(getattr(result, "poc_control", {}) or {}),
            belief=dict(getattr(result, "belief", {}) or {}),
            verification=dict(getattr(result, "verification", {}) or {}),
            deployment=dict(getattr(result, "deployment", {}) or {}),
            finding_status=str(getattr(result, "finding_status", "") or ""),
            source="pipeline",
        )

    def to_dict(self) -> dict:
        return {
            "status": self.status, "target": self.target,
            "invariant_id": self.invariant_id, "reasons": list(self.reasons),
            "confirmed": self.confirmed, "model_coverage": dict(self.model_coverage),
            "certificate": dict(self.certificate), "poc_control": dict(self.poc_control),
            "belief": dict(self.belief), "verification": dict(self.verification),
            "deployment": dict(self.deployment), "finding_status": self.finding_status,
            "source": self.source,
        }


def certify_source(source: str, *, contract: str = "", control_source: str = "",
                   control_contract: str = "", depth: int = 2,
                   max_sequences: int = 200_000,
                   invariant_filter: tuple[str, ...] = ()) -> RoundOutcome:
    """Derive a tree's model and certify it, with the guarded twin when supplied.

    The verdict is the certifier's, carried verbatim: a witness with a clean twin is
    ``REPRODUCED``; a twin that breaks the same invariant is
    ``CONTROL_ALSO_VULNERABLE`` (the witness distinguishes nothing); a clean search
    that did not close its space is ``INCOMPLETE``, never ``NO_VIOLATION``.
    """
    from .assurance.certify import CertifyConfig, certify
    from .ingest.source_model import derive_model_target

    derived = derive_model_target(source, contract=contract)
    config = CertifyConfig(max_depth=depth, max_sequences=max_sequences,
                           invariant_filter=invariant_filter)
    certificate = certify(derived.target, config)
    violations = certificate.violations or []
    reasons: list[str] = []
    invariant_id = str(violations[0].get("invariant_id", "")) if violations else ""
    control: dict = {}
    status = INCOMPLETE
    if violations:
        reasons.append(f"{len(violations)} witness(es) at depth {depth} on {derived.name}")
        if control_source:
            named = control_contract or contract
            # A twin under its own name is namespaced by that name, so it could
            # neither replay the witness nor declare the invariant the witness
            # broke. Rename it to the target's contract, then ask for the *same*
            # invariant: a control that breaks some other invariant still
            # distinguishes this witness.
            twin = derive_model_target(
                control_source, contract=named,
                rename_to=contract if contract and named != contract else "")
            twin_cert = certify(twin.target, config)
            twin_violations = twin_cert.violations or []
            same = [v for v in twin_violations
                    if str(v.get("invariant_id", "")) == invariant_id]
            control = {"name": twin.name, "violations": len(twin_violations),
                       "same_invariant": len(same),
                       "status": (CONTROL_ALSO_VULNERABLE if same
                                  else "CONTROL_CLEAN")}
            status = CONTROL_ALSO_VULNERABLE if same else REPRODUCED
            if same:
                reasons.append(f"the control {twin.name} breaks the same invariant "
                               "(does not distinguish the target)")
            elif twin_violations:
                reasons.append(
                    f"the control {twin.name} breaks {len(twin_violations)} other "
                    f"invariant(s) but not {invariant_id!r}; this witness still "
                    "distinguishes it")
        else:
            status = REPRODUCED
    else:
        reasons.append(certificate.truncated_reason
                       or f"no counterexample within depth {depth}")
        if certificate.exhaustive and not certificate.unevaluable:
            status = NO_VIOLATION
    return RoundOutcome(
        status=status, target=derived.name, invariant_id=invariant_id,
        reasons=reasons, model_coverage=dict(certificate.model_coverage or {}),
        certificate=certificate.to_dict(), poc_control=control, source="derived",
    )
