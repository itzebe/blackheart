"""A measured cross-user effect becomes a candidate the official gate decides.

The harness answers one question -- did the marker cross accounts? That is a
lead, not an eligibility decision. The programme's own policy is the only
authority on whether a lead is payable, and :mod:`blackheart.bounty.gate` is the
single enforcement point. This module joins the two: it builds the record from
what the run actually observed (the class, the exchange hash, the live service
truth) and hands it to the gate, which names what is still missing.

Nothing here may upgrade a verdict. A run that found no crossing cannot become a
candidate at all; a candidate without a verified policy snapshot is
``NOT_ASSESSED`` before anything else is read; and a known-issue corpus that was
not read is never "novel".
"""

from __future__ import annotations

from typing import Mapping, Optional, Sequence

from ..bounty.gate import CandidateRecord, GateOutcome, gate
from ..web.record import web_service_truth
from . import CrossUserResult
from . import classes as ai_classes

__all__ = ["candidate_from_result", "CANDIDATE_PROGRAM"]

CANDIDATE_PROGRAM = "Google AI VRP"


def candidate_from_result(
    result: CrossUserResult,
    *,
    policy: Mapping[str, object],
    base_url: str,
    severity: str = "",
    sections: Sequence[str] = (),
    asset_in_scope: bool = False,
    known_issues: str = "",
    duplicate_check: str = "",
    reproduction_status: str = "STRONGLY_SUPPORTED",
    review_independence: str = "",
    reviewer: str = "",
    authorization: str = "",
    evidence_id: str = "",
    reward_available: Optional[bool] = None,
) -> tuple[CandidateRecord, GateOutcome]:
    """Build the record from a LEAD and return the gate's own determination.

    ``policy`` is a snapshot as ``blackheart vrp --fetch-policy`` stores it
    (``url``, ``sha256``, ``retrieved_at``, ``rendered_text``). ``asset_in_scope``
    is the operator's declaration that the program's scope covers ``base_url``:
    the gate cannot infer it from a domain name, and an undeclared asset stays
    ``POTENTIALLY PAYABLE`` with the scope blocker named.
    """
    if not result.lead:
        raise ValueError(
            f"the run is {result.verdict}, not a cross-user effect: a negative is "
            "never a candidate")
    item = ai_classes.class_for(result.class_key)
    if item is None:
        raise ValueError("the run names no payable class, so there is nothing to assess")
    if item.disposition not in (ai_classes.EXPRESSIBLE, ai_classes.PRODUCT_ONLY):
        raise ValueError(f"{item.key} {item.title} is not expressible here: {item.why}")

    # The gate re-hashes the captured text against the snapshot's digest, and the
    # digest is over the raw response -- so the raw `text` is what must travel,
    # not the rendered reading (which is for a human, not for the hash).
    text = str(policy.get("text") or policy.get("rendered_text") or "")
    if not text:
        raise ValueError(
            "the policy snapshot carries no captured text; run "
            "`blackheart vrp --fetch-policy ai-vrp --render` first")
    observe = [e for e in result.evidence if e.kind == "observe"]
    if not observe:
        raise ValueError("the run carries no observation to bind the candidate to")
    obs = observe[-1]
    evidence = evidence_id or obs.sha256
    truth = web_service_truth(
        obs.url, evidence, method="GET", status=obs.status,
        body_sha256=obs.sha256, observed_at=obs.at, authorization=authorization,
    )
    record = CandidateRecord(
        candidate_id=f"aihunt-{item.key}-{result.marker or 'run'}",
        target=base_url,
        component=item.key,
        program=CANDIDATE_PROGRAM,
        policy_url=str(policy.get("url") or ai_classes.POLICY_URL),
        policy_verified_at=str(policy.get("retrieved_at") or ""),
        policy_revision=str(policy.get("sha256") or "")[:16],
        policy_sha256=str(policy.get("sha256") or ""),
        policy_text=text,
        in_scope_assets=[base_url] if asset_in_scope else [],
        exclusions=list(ai_classes.EXCLUDED_CLASSES),
        required_impact=item.definition,
        demonstrated_impact=result.reason,
        attacker_prerequisites=(
            ["two accounts whose resources are isolated",
             "no victim interaction for a resource read"]
            if result.direction == "from_victim" else
            ["two accounts", "the victim's own AI turn (a product trigger)"]),
        reproduction_status=reproduction_status,
        evidence_refs=[obs.sha256],
        review_independence=review_independence,
        reviewer=reviewer,
        affected_deployment=base_url,
        deployment_verified=True,
        deployment_truth=truth,
        asset_scope="in_scope" if asset_in_scope else "",
        vulnerability_class=f"{item.key} {item.title}",
        program_severity=severity,
        policy_sections=list(sections),
        known_issue_check=(
            {"verdict": known_issues, "reason": "operator-supplied screen"}
            if known_issues else {}),
        duplicate_check=duplicate_check,
        reward_available=reward_available,
    )
    return record, gate(record)
