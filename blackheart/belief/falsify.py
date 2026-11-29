"""Falsify first: derive the claims a target makes and try to break each one."""

from __future__ import annotations

from pathlib import Path

from ..interrogate import FALSIFIED, SURVIVED, interrogate
from .ledger import (
    TESTED,
    UNTESTED,
    BelievedClaim,
    BeliefLedger,
    RefutedClaim,
    UntestableClaim,
    tree_digest,
)


def believe(path: str | Path, *, language: str = "auto") -> BeliefLedger:
    """Run the falsification attempt and record what may and may not be believed.

    A claim is believed only if an attempt to falsify it ran and failed
    (``SURVIVED``). A claim that was broken is refuted. A claim that was never
    tested is neither believed nor refuted, and it makes the whole ledger
    ``UNTESTED`` -- because the target has not been falsified.
    """
    try:
        digest = tree_digest(path)
    except (OSError, ValueError) as exc:
        return BeliefLedger(root=str(Path(path)), language=language, status=UNTESTED,
                            digest="", reasons=(f"cannot bind the target: {exc}",))

    verdicts, resolved, errors = interrogate(str(path), language)
    believed: list[BelievedClaim] = []
    refuted: list[RefutedClaim] = []
    untestable: list[UntestableClaim] = []
    for verdict in verdicts:
        claim = verdict.claim
        if verdict.status == SURVIVED:
            believed.append(BelievedClaim(
                claim.statement, claim.subject, claim.location,
                verdict.method, verdict.blind_spot))
        elif verdict.status == FALSIFIED:
            refuted.append(RefutedClaim(
                claim.statement, claim.subject, claim.location,
                verdict.method, verdict.evidence, verdict.counterexample))
        else:
            untestable.append(UntestableClaim(
                claim.statement, claim.subject, claim.location,
                verdict.method, verdict.blind_spot))

    reasons: list[str] = []
    if errors:
        reasons.append(
            f"the scanner could not read {len(errors)} item(s); a claim from a "
            "partial surface is weaker than the surface it claims to describe")
    if not verdicts:
        reasons.append("no claim could be derived; there is nothing to believe")
    if untestable:
        reasons.append(
            f"{len(untestable)} claim(s) were never actually tested; an untested "
            "claim is not believed")

    status = TESTED if (verdicts and not untestable and not errors) else UNTESTED
    return BeliefLedger(
        root=str(Path(path)),
        language=resolved,
        status=status,
        digest=digest,
        believed=tuple(believed),
        refuted=tuple(refuted),
        untestable=tuple(untestable),
        errors=tuple(errors),
        reasons=tuple(reasons),
    )
