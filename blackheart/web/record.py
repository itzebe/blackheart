"""Turn a web probe result into a findings-repository record.

A probe result is a lead. This module gives it a permanent, gate-compatible
record: the A-J finding shape, the evidence id the probe was stored under, the
objective category the class belongs to, and a **web service truth** record that
plays the role the deployment-truth record plays for a contract. Without one, a
web finding could never be confirmed even with evidence and an independent
review, because the confirmation gate requires a live target.

The truth record is narrow and evidence-gated: it names the URL, the request,
the observed response status and a SHA-256 of the response body, and the evidence
id that holds them. It proves the service answered *this* reproduction; it does
not prove the service is vulnerable. Confirmation still needs evidence that
resolves in the store plus an independent review, exactly as for a contract.

Nothing here promotes a lead: a mechanism-only observation is ``INFORMATIONAL``
and a lead with a named victim path is ``UNCONFIRMED``. ``CONFIRMED`` has one
path, :meth:`blackheart.findings.FindingRecord.confirm`, and this module never
takes it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional

from ..findings import FindingRecord, FindingVerdict, FindingRepository
from ..ingest.truth import WEB_SERVICE_VERIFIED
from ..models import utcnow
from .probe import WebProbeResult
from .repro import WebReproduction
from .triage import WebTriage, triage_web

#: Re-exported so a caller reads the status from the web layer.
WEB_TRUTH_STATUS = WEB_SERVICE_VERIFIED

#: Probe kind -> (objective category, CWE, reproduction command suffix).
_KIND_META: dict[str, tuple[str, str, str]] = {
    "reflected-xss": ("info-disclosure", "CWE-79", "xss"),
    "stored-xss": ("info-disclosure", "CWE-79", "stored"),
    "open-redirect": ("info-disclosure", "CWE-601", "redirect"),
    "cors-credentials": ("cors-credential-leak", "CWE-942", "cors"),
    "sql-injection": ("info-disclosure", "CWE-89", "sqli"),
    "ssrf": ("info-disclosure", "CWE-918", "ssrf"),
    "exposed-file": ("info-disclosure", "CWE-538", "files"),
    "host-header-injection": ("info-disclosure", "CWE-644", "host-header"),
    "csrf-missing-token": ("auth-bypass", "CWE-352", "csrf"),
    "bola": ("access-control", "CWE-639", "bola"),
    "authz-congruence": ("auth-bypass", "CWE-706", "congruence"),
    "graphql-introspection": ("info-disclosure", "CWE-200", "graphql"),
}


def web_service_truth(
    url: str,
    evidence_id: str,
    *,
    method: str = "GET",
    status: int = 0,
    body: Optional[bytes] = None,
    body_sha256: str = "",
    observed_at: str = "",
    authorization: str = "",
    reproduction: Optional[dict] = None,
) -> dict:
    """The web analogue of a deployment-truth record.

    It binds the finding to a live service observation: the URL, the request
    method, the response status, a SHA-256 of the response body, when it was
    observed, the evidence id that holds the raw exchange, and the authorization
    the request ran under. A record without the evidence id or the body hash is
    not proof of anything and is refused by the liveness classifier.
    """
    return {
        "kind": "web",
        "status": WEB_TRUTH_STATUS,
        "url": url,
        "method": method,
        "response_status": int(status),
        # A caller that recorded the exchange earlier (``aihunt`` keeps only the
        # hash) must not have to replay it to prove what it saw.
        "response_sha256": body_sha256 or hashlib.sha256(body or b"").hexdigest(),
        "observed_at": observed_at or utcnow(),
        "evidence_id": evidence_id,
        "authorization": authorization,
        #: The second implementation's re-run and its control, when one was made.
        "reproduction": dict(reproduction or {}),
    }


@dataclass
class WebRecordResult:
    record: Optional[FindingRecord]
    triage: WebTriage
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "recorded": self.record.finding_id if self.record else "",
            "verdict": self.record.status if self.record else "",
            "triage": self.triage.to_dict(),
            "reason": self.reason,
        }


def finding_from_web_result(
    result: WebProbeResult,
    *,
    target: str,
    evidence_id: str,
    authorization: str = "",
    victim_path: str = "",
    param: str = "",
    body: Optional[bytes] = None,
    evidence: Optional[dict] = None,
    repro_command: str = "",
    reproduction: Optional["WebReproduction"] = None,
    reproduction_evidence_id: str = "",
) -> WebRecordResult:
    """Build a finding record from one probe result, or explain why not."""
    if not result.finding:
        reason = (f"the request proved nothing: {result.detail}" if result.blocked
                  else "the probe observed no vulnerable behaviour")
        return WebRecordResult(None, triage_web(result), reason)

    triage = triage_web(result, victim_path=victim_path, evidence=evidence)
    category, cwe, probe = _KIND_META.get(result.kind, ("info-disclosure", "", ""))
    status = (FindingVerdict.UNCONFIRMED.value
              if triage.verdict == "FINDING_CANDIDATE"
              else FindingVerdict.INFORMATIONAL.value)
    truth = web_service_truth(
        result.url, evidence_id, status=result.status,
        body=result.body if body is None else body,
        authorization=authorization,
        reproduction=reproduction.to_dict() if reproduction else None)
    bound = bool(reproduction and reproduction.bound)
    digest = hashlib.sha256(
        f"{target}|{result.kind}|{result.url}|{param}".encode()).hexdigest()[:16]
    record = FindingRecord(
        finding_id=f"web-{digest}",
        title=f"{result.kind} at {result.url}",
        target=target,
        component=result.url,
        status=status,
        category=category,
        cwe=cwe,
        severity=triage.severity,
        security_boundary=triage.impact,
        hypothesis=(
            "an unprivileged remote caller can make the service "
            f"{triage.impact}"),
        attacker_assumptions=[
            "the attacker can reach the endpoint over the network",
            "the attacker holds no account on the service"
            if result.kind in {"reflected-xss", "open-redirect", "cors-credentials",
                               "sql-injection", "ssrf", "exposed-file",
                               "host-header-injection", "graphql-introspection"}
            else "the attacker holds at most an ordinary account",
        ],
        attack_sequence=[
            f"{'GET' if result.kind != 'stored-xss' else 'POST'} {result.url}",
            result.detail,
        ],
        required_permissions="none beyond network reachability",
        consequences=triage.victim or "the service and its users",
        repro_steps=[
            f"run the {result.kind} probe against the authorized asset",
            result.detail,
        ],
        repro_commands=[repro_command] if repro_command else [],
        expected_behavior="the service rejects or neutralises the input",
        observed_behavior=result.detail,
        execution_result="REPRODUCED" if bound else "OBSERVED",
        # The reproduction is its own artifact, so its id is resolvable beside
        # the observation's: a reviewer can re-read both exchanges.
        evidence_ids=[i for i in (evidence_id, reproduction_evidence_id) if i],
        logs=[result.evidence] if result.evidence else [],
        before_after=result.evidence,
        verification_result=reproduction.verdict if reproduction else "",
        verification_methodology=(
            f"re-ran the same request through {reproduction.engine} "
            f"({reproduction.family}) and required a control origin not to show "
            "the signal"
            if reproduction and reproduction.bound else
            "read-only differential probe; a lead until an independent reviewer "
            "reproduces it"),
        remaining_uncertainty=(
            "reproduced against a control origin; an independent reviewer is "
            "still required for confirmation"
            if bound and status != FindingVerdict.INFORMATIONAL.value else
            "the victim path is unproven; this is a mechanism observation"
            if status == FindingVerdict.INFORMATIONAL.value else
            "an independent reproduction is still required for confirmation"),
        affected_scope=target,
        severity_justification=(
            f"the {result.kind} class maps to {triage.impact}; the program's own "
            "policy decides payment"),
        disclosure_policy="coordinated disclosure through the program's channel",
        authorizations=[authorization] if authorization else [],
        deployment_truth=truth,
        deployment_status="LIVE",
    )
    record.attack_preconditions = record.attacker_assumptions[:]
    return WebRecordResult(record, triage)


def record_web_results(
    repo: FindingRepository,
    results: list[WebProbeResult],
    *,
    target: str,
    evidence_ids: dict[int, str],
    authorization: str = "",
    victim_path: str = "",
    param: str = "",
    bodies: Optional[dict[int, bytes]] = None,
    evidence: Optional[dict] = None,
    repro_command: str = "",
    reproductions: Optional[dict[int, "WebReproduction"]] = None,
    reproduction_evidence: Optional[dict[int, str]] = None,
) -> list[WebRecordResult]:
    """Record every probe that observed something; return one result per probe.

    ``evidence_ids`` and ``bodies`` are keyed by ``id(result)`` so a caller can
    attach the exact exchange each result came from. A result with no evidence id
    is refused rather than recorded with an empty reference, because a record
    without evidence can never be confirmed and would only look like one.
    """
    bodies = bodies or {}
    reproductions = reproductions or {}
    reproduction_evidence = reproduction_evidence or {}
    out: list[WebRecordResult] = []
    for result in results:
        evidence_id = evidence_ids.get(id(result), "")
        if not result.finding:
            out.append(WebRecordResult(None, triage_web(result),
                                       "the probe observed no vulnerable behaviour"))
            continue
        if not evidence_id:
            out.append(WebRecordResult(
                None, triage_web(result),
                "no evidence id was stored for this observation; refusing to record "
                "a finding with no evidence"))
            continue
        outcome = finding_from_web_result(
            result, target=target, evidence_id=evidence_id,
            authorization=authorization, victim_path=victim_path, param=param,
            body=bodies.get(id(result)), evidence=evidence,
            repro_command=repro_command,
            reproduction=reproductions.get(id(result)),
            reproduction_evidence_id=reproduction_evidence.get(id(result), ""))
        if outcome.record is not None:
            repo.add(outcome.record)
        out.append(outcome)
    return out
