"""Web finding triage: the pre-report gate for a web lead.

A probe result is a LEAD. This gate records the six questions the doctrine asks of
every finding and refuses to promote a lead without a stated victim path: a
mechanism-only claim is INFORMATIONAL, a lead with a named victim is a
FINDING_CANDIDATE, and a probe that saw nothing is REFUTED.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .probe import WebProbeResult

_IMPACT: dict[str, tuple[str, str, str]] = {
    "reflected-xss": ("client-side injection", "high", "the victim's session / data"),
    "stored-xss": ("stored client-side injection", "high",
                   "any user who views the affected page"),
    "open-redirect": ("phishing / OAuth redirect", "medium",
                      "the victim, redirected to an attacker host"),
    "cors-credentials": ("cross-origin data theft", "high",
                         "any site reading the victim's credentialed responses"),
    "sql-injection": ("database read/write", "critical", "the database behind the endpoint"),
    "ssrf": ("server-side request forgery", "high",
             "internal services and the cloud metadata endpoint"),
    "exposed-file": ("sensitive file disclosure", "high",
                     "the service's credentials and configuration"),
    "host-header-injection": ("host header injection / cache poisoning", "medium",
                              "users whose reset links or cached pages are poisoned"),
    "csrf-missing-token": ("cross-site request forgery", "medium",
                           "an authenticated user who visits the attacker's page"),
    "bola": ("broken object-level authorization", "high",
             "the owner of the object another identity can read"),
    "authz-congruence": ("authorization bypass via request normalisation", "high",
                         "every object the bypassed route protects"),
    "graphql-introspection": ("schema disclosure", "low",
                              "the service's API surface"),
}



@dataclass
class WebTriage:
    kind: str
    verdict: str  # REFUTED | INFORMATIONAL | FINDING_CANDIDATE
    impact: str
    severity: str
    victim: str
    questions: dict[str, str]

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "verdict": self.verdict, "impact": self.impact,
            "severity": self.severity, "victim": self.victim,
            "questions": self.questions,
        }


#: A class whose victim is the asset's own owner, so the tool can name it without
#: inventing a third party: a disclosure is suffered by whoever the data belongs to.
_OWNER_VICTIM: dict[str, str] = {
    "exposed-file": "the service owner, whose configuration or secrets are readable "
                    "by any unauthenticated caller",
    "graphql-introspection": "the service owner, whose schema and type surface is "
                             "disclosed to any unauthenticated caller",
}


def triage_web(result: WebProbeResult, *, victim_path: str = "",
               evidence: Optional[dict] = None) -> WebTriage:
    impact, severity, victim = _IMPACT.get(result.kind, ("unknown", "info", ""))
    if not result.finding:
        return WebTriage(result.kind, "REFUTED", impact, severity, victim,
                         {"evidence": "the probe observed no vulnerable behaviour"})
    resolved_victim = victim_path or _OWNER_VICTIM.get(result.kind, "")
    questions = {
        "documented_behaviour": "confirm the endpoint is not intended to do this",
        "victim_path": resolved_victim or "UNPROVEN — name the victim to promote this lead",
        "atomicity": "one read-only GET; no state-changing request",
        "root_cause_dedup": f"dedupe on (kind={result.kind!r}, url, param)",
        "privilege": "the request is unauthenticated",
        "impact": impact,
    }
    verdict = "FINDING_CANDIDATE" if resolved_victim else "INFORMATIONAL"
    if evidence is not None and not evidence.get("differential", True):
        verdict = "INFORMATIONAL"
        questions["impact"] = "no differential observed; the attack response equals the benign one"
    return WebTriage(result.kind, verdict, impact, severity,
                     resolved_victim or victim, questions)
