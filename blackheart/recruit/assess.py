"""The go/no-go: may this program be worked on, and in what mode?

Every answer here is derived from the program's own published documents. The
three refusals that matter:

* ``BLOCKED_POLICY`` -- no official policy could be read. The message is the
  doctrine's own: an unverified policy is never "probably fine".
* ``BLOCKED_AUTOMATION`` -- the policy forbids automated analysis **of the
  source**. A restriction that names live assets, endpoints or production is a
  restriction on testing, not on reading a cloned repository, so it does not
  block source review (and active testing is never granted anyway).
* ``NO_SOURCE`` -- the scope names only live URLs or addresses. There is no
  repository to read, and deployment-only analysis is not automated, so the
  recruiter says so instead of inventing a target.

The decision records the permission. ``ACTIVE_TESTING`` is granted when the
program permits submission and does not restrict live testing;
``READ_ONLY_SOURCE_REVIEW`` is granted only when the program restricts live
testing or does not permit submission -- read-only is the fallback, not the
default. Every action still passes the per-asset authorization record before it
is executed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..models import utcnow

__all__ = [
    "PERMISSIONS",
    "STATUSES",
    "POLICY_UNVERIFIED",
    "PolicyFacts",
    "RecruitDecision",
    "assess",
    "automation_restriction",
    "verify_policy",
]

PERMISSIONS = ("READ_ONLY_SOURCE_REVIEW", "ACTIVE_TESTING", "NONE")
STATUSES = ("READY", "BLOCKED_POLICY", "BLOCKED_AUTOMATION", "NO_SOURCE")

POLICY_UNVERIFIED = "BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED"

#: A prohibition aimed at automation. The negation and the noun must sit close
#: together in the same sentence, so "an automated market maker" alone never
#: matches and "automated scanning of the API is prohibited" does.
#:
#: "without" is a preposition far more often than it is a prohibition ("notes
#: without a demonstrated impact ... scanner output ... are not paid" is a
#: payment rule), so it counts only when it introduces a permission requirement
#: ("without prior written approval"). Every real ban of that shape also carries
#: a "do not"/"prohibited"/"not permitted" clause, so nothing is lost.
_AUTOMATION = re.compile(
    r"(?:\bno\b|\bnot\b|\bnever\b|prohibit\w*|forbid\w*|disallow\w*|"
    r"\bmust not\b|\bdo not\b|\bdon't\b|\bmay not\b|\bshall not\b|"
    r"\bwithout\b(?=[^.\n]{0,40}?\b(?:approval|permission|consent|"
    r"authorization|authorisation|notice)\b))"
    r"[^.\n]{0,80}?\b(?:automated|automation|scanners?|scanning|fuzz\w*|tools?)\b"
    r"|\b(?:automated|automation|scanners?|scanning)\b[^.\n]{0,60}?"
    r"(?:prohibit\w*|forbid\w*|disallow\w*|not (?:allowed|permitted|authorized))",
    re.IGNORECASE,
)

#: What the restricted thing is. A live asset is a testing restriction; the code
#: itself is a restriction on reading it. "Traffic" and "mass scanning" name
#: activity against a running service, not the reading of a repository.
_LIVE_CUES = re.compile(
    r"\b(?:live|production|mainnet|testnet|deployed|endpoint|domain|host|api|"
    r"website|web app|infrastructure|server|service|address|traffic)\b"
    r"|\bmass[- ]scan\w*", re.IGNORECASE)
_SOURCE_CUES = re.compile(
    r"\b(?:source|code|repository|repo|github|static|contract code|codebase)\b",
    re.IGNORECASE)

#: A scope entry that names something workable: a URL, an address, a hostname or
#: an ``owner/name`` repository. Page furniture ("Added on", a date, a heading)
#: fails this, which is how an unparseable scope section is detected instead of
#: being read as a list of assets.
_ASSET_LIKE = re.compile(
    r"^(?:https?://\S+|0x[0-9a-fA-F]{40}|[A-Za-z0-9.-]+\.[A-Za-z]{2,}|"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")


def asset_like(entry: str) -> bool:
    return bool(_ASSET_LIKE.match((entry or "").strip()))


def automation_restriction(text: str) -> tuple[str, str]:
    """``(scope, evidence)`` for an automation prohibition.

    ``scope`` is ``SOURCE`` (do not analyze the code automatically), ``LIVE``
    (do not scan live assets automatically), ``UNSPECIFIED`` (a prohibition with
    no named object) or ``""`` (none found). ``UNSPECIFIED`` is treated as a
    source restriction by the caller: an unclear ban is not a permission.
    """
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text or ""):
        if not _AUTOMATION.search(sentence):
            continue
        evidence = " ".join(sentence.split())[:300]
        if _SOURCE_CUES.search(sentence):
            return "SOURCE", evidence
        if _LIVE_CUES.search(sentence):
            return "LIVE", evidence
        return "UNSPECIFIED", evidence
    return "", ""


@dataclass
class PolicyFacts:
    """What the official documents actually said, and what could not be read."""

    verified: bool = False
    url: str = ""
    sha256: str = ""
    retrieved_at: str = ""
    text: str = ""
    scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    severity: dict = field(default_factory=dict)
    payouts: dict = field(default_factory=dict)
    poc_standard: str = ""
    sections: list[str] = field(default_factory=list)
    automation: str = ""
    automation_evidence: str = ""
    no_program: bool = False
    no_program_evidence: str = ""
    documents: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def pays(self) -> bool:
        return bool(self.payouts or self.severity)

    @property
    def scope_assets(self) -> list[str]:
        """Scope entries that name a URL, address, host or repository."""
        return [entry for entry in self.scope if asset_like(entry)]

    @property
    def scope_parse(self) -> str:
        if self.scope_assets:
            return "PARSED"
        return "UNPARSED" if self.scope else "EMPTY"

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "url": self.url,
            "sha256": self.sha256,
            "retrieved_at": self.retrieved_at,
            "scope": list(self.scope),
            "scope_assets": self.scope_assets,
            "scope_parse": self.scope_parse,
            "out_of_scope": list(self.out_of_scope),
            "severity": dict(self.severity),
            "payouts": dict(self.payouts),
            "poc_standard": self.poc_standard,
            "sections": list(self.sections),
            "automation": self.automation,
            "automation_evidence": self.automation_evidence,
            "documents": list(self.documents),
            "errors": list(self.errors),
            # The text itself is kept out of the artifact; the hash proves which
            # version was read.
            "policy_text_sha256": self.sha256,
        }


#: A policy can say, in its own words, that there is nothing to work: the
#: program is not running, or the published code is not the deployed code. Two
#: pivots were spent on programs whose policy said exactly this while the
#: registry still called them ACTIVE, so the gate reads the sentence.
_NO_PROGRAM_PHRASES = (
    "don't have an official bug bounty program",
    "do not have an official bug bounty program",
    "no active bug bounty program",
    "not an active bug bounty",
    "not used in production",
    "legacy purposes only",
    "published for legacy",
    "bounty program is not currently active",
    "program is currently paused",
)


def no_program_statement(text: str) -> tuple[bool, str]:
    """True when the policy states the program (or the code) is not live."""
    lowered = " ".join((text or "").lower().split())
    for phrase in _NO_PROGRAM_PHRASES:
        index = lowered.find(phrase)
        if index >= 0:
            start = max(0, index - 90)
            return True, " ".join(lowered[start:index + len(phrase) + 90].split())
    return False, ""


def _normalize(text: str, *, program: str, url: str, retrieved_at: str) -> Any:
    from ..program_intel.normalize import PolicyNormalizer

    return PolicyNormalizer().normalize(
        text, program=program, source_url=url, retrieved_at=retrieved_at or None)


def verify_policy(candidate: Any, *, read: Optional[Callable[..., Any]] = None,
                  timeout: float = 25.0) -> PolicyFacts:
    """Read every official document and normalize what was actually published."""
    from ..program_intel.preflight import read_policy

    reader = read or read_policy
    facts = PolicyFacts()
    texts: list[str] = []
    for url in candidate.policy_urls:
        try:
            document, text = reader(url, timeout=timeout)
        except (OSError, ValueError) as exc:  # pragma: no cover - reader is injected
            facts.errors.append(f"{url}: {exc}")
            continue
        facts.documents.append({
            "url": url, "kind": "policy", "sha256": getattr(document, "sha256", ""),
            "retrieved_at": getattr(document, "retrieved_at", ""),
            "chars": len(text or ""), "error": getattr(document, "error", ""),
        })
        if (text or "").strip():
            texts.append(text)
            if not facts.verified:
                facts.verified = True
                facts.url = url
                facts.sha256 = getattr(document, "sha256", "")
                facts.retrieved_at = getattr(document, "retrieved_at", "") or utcnow()
                facts.text = text
        elif getattr(document, "error", ""):
            facts.errors.append(f"{url}: {document.error}")
    for url in candidate.scope_urls:
        try:
            document, text = reader(url, timeout=timeout)
        except (OSError, ValueError) as exc:  # pragma: no cover - reader is injected
            facts.errors.append(f"{url}: {exc}")
            continue
        facts.documents.append({
            "url": url, "kind": "scope", "sha256": getattr(document, "sha256", ""),
            "retrieved_at": getattr(document, "retrieved_at", ""),
            "chars": len(text or ""), "error": getattr(document, "error", "")})
        if (text or "").strip():
            texts.append(text)
            if not facts.verified:
                facts.verified = True
                facts.url = url
                facts.sha256 = getattr(document, "sha256", "")
                facts.retrieved_at = getattr(document, "retrieved_at", "") or utcnow()
                facts.text = text
    if not texts:
        return facts
    policy = _normalize("\n\n".join(texts), program=candidate.slug,
                        url=facts.url, retrieved_at=facts.retrieved_at)
    facts.scope = list(policy.in_scope_assets())
    facts.out_of_scope = list(policy.out_of_scope_assets())
    facts.severity = dict(policy.severity_definitions)
    facts.payouts = dict(policy.payouts)
    facts.poc_standard = str(policy.poc_standard)
    facts.sections = list(policy.sections)
    scope, evidence = automation_restriction("\n".join(texts))
    facts.automation, facts.automation_evidence = scope, evidence
    facts.no_program, facts.no_program_evidence = no_program_statement("\n".join(texts))
    return facts


@dataclass
class RecruitDecision:
    """Whether the program is workable, and in which mode."""

    slug: str
    status: str = "BLOCKED_POLICY"
    permission: str = "NONE"
    mode: str = ""
    target: str = ""
    reasons: list[str] = field(default_factory=list)
    policy: dict = field(default_factory=dict)
    candidate: dict = field(default_factory=dict)
    active_testing_permitted: bool = False

    @property
    def ready(self) -> bool:
        return self.status == "READY"

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "status": self.status,
            "ready": self.ready,
            "permission": self.permission,
            "mode": self.mode,
            "target": self.target,
            "active_testing_permitted": self.active_testing_permitted,
            "reasons": list(self.reasons),
            "policy": dict(self.policy),
            "candidate": dict(self.candidate),
            "honesty": (
                "a granted permission is not an authorization; every action still "
                "passes the per-asset authorization record, and a source-only run "
                "is POTENTIALLY PAYABLE at best"
            ),
        }


def assess(candidate: Any, facts: PolicyFacts) -> RecruitDecision:
    """Decide from the documents. Never from the program's name or reputation."""
    decision = RecruitDecision(
        slug=candidate.slug, policy=facts.to_dict(),
        candidate=candidate.to_dict(),
        active_testing_permitted=bool(candidate.submission_permitted))
    if not candidate.policy_urls and not candidate.scope_urls:
        decision.reasons.append(
            "no official policy document is recorded for this program; "
            "run `blackheart watch verify` or add one before working")
        return decision
    if not facts.verified:
        decision.reasons.append(POLICY_UNVERIFIED)
        if facts.errors:
            decision.reasons.extend(f"unread document: {e}" for e in facts.errors[:5])
        return decision
    decision.reasons.append(
        f"official policy read: {facts.url} (sha256 {facts.sha256[:16]})")
    if not candidate.active:
        decision.status = "BLOCKED_POLICY"
        decision.reasons.append(
            f"program status is {candidate.program_status}; a closed, staged or "
            "unverified program is not worked")
        return decision
    if facts.no_program:
        decision.status = "BLOCKED_POLICY"
        decision.reasons.append(
            "the policy states there is no active program to work: "
            f"{facts.no_program_evidence}")
        return decision
    if facts.automation in ("SOURCE", "UNSPECIFIED"):
        decision.status = "BLOCKED_AUTOMATION"
        decision.reasons.append(
            "the policy restricts automated analysis of the source: "
            f"{facts.automation_evidence}")
        return decision
    if facts.automation == "LIVE":
        decision.reasons.append(
            "the policy restricts automated testing of live assets; source review "
            f"is unaffected ({facts.automation_evidence})")
    if not candidate.repos:
        decision.status = "NO_SOURCE"
        decision.reasons.append(
            "the scope names no source repository; deployment-only analysis is not "
            "automated, so there is nothing to read")
        return decision
    decision.status = "READY"
    if facts.automation == "LIVE" or not candidate.submission_permitted:
        decision.permission = "READ_ONLY_SOURCE_REVIEW"
        decision.mode = "source"
    else:
        decision.permission = "ACTIVE_TESTING"
        decision.mode = "active"
    decision.target = candidate.repos[0]
    decision.reasons.append(
        f"scope repository {candidate.repos[0]} may be cloned and read; "
        f"{len(candidate.repos)} repo(s) in scope")
    if not candidate.submission_permitted:
        decision.reasons.append(
            "submission and active testing are not permitted by the recorded "
            "participation facts; the run stops at a determination")
    if not facts.pays:
        decision.reasons.append(
            "the policy states no payout table; the gate cannot price a severity")
    if facts.scope_parse == "UNPARSED":
        decision.reasons.append(
            "the policy text's scope section did not parse into assets; the "
            "program's recorded scope is used, and the scope page was read")
    if facts.poc_standard:
        decision.reasons.append(
            "the program's document mentions a proof-of-concept requirement; its "
            "text is in the corpus")
    return decision
