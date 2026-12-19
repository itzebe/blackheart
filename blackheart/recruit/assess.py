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

The decision records both permissions. ``READ_ONLY_SOURCE_REVIEW`` is granted by
:func:`assess` when the policy allows it. ``ACTIVE_TESTING`` is copied from the
program's own participation facts and is never exercised by this package.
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

#: A scope entry that names something workable: a URL, an address, a hostname
#: (including a wildcard or a path: ``*.cleanshot.cloud/*``) or an ``owner/name``
#: repository. Page furniture ("Added on", a date, a heading) fails this, which
#: is how an unparseable scope section is detected instead of being read as a
#: list of assets.
_ASSET_LIKE = re.compile(
    r"^(?:https?://\S+|0x[0-9a-fA-F]{40}|"
    r"(?:\*\.)?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?:/\S*)?|"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")

#: A scope line often names two assets in one sentence ("app.x.com and
#: api.x.com"). Splitting is only safe when every part is itself asset-like.
_ASSET_SPLIT = re.compile(r"\s+and\s+|,\s*", re.IGNORECASE)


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
    documents: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def pays(self) -> bool:
        return bool(self.payouts or self.severity)

    @property
    def scope_assets(self) -> list[str]:
        """Scope entries that name a URL, address, host or repository.

        A line that names two assets ("app.x.com and api.x.com") is split when
        every part stands on its own; a prose line ("the Slack and Teams apps")
        is not, because neither half is an asset.
        """
        out: list[str] = []
        for entry in self.scope:
            parts = [p.strip() for p in _ASSET_SPLIT.split(entry) if p.strip()]
            if len(parts) > 1 and all(asset_like(p) for p in parts):
                out.extend(parts)
            elif asset_like(entry):
                out.append(entry.strip())
        return out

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
                "a decision to read source is not an authorization to test or "
                "submit; a source-only run is POTENTIALLY PAYABLE at best"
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
        if facts.scope_assets:
            decision.reasons.append(
                "the scope names no source repository; it names live assets "
                f"({', '.join(facts.scope_assets[:4])}), so the web surface is the "
                "target: `blackheart engage target add --address URL` then "
                "`blackheart web-probe` under an authorization record")
        elif facts.scope:
            decision.reasons.append(
                "the scope names no source repository and no machine-readable "
                f"asset; it is published in prose ({len(facts.scope)} entr"
                f"{'y' if len(facts.scope) == 1 else 'ies'}), so the operator must "
                "name the URL it describes before `blackheart engage target add "
                "--address URL` and `blackheart web-probe` can run")
        else:
            decision.reasons.append(
                "the scope names no source repository and no live asset; there is "
                "nothing to read")
        return decision
    decision.status = "READY"
    decision.permission = "READ_ONLY_SOURCE_REVIEW"
    decision.mode = "source"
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
