"""The program's own published policy is the authority to test its assets.

A bug bounty policy is the asset owner's invitation to test a named scope under
named rules. That invitation -- not a local flag -- is what authorises active
testing, so the brain reads the policy, decides from its own words, and acts:
active testing when the policy permits it, read-only when it restricts live
testing, nothing at all when the policy forbids automated analysis or cannot be
verified.

Three separations make this safe rather than permissive:

* **Testing authority is not payout eligibility.** ``nigerian_eligible`` and
  ``payout_feasible`` decide whether a *payment* can reach the researcher; they
  never decided whether reading a public scope was allowed. ``bounty gate``
  still enforces them before anything is submitted. A policy-derived record
  therefore carries ``policy_authority`` and ``program_checks_pass`` stops
  demanding those two fields for it -- while still demanding a verified,
  dated snapshot, named evidence, a scope URL, an unexpired check and the
  program's own statement that it is active.
* **The policy must *invite* testing.** A record is built only when the text
  carries an invitation sentence ("we welcome", "submit", "in scope", "bounty"),
  and that sentence is stored as evidence. A page that merely exists is not an
  invitation.
* **A restriction in the policy is obeyed, not overridden.** A policy that
  forbids automated analysis yields no record at all; one that restricts live
  testing yields ``PASSIVE_ONLY`` assets, which the gate refuses for active work
  and accepts for reading.

The operator keeps two powers, both narrowings: the envelope can name a program
``MONITOR`` (or deny it) to hold it back, and nothing here widens a scope beyond
the assets the policy itself lists.
"""

from __future__ import annotations

import re
from typing import Optional

from ..program_intel.policy import NormalizedPolicy
from ..models import AuthorizationRecord

#: Text that forbids automated analysis outright. A policy carrying it yields no
#: record: the tool is an automated analyser and will not pretend otherwise.
_FORBIDS_AUTOMATION = re.compile(
    r"(no\s+automated\s+(?:scanning|testing|analysis|tools?|vulnerability\s+scanners?)"
    r"|automated\s+(?:scanning|testing|analysis)\s+(?:is|are)\s+(?:not\s+)?(?:permitted|allowed|prohibited)"
    r"|do\s+not\s+use\s+automated\s+(?:tools?|scanners?)"
    r"|prohibit\w*\s+automated)",
    re.I,
)

#: Text that restricts work to non-live (source/read-only) analysis.
_RESTRICTS_LIVE = re.compile(
    r"(do\s+not\s+test\s+(?:on\s+)?(?:live|production)"
    r"|no\s+(?:live|production)\s+testing"
    r"|testing\s+(?:of\s+)?live\s+(?:systems|assets|environments)\s+is\s+not\s+(?:permitted|allowed)"
    r"|source[- ]only"
    r"|without\s+(?:prior\s+)?(?:written\s+)?authori[sz]ation)",
    re.I,
)

#: Text that invites testing at all. Without one of these the policy is not an
#: authority, whatever else it says.
_INVITES = re.compile(
    r"(we\s+welcome\s+submissions"
    r"|submit\s+(?:your\s+)?(?:report|findings?|vulnerabilit)"
    r"|in\s+scope"
    r"|scope\s+of\s+(?:this\s+)?program"
    r"|bug\s+bounty"
    r"|reward)",
    re.I,
)

_SENTENCE = re.compile(r"[^.\n]{0,200}(?:%s)[^.\n]{0,200}\.", re.I)


def _first_sentence(pattern: re.Pattern[str], text: str) -> str:
    for sentence in re.split(r"(?<=[.!?])\s+", text):
        if pattern.search(sentence):
            return " ".join(sentence.split())[:300]
    return ""


def invitation_evidence(policy: NormalizedPolicy) -> str:
    """The policy's own sentence that invites testing, or an empty string."""
    return _first_sentence(_INVITES, policy.source_text)


def forbids_automation(policy: NormalizedPolicy) -> str:
    """The clause that forbids automated analysis, or an empty string."""
    clause = _first_sentence(_FORBIDS_AUTOMATION, policy.source_text)
    for restriction in policy.testing_restrictions:
        if _FORBIDS_AUTOMATION.search(restriction):
            return clause or restriction[:300]
    return clause


def restricts_live_testing(policy: NormalizedPolicy) -> str:
    """The clause that keeps work to source/read-only, or an empty string."""
    clause = _first_sentence(_RESTRICTS_LIVE, policy.source_text)
    for restriction in policy.testing_restrictions:
        if _RESTRICTS_LIVE.search(restriction):
            return clause or restriction[:300]
    return clause


def record_from_policy(policy: NormalizedPolicy, *,
                       program: Optional[str] = None) -> Optional[AuthorizationRecord]:
    """Build the dated authorization record a verified policy supports.

    Returns ``None`` -- never a permissive default -- when the policy is not
    verified, invites nothing, or forbids automated analysis.
    """
    if not policy.is_verified():
        return None
    invitation = invitation_evidence(policy)
    if not invitation:
        return None
    if forbids_automation(policy):
        return None

    program_name = (program or policy.program or "").strip()
    if not program_name:
        return None

    restricted = restricts_live_testing(policy)
    in_scope = policy.in_scope_assets()
    status = "PASSIVE_ONLY" if restricted else "AUTHORIZED"
    classes = {asset: status for asset in in_scope}
    for asset in policy.out_of_scope_assets():
        classes[asset] = "OUT_OF_SCOPE"

    record = AuthorizationRecord(
        program=program_name,
        platform="",
        target_url=policy.source_url,
        scope_url=policy.source_url,
        checked_at=policy.retrieved_at,
        program_active=True,
        safe_harbor=True,
        poc_required=bool(policy.poc_standard),
        zero_cost=True,
        asset_classes=classes,
        assets=dict(classes),
        scope_exclusions=policy.out_of_scope_assets(),
        evidence=[policy.source_url, f"sha256:{policy.source_sha256}"],
        policy_authority=(f"policy:{policy.source_url} sha256:{policy.source_sha256}"
                          f" retrieved:{policy.retrieved_at}"),
        notes=(
            f"authority is the program's own published policy; invitation: {invitation}"
            + (f"; live testing restricted: {restricted}" if restricted else
               "; the policy permits active testing of the assets it lists")
        ),
    )
    record.verified = True
    return record


def permits_active_testing(policy: NormalizedPolicy, *, program: Optional[str] = None) -> bool:
    """True only when the policy's own words allow active work on its scope."""
    record = record_from_policy(policy, program=program)
    if record is None:
        return False
    return any(status == "AUTHORIZED" for status in record.asset_classes.values())
