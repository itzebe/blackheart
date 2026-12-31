"""Universal programme ingestion: any details in, one honest record out.

A mission should start from *whatever the programme publishes* -- a policy URL, a
pasted scope table, a repository, a list of deployed addresses, an archive, a
reward table, a submission email -- not from a hand-built registry entry. This
module accepts that bundle in one shape, fetches and hashes every document, and
produces an :class:`~blackheart.universal.record.EngagementRecord`.

The division of labour is deliberate:

* the **programme's own documents** are the authority. Scope, exclusions,
  restrictions, rewards and known issues are read from the policy text by the
  existing :class:`blackheart.program_intel.normalize.PolicyNormalizer`, so this
  module does not re-implement policy parsing and cannot disagree with the rest of
  the tool about what a policy says;
* the **operator's bundle** may *declare* structured facts the text does not
  spell out (a repository URL, an address with its chain id). Those are recorded
  at the confidence their form supports, and each one cites the bundle;
* anything neither source established is an **uncertainty**. It is never filled
  with a plausible default.

Authorization is treated more strictly than scope. A repository in scope is
authorized for **read-only source review** (that is what ``recruit`` grants, and
only when the policy does not forbid automated analysis of the source). A deployed
address is ``PASSIVE_ONLY`` unless the bundle explicitly marks it ``AUTHORIZED``
for active testing -- because reading a scope table is not the operator's consent
to send transactions.
"""

from __future__ import annotations

import hashlib
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Optional

from ..program_intel.normalize import PolicyNormalizer
from ..program_intel.policy import AssetClass
from ..recruit.assess import automation_restriction
from .record import (
    Confidence,
    EngagementRecord,
    ScopeItem,
    SourceRef,
    merge_scope,
)

__all__ = [
    "EngagementDecision",
    "IngestBundle",
    "ingest_bundle",
    "load_bundle",
    "render_decision",
]

#: A bundle is a plain dict; this names the keys the ingest understands.
BUNDLE_KEYS: tuple[str, ...] = (
    "program", "platform", "policy_urls", "policy_text", "documents",
    "repositories", "archives", "addresses", "scope", "exclusions",
    "restrictions", "rewards", "submission", "authorization", "known_issues",
    "notes", "engagement_id",
)

_READ_TIMEOUT = 25.0
_MAX_DOC_BYTES = 2_000_000


@dataclass
class IngestBundle:
    """The raw details of one programme, as an operator supplied them."""

    program: str
    platform: str = ""
    policy_urls: list[str] = field(default_factory=list)
    policy_text: str = ""
    documents: list[dict] = field(default_factory=list)     # {url|path|text, note}
    repositories: list[str] = field(default_factory=list)
    archives: list[str] = field(default_factory=list)
    addresses: list[dict] = field(default_factory=list)     # {address, chain_id, name}
    scope: list[str] = field(default_factory=list)
    exclusions: list[str] = field(default_factory=list)
    restrictions: list[str] = field(default_factory=list)
    rewards: dict = field(default_factory=dict)
    submission: dict = field(default_factory=dict)
    #: asset -> status. Only a status the operator states is recorded.
    authorization: dict = field(default_factory=dict)
    known_issues: list[str] = field(default_factory=list)
    notes: str = ""
    engagement_id: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "IngestBundle":
        if not isinstance(data, dict):
            raise TypeError("an ingest bundle must be a JSON object")
        program = str(data.get("program") or "").strip()
        if not program:
            raise ValueError("an ingest bundle must name the program")
        unknown = set(data) - set(BUNDLE_KEYS) - {"$schema", "comment"}
        if unknown:
            raise ValueError(f"unknown bundle key(s): {', '.join(sorted(unknown))}")
        def _list(key: str) -> list:
            value = data.get(key, [])
            if isinstance(value, str):
                return [value]
            return list(value or [])
        return cls(
            program=program,
            platform=str(data.get("platform") or ""),
            policy_urls=[str(u) for u in _list("policy_urls")],
            policy_text=str(data.get("policy_text") or ""),
            documents=list(data.get("documents") or []),
            repositories=[str(r) for r in _list("repositories")],
            archives=[str(a) for a in _list("archives")],
            addresses=list(data.get("addresses") or []),
            scope=[str(s) for s in _list("scope")],
            exclusions=[str(s) for s in _list("exclusions")],
            restrictions=[str(s) for s in _list("restrictions")],
            rewards=dict(data.get("rewards") or {}),
            submission=dict(data.get("submission") or {}),
            authorization=dict(data.get("authorization") or {}),
            known_issues=[str(k) for k in _list("known_issues")],
            notes=str(data.get("notes") or ""),
            engagement_id=str(data.get("engagement_id") or ""),
        )


def load_bundle(path: str | os.PathLike[str] | Path) -> IngestBundle:
    import json
    return IngestBundle.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


# --------------------------------------------------------------------------- #
# Reading documents
# --------------------------------------------------------------------------- #

def _default_read(url: str, *, timeout: float = _READ_TIMEOUT) -> str:
    """Fetch a public document over HTTPS. No key, no cookie, no redirect trick."""
    if not re.match(r"^https?://", url):
        raise ValueError(f"refusing a non-HTTP source: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "blackheart-universal/1"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        raw = response.read(_MAX_DOC_BYTES)
    return raw.decode("utf-8", "replace")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _slug(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "engagement"


def _address_kind(value: str) -> str:
    if re.match(r"^0x[0-9a-fA-F]{40}$", value):
        return "address"
    if re.match(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$", value):
        return "address"
    return "component"


@dataclass
class EngagementDecision:
    """Whether the ingested engagement may be worked, and why."""

    status: str                       # READY | BLOCKED_POLICY | BLOCKED_AUTOMATION | NO_SOURCE | INCOMPLETE
    reasons: list[str] = field(default_factory=list)
    permission: str = ""              # ACTIVE_TESTING | READ_ONLY_SOURCE_REVIEW | NONE
    active_testing: bool = False

    @property
    def ready(self) -> bool:
        return self.status == "READY"

    def to_dict(self) -> dict:
        return {"status": self.status, "reasons": list(self.reasons),
                "permission": self.permission, "active_testing": self.active_testing,
                "ready": self.ready}


def render_decision(decision: EngagementDecision) -> str:
    head = f"engagement: {decision.status}"
    if decision.permission:
        head += f" ({decision.permission})"
    return head + ("\n  " + "\n  ".join(decision.reasons) if decision.reasons else "")


# --------------------------------------------------------------------------- #
# Ingestion
# --------------------------------------------------------------------------- #

def ingest_bundle(bundle: IngestBundle | dict, *,
                  read: Optional[Callable[..., str]] = None,
                  engagement_id: str = "",
                  previous: Optional[EngagementRecord] = None
                  ) -> tuple[EngagementRecord, EngagementDecision]:
    """Turn a bundle into a sealed record and a fail-closed decision."""
    if isinstance(bundle, dict):
        bundle = IngestBundle.from_dict(bundle)
    reader = read or _default_read
    sources: list[SourceRef] = []
    uncertainties: list[str] = []
    scope_items: list[ScopeItem] = []
    policy_texts: list[tuple[str, str]] = []   # (url, text)

    # -- policy documents ------------------------------------------------ #
    for url in bundle.policy_urls:
        try:
            text = reader(url)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            sources.append(SourceRef("policy-url", url, status="error",
                                     note=f"{type(exc).__name__}: {exc}"))
            uncertainties.append(f"policy URL could not be read: {url} ({exc})")
            continue
        sources.append(SourceRef("policy-url", url, sha256=_sha256(text)))
        policy_texts.append((url, text))
    if bundle.policy_text.strip():
        sources.append(SourceRef("document", "bundle:policy_text",
                                 sha256=_sha256(bundle.policy_text)))
        policy_texts.append(("bundle:policy_text", bundle.policy_text))
    for doc in bundle.documents:
        url = str(doc.get("url") or doc.get("path") or "")
        inline = doc.get("text")
        note = str(doc.get("note") or "")
        if inline is not None:
            text = str(inline)
            sources.append(SourceRef("document", url or "bundle:inline",
                                     sha256=_sha256(text), note=note))
            policy_texts.append((url or "bundle:inline", text))
            continue
        if not url:
            continue
        try:
            text = reader(url)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            sources.append(SourceRef("document", url, status="error",
                                     note=f"{type(exc).__name__}: {exc}"))
            uncertainties.append(f"document could not be read: {url} ({exc})")
            continue
        sources.append(SourceRef("document", url, sha256=_sha256(text), note=note))
        policy_texts.append((url, text))

    # -- normalize the programme's own policy --------------------------- #
    normalized = None
    if policy_texts:
        url, text = max(policy_texts, key=lambda t: len(t[1]))
        normalizer = PolicyNormalizer()
        normalized = normalizer.normalize(text, program=bundle.program, source_url=url)
        uncertainties.extend(normalized.uncertainties)
        for entry in normalized.scope:
            in_scope = entry.classification is AssetClass.IN_SCOPE
            kind = _address_kind(entry.asset) if in_scope else "component"
            scope_items.append(ScopeItem(
                asset=entry.asset, kind=kind, in_scope=in_scope,
                confidence=Confidence.STATED, source=url,
                notes=entry.original_text[:200],
            ))
        for asset in normalized.out_of_scope_assets():
            scope_items.append(ScopeItem(asset=asset, kind=_address_kind(asset),
                                         in_scope=False, confidence=Confidence.STATED,
                                         source=url))
    else:
        uncertainties.append(
            "no policy document was supplied; scope and permission rest on the "
            "operator's bundle alone")

    # -- operator-declared structured facts ------------------------------ #
    for repo in bundle.repositories:
        kind = "archive" if re.search(r"\.(zip|tar|tgz|tar\.gz)$", repo) else "repository"
        scope_items.append(ScopeItem(repo, kind, True, Confidence.DERIVED,
                                     "bundle:repositories"))
        sources.append(SourceRef(kind, repo, status="declared"))
    for archive in bundle.archives:
        scope_items.append(ScopeItem(archive, "archive", True, Confidence.DERIVED,
                                     "bundle:archives"))
        sources.append(SourceRef("archive", archive, status="declared"))
    for item in bundle.addresses:
        if isinstance(item, str):
            address, chain_id, name = item, "", ""
        else:
            address = str(item.get("address") or "")
            chain_id = str(item.get("chain_id") or "")
            name = str(item.get("name") or "")
        if not address:
            continue
        label = f"{address}" + (f" ({name})" if name else "")
        scope_items.append(ScopeItem(label, "address", True, Confidence.DERIVED,
                                     "bundle:addresses",
                                     notes=f"chain_id={chain_id}" if chain_id else ""))
        sources.append(SourceRef("contract-address", address, status="declared",
                                 note=f"chain_id={chain_id}"))
    for asset in bundle.scope:
        scope_items.append(ScopeItem(asset, _address_kind(asset), True,
                                     Confidence.STATED, "bundle:scope"))

    exclusions = tuple(dict.fromkeys([*(normalized.out_of_scope_assets()
                                        if normalized else ()),
                                      *bundle.exclusions]))
    scope = merge_scope(scope_items)
    # An explicit exclusion wins for that asset. A policy that lists a component
    # under both headings is common (a repository in scope, one contract inside
    # it excluded); reading only the in-scope line is the unsafe direction.
    excluded_names = {e.casefold() for e in exclusions}
    if excluded_names:
        scope = tuple(replace(i, in_scope=False) if i.asset.casefold() in excluded_names
                      else i for i in scope)

    # -- authorization (strict) ------------------------------------------ #
    automation_scope, automation_evidence = ("", "")
    if normalized is not None:
        automation_scope, automation_evidence = automation_restriction(
            normalized.source_text)
    restrictions = list(normalized.testing_restrictions) if normalized else []
    restrictions.extend(bundle.restrictions)
    restrictions = [r for r in dict.fromkeys(restrictions) if r]

    authorization: dict[str, str] = {}
    basis: list[str] = []
    for asset, status in bundle.authorization.items():
        if status not in ("AUTHORIZED", "PASSIVE_ONLY", "OUT_OF_SCOPE", "UNKNOWN"):
            uncertainties.append(
                f"authorization status '{status}' for '{asset}' is not one of "
                f"AUTHORIZED/PASSIVE_ONLY/OUT_OF_SCOPE/UNKNOWN; ignored")
            continue
        authorization[asset] = status
        basis.append(f"{asset}: {status} (operator)")
    for scope_item in scope:
        if not scope_item.in_scope or scope_item.asset in authorization:
            continue
        if scope_item.kind in ("repository", "archive"):
            if automation_scope == "SOURCE":
                authorization[scope_item.asset] = "PASSIVE_ONLY"
                basis.append(f"{scope_item.asset}: PASSIVE_ONLY (policy forbids "
                             f"automated source analysis: {automation_evidence})")
            else:
                authorization[scope_item.asset] = "AUTHORIZED"
                basis.append(f"{scope_item.asset}: AUTHORIZED for read-only source "
                             f"review (in scope; no source-analysis ban found)")
        elif scope_item.kind == "address":
            authorization[scope_item.asset] = "PASSIVE_ONLY"
            basis.append(f"{scope_item.asset}: PASSIVE_ONLY (in scope; active testing "
                         f"needs explicit operator authorization)")

    # -- rewards / submission / known issues ----------------------------- #
    rewards = dict(bundle.rewards)
    if normalized is not None and normalized.payouts and not rewards:
        rewards = dict(normalized.payouts)
    submission = dict(bundle.submission)
    facts: dict[str, Any] = {
        "policy_verified": bool(normalized and normalized.is_verified()),
        "policy_sections": list(normalized.sections) if normalized else [],
        "severity_definitions": dict(normalized.severity_definitions) if normalized else {},
        "minimum_severity": (normalized.minimum_severity.value
                             if normalized else "unknown"),
        "rate_limits": list(normalized.rate_limits) if normalized else [],
        "poc_standard": normalized.poc_standard if normalized else "",
        "special_conditions": list(normalized.special_conditions) if normalized else [],
        "scope_effective_from": normalized.scope_effective_from if normalized else "",
        "staged_components": list(normalized.staged_components) if normalized else [],
        "known_issues": list(bundle.known_issues)
        + (list(normalized.known_issues) if normalized else []),
        "automation_restriction": automation_scope,
        "automation_evidence": automation_evidence,
        "authorization_basis": basis,
    }

    eid = engagement_id or bundle.engagement_id or _slug(bundle.program)
    record = EngagementRecord(
        engagement_id=eid, program=bundle.program, platform=bundle.platform,
        sources=tuple(sources), scope=scope, exclusions=exclusions,
        restrictions=tuple(restrictions), rewards=rewards,
        submission=submission, authorization=authorization, facts=facts,
        uncertainties=tuple(dict.fromkeys(uncertainties)),
    ).seal()
    if previous is not None and previous.engagement_id == eid:
        # A re-ingest of the same programme is a *new version* of the same
        # immutable record, chained to the one it supersedes, with the fields that
        # moved named. An unchanged policy stays at the same digest, so "nothing
        # changed" is an answer rather than a new id.
        if previous.verify() and record.digest != previous.digest:
            record = previous.evolve(
                program=bundle.program, platform=bundle.platform,
                sources=tuple(sources), scope=scope, exclusions=exclusions,
                restrictions=tuple(restrictions), rewards=rewards,
                submission=submission, authorization=authorization, facts=facts,
                uncertainties=tuple(dict.fromkeys(uncertainties)))

    decision = _decide(record)
    return record, decision


def _decide(record: EngagementRecord) -> EngagementDecision:
    """Fail closed: a policy that could not be read is not a permission."""
    reasons: list[str] = []
    facts = record.facts
    automation = facts.get("automation_restriction", "")

    if not facts.get("policy_verified"):
        return EngagementDecision(
            "BLOCKED_POLICY",
            ["BLOCKED -- OFFICIAL BOUNTY POLICY NOT VERIFIED",
             "no readable policy document with a source URL and hash was supplied"],
            permission="NONE")
    if automation in ("SOURCE", "UNSPECIFIED"):
        return EngagementDecision(
            "BLOCKED_AUTOMATION",
            [f"the policy forbids automated analysis of the source: "
             f"{facts.get('automation_evidence', '')}"],
            permission="NONE")
    if not record.repositories and not record.addresses:
        return EngagementDecision(
            "NO_SOURCE",
            ["the scope names no repository, archive or address this run can read"],
            permission="NONE")
    if not record.authorized_assets:
        return EngagementDecision(
            "INCOMPLETE",
            ["no asset reached AUTHORIZED; nothing may be executed"],
            permission="NONE")

    reasons.append(f"{len(record.repositories)} repository/archive and "
                   f"{len(record.addresses)} address asset(s) in scope")
    if automation == "LIVE":
        reasons.append("the policy restricts automated testing of live assets; "
                       "source review only")
    reasons.append(f"{len(record.uncertainties)} uncertaint(ies) recorded; see the record")
    active = any(status == "AUTHORIZED" for asset, status in record.authorization.items()
                 if any(i.asset == asset and i.kind == "address" for i in record.scope))
    permission = (
        "READ_ONLY_SOURCE_REVIEW" if automation == "LIVE" or not active
        else "ACTIVE_TESTING")
    return EngagementDecision("READY", reasons, permission=permission,
                              active_testing=active)
