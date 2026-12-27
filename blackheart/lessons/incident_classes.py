"""The live incident-class ledger: what the world exploited, and what we can model.

``blackheart lessons incidents`` reads a public, keyless incident feed --
DeFiLlama's ``/hacks`` JSON, ~1.4k dated records, each carrying a
``classification`` and a ``technique`` -- and gives **every** technique one of
four dispositions:

``MODELLED``
    a modelled objective category covers it. The class is resolved through the
    same vocabulary the tactic corpus uses (:func:`tactics.extract.category_for`),
    tried on the technique first and then on the incident's own description, so
    the answer comes from the write-up and never from a guess.
``VOCABULARY_GAP``
    contract-shaped, but no category matched. The class is ours and the *words*
    are missing: a fix to the signal table, not a new model.
``NOT_A_CONTRACT_MODEL``
    not a contract state machine at all -- a stolen key, a phishing page, a
    hijacked DNS, a supply-chain compromise. Declared and counted, never
    silently dropped, because no source-level invariant expresses it.
``UNCLASSIFIED``
    no disposition. **The command exits 2.** An incident the engine cannot place
    is either a vocabulary gap or a declared out-of-scope class; a blank is a lie
    about what the engine knows.

This is the instrument that keeps the class taxonomy honest against reality. A
class list written once goes stale in months; a feed read every day does not. It
adds no engine and never probes a target: an incident is a lead about the
taxonomy, never a finding.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from ..tactics.extract import category_for
from ..tactics.feeds import FeedCache, fetch, SOURCE_UNAVAILABLE

#: Keyless, public, and a document a reader can re-fetch.
HACKS_URL = "https://api.llama.fi/hacks"

MODELLED = "MODELLED"
VOCABULARY_GAP = "VOCABULARY_GAP"
NOT_A_CONTRACT_MODEL = "NOT_A_CONTRACT_MODEL"
UNCLASSIFIED = "UNCLASSIFIED"
DISPOSITIONS = (MODELLED, VOCABULARY_GAP, NOT_A_CONTRACT_MODEL, UNCLASSIFIED)

#: Shapes no contract model can express, with the reason each is declared out of
#: scope and the taxonomy's own ``belongs_to`` kind (``OUT_OF_SCOPE_KINDS``). The
#: kind is what lets the bug-class ledger check that it *declares* this class
#: instead of merely tolerating it. This list is doctrine, not a guess: a stolen
#: key signs a *valid* transaction, so every guard the source has is satisfied.
OFF_CHAIN: tuple[tuple[str, str, str], ...] = (
    ("private key", "a stolen key signs a valid transaction; every source guard passes", "infrastructure"),
    ("key compromised", "a compromised key signs a valid transaction", "infrastructure"),
    ("hot wallet", "the hot wallet's key is the authority; a theft of it is not a code defect", "infrastructure"),
    ("key leaked", "the authority was leaked, not bypassed", "infrastructure"),
    ("weak key", "the key's entropy is the defect, and it is not in the contract", "infrastructure"),
    ("deployer key", "the deployer's key is the authority", "infrastructure"),
    ("validator key", "validator control is infrastructure, not contract code", "infrastructure"),
    ("api key", "an off-chain credential, not a contract state", "infrastructure"),
    ("phishing", "the user is induced to sign; the contract behaved as written", "social-engineering"),
    ("dns", "the name resolves elsewhere; no contract ran", "infrastructure"),
    ("frontend", "the interface was replaced; the contract is unchanged", "infrastructure"),
    ("malware", "the signing device is compromised", "infrastructure"),
    ("supply chain", "a dependency or build was replaced, not the contract logic", "infrastructure"),
    ("impersonation scam", "a look-alike project, not this code", "social-engineering"),
    ("social engineering", "a human was deceived, not a guard bypassed", "social-engineering"),
    ("rug", "the operator's own withdrawal; the authority acted as designed", "centralization"),
    ("backdoor", "a deliberately planted path: a trust finding, not an unprivileged one", "centralization"),
    ("exit scam", "the operator left with the funds", "centralization"),
    ("social account", "a social-media account was taken over; no contract ran", "social-engineering"),
    ("account takeover", "an off-chain account was taken over", "social-engineering"),
    ("market maker bot", "a third-party bot's own strategy was exploited", "market-structure"),
    ("database", "a database was breached; the contract ran as written", "infrastructure"),
    ("cdn", "a delivery network was compromised", "infrastructure"),
    ("brute for", "the key's entropy was the defect, not the code", "infrastructure"),
    ("address poisoning", "a look-alike address deceived the signer", "social-engineering"),
    ("blind signing", "the signer could not see what they approved", "social-engineering"),
    ("compiler", "a compiler miscompilation is not visible in the source the model reads", "infrastructure"),
)

#: Words that make a technique contract-shaped: the class is one the engine
#: models, and only the phrase is unknown. Multi-word or technical only, so a
#: generic English word never carries the claim.
CONTRACT_SHAPED: tuple[str, ...] = (
    "accounting", "logic", "call", "swap", "mint", "oracle", "reentran",
    "signature", "approval", "allowance", "proof", "proposal", "deposit",
    "withdraw", "share", "price", "collateral", "debt", "liquidity", "bridge",
    "proxy", "upgrade", "input", "parameter", "validation", "rounding",
    "arithmetic", "overflow", "rebase", "fee", "reward", "stake", "vote",
)


@dataclass(frozen=True)
class TechniqueRow:
    """One technique from the feed, with the disposition the engine gives it."""

    technique: str
    disposition: str
    category: str = ""
    reason: str = ""
    incidents: int = 0
    amount: float = 0.0

    @property
    def placeable(self) -> bool:
        return self.disposition != UNCLASSIFIED

    def to_dict(self) -> dict[str, Any]:
        return {"technique": self.technique, "disposition": self.disposition,
                "category": self.category, "reason": self.reason,
                "incidents": self.incidents, "amount": round(self.amount, 2)}


@dataclass
class IncidentClassReport:
    rows: list[TechniqueRow] = field(default_factory=list)
    incidents: int = 0
    source: str = ""
    retrieved_at: str = ""
    unavailable: str = ""

    @property
    def unclassified(self) -> tuple[TechniqueRow, ...]:
        return tuple(r for r in self.rows if r.disposition == UNCLASSIFIED)

    def by(self, disposition: str) -> tuple[TechniqueRow, ...]:
        return tuple(r for r in self.rows if r.disposition == disposition)

    def mass(self, disposition: str) -> int:
        """Incidents carrying a technique with this disposition."""
        return sum(r.incidents for r in self.by(disposition))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "retrieved_at": self.retrieved_at,
            "incidents": self.incidents,
            "techniques": len(self.rows),
            "dispositions": {d: {"techniques": len(self.by(d)), "incidents": self.mass(d)}
                             for d in DISPOSITIONS},
            "rows": [r.to_dict() for r in self.rows],
            "unclassified": [r.technique for r in self.unclassified],
            "unavailable": self.unavailable,
            "note": ("an UNCLASSIFIED technique is a gap with exit 2: the engine "
                     "cannot say whether it is a class it lacks the words for or "
                     "one no contract model can express"),
        }


def classify_technique(technique: str, description: str = "") -> tuple[str, str, str]:
    """``(disposition, category, reason)`` for one technique.

    Order matters: the off-chain list is checked first, because "key leaked via
    infrastructure" contains the word "leak" and would otherwise be filed as
    source disclosure -- a misclassification that hides a declared out-of-scope
    class behind a modelled one.
    """
    text = f"{technique} {description}".lower()
    for needle, reason, _kind in OFF_CHAIN:
        if needle in text:
            return NOT_A_CONTRACT_MODEL, "", reason
    category = category_for(technique) or category_for(description)
    if category:
        return MODELLED, category, ""
    if any(word in text for word in CONTRACT_SHAPED):
        return (VOCABULARY_GAP, "",
                "contract-shaped, and no modelled class matched the words: the "
                "signal table is missing this phrase")
    return UNCLASSIFIED, "", "no disposition: the engine cannot place this technique"


def off_chain_kind(technique: str, description: str = "") -> str:
    """The taxonomy ``belongs_to`` kind for an out-of-scope technique, or ``""``.

    The bug-class ledger declares each out-of-scope class by kind; this is how a
    technique is matched to that declaration, so an incident the engine will not
    model is still *counted* against a row that says so.
    """
    text = f"{technique} {description}".lower()
    for needle, _reason, kind in OFF_CHAIN:
        if needle in text:
            return kind
    return ""


def ledger(records: Iterable[dict[str, Any]], *, source: str = HACKS_URL,
           retrieved_at: str = "") -> IncidentClassReport:
    """Group the feed's records by technique and dispose of each one."""
    counts: dict[str, int] = {}
    amounts: dict[str, float] = {}
    description: dict[str, str] = {}
    total = 0
    for record in records:
        total += 1
        technique = str(record.get("technique") or "").strip()
        if not technique or technique.lower() == "unknown":
            continue
        counts[technique] = counts.get(technique, 0) + 1
        try:
            amounts[technique] = amounts.get(technique, 0.0) + float(record.get("amount") or 0)
        except (TypeError, ValueError):
            amounts[technique] = amounts.get(technique, 0.0)
        if technique not in description:
            description[technique] = str(record.get("description") or "")
    rows = []
    for technique, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        disposition, category, reason = classify_technique(technique, description[technique])
        rows.append(TechniqueRow(technique=technique, disposition=disposition,
                                 category=category, reason=reason,
                                 incidents=count, amount=amounts.get(technique, 0.0)))
    return IncidentClassReport(rows=rows, incidents=total, source=source,
                               retrieved_at=retrieved_at or
                               time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


def fetch_hacks(url: str = HACKS_URL, *, cache_dir: Optional[os.PathLike | str] = None,
                offline: bool = False, timeout: float = 30.0) -> tuple[str, list[dict], str]:
    """``(status, records, detail)``; a body that is not a JSON list is unavailable."""
    root = cache_dir or (os.path.expanduser("~/.blackheart") + "/cache")
    status, body, detail = fetch(url, FeedCache(root), timeout=timeout, offline=offline)
    if status == SOURCE_UNAVAILABLE:
        return status, [], detail
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return SOURCE_UNAVAILABLE, [], "the incident feed was not JSON"
    if not isinstance(payload, list):
        return SOURCE_UNAVAILABLE, [], "the incident feed was not a JSON list"
    return status, [r for r in payload if isinstance(r, dict)], detail


def read_ledger(url: str = HACKS_URL, *, cache_dir: Optional[os.PathLike | str] = None,
                offline: bool = False) -> IncidentClassReport:
    """Fetch the feed and dispose of every technique in it."""
    status, records, detail = fetch_hacks(url, cache_dir=cache_dir, offline=offline)
    if status == SOURCE_UNAVAILABLE:
        return IncidentClassReport(source=url, unavailable=detail,
                                   retrieved_at=time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                              time.gmtime()))
    return ledger(records, source=url)


def render(report: IncidentClassReport) -> str:
    if report.unavailable:
        return (f"SOURCE_UNAVAILABLE: {report.source}: {report.unavailable}\n"
                "the class ledger was not read, so nothing is known about it")
    lines = [
        f"incident-class ledger: {report.incidents} incident(s) from {report.source}",
        f"retrieved {report.retrieved_at}",
        "",
        f"{len(report.rows)} technique(s): "
        + ", ".join(f"{d} {len(report.by(d))}" for d in DISPOSITIONS),
        "incident mass: "
        + ", ".join(f"{d} {report.mass(d)}" for d in DISPOSITIONS if report.by(d)),
    ]
    for disposition in DISPOSITIONS:
        rows = report.by(disposition)
        if not rows:
            continue
        lines.append("")
        lines.append(f"## {disposition}")
        for row in rows:
            if disposition == MODELLED:
                lines.append(f"  {row.incidents:5}  {row.technique[:44]:46} -> {row.category}")
            else:
                lines.append(f"  {row.incidents:5}  {row.technique[:44]:46} {row.reason}")
    if report.unclassified:
        lines.append("")
        lines.append("UNCLASSIFIED: the engine cannot place "
                     f"{len(report.unclassified)} technique(s); this is a gap, not a pass")
    return "\n".join(lines)
