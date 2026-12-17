"""Early target discovery: find a new protocol before the crowd does.

The watchtower (:mod:`blackheart.watch.cycle`) answers "did a target I already
know about change?". That is the wrong question when the losses come from
arriving late: by the time a program trends on social media, dozens of
researchers are already on it. This module answers the earlier question:

    which *new* codebases, protocols and programs just appeared in public, and
    which of them are worth opening first?

It is a **discovery** layer, not a search engine. It reads public signals that
exist before a target is popular -- a protocol's first listing, a repository's
creation, an audit contest's announcement, an operator-supplied feed -- and
turns each into a :class:`Candidate`. It then deduplicates against the existing
watchlist and a durable ledger, and ranks the genuinely new ones with explicit,
explainable components.

Three rules are load-bearing and are enforced in code, not by a model:

* **A candidate is a lead, never a finding.** Nothing here reproduces, tests or
  exploits a target. Every record's verdict is ``CANDIDATE``.
* **A candidate is never an authorization.** Each candidate carries an
  ``authorization`` hint (``contest_rules``, ``policy_required`` or
  ``operator_only``) that only says what must be checked next. It never sets a
  participation gate.
* **A failed source is a gap, never "nothing new".** If a feed cannot be read,
  the report says so and exits non-zero; it never presents an unread source as a
  clean sweep.

Ranking is **prioritisation metadata only**. It orders work; it never decides
eligibility, severity or payout. The bounty gate
(:mod:`blackheart.bounty.gate`) remains the only authority on those.

Network access is injected (``fetch_text``) and off by default, so the suite is
offline and deterministic. The two live sources shipped here were verified
against the real endpoints:

* ``https://api.llama.fi/protocols`` -- keyless, lists every protocol with
  ``listedAt`` (first-seen time) and ``tvl``.
* ``https://api.github.com/search/repositories`` -- keyless (rate-limited) or
  with ``GITHUB_TOKEN``, returns repositories with ``created_at`` and
  ``language``.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote

from ..chainedlog import ChainedLog
from ..models import utcnow
from ..noise import paced
from ..scan.packs import SUPPORTED_LANGUAGES
from .registry import Target, load_registry

__all__ = [
    "KINDS",
    "AUTHORIZATIONS",
    "STATUSES",
    "SUPPORTED_LANGUAGES",
    "DiscoveryError",
    "Candidate",
    "CandidateRecord",
    "SourceSpec",
    "DiscoveryConfig",
    "DiscoveryReport",
    "RegistryIndex",
    "CandidateLedger",
    "DEFAULT_SOURCES",
    "parse_defillama",
    "parse_github",
    "parse_feed",
    "parse_rss",
    "score_candidate",
    "run_discovery",
    "render_discovery",
    "write_discovery",
    "canonical_repo",
    "slugify",
]

#: What a discovered thing is. ``audit_contest`` is the earliest venue: the code
#: is fresh, the findings are unpublished, and the contest rules already permit
#: review.
KINDS = ("audit_contest", "bug_bounty", "deployment", "protocol", "repository")

#: What must be checked before any work. Never a permission by itself.
AUTHORIZATIONS = ("contest_rules", "policy_required", "operator_only")

STATUSES = ("NEW", "SEEN", "REGISTERED")

#: Newer kinds win when the same identity appears on more than one feed.
_KIND_PRIORITY = {
    "audit_contest": 4,
    "bug_bounty": 3,
    "deployment": 2,
    "protocol": 1,
    "repository": 0,
}

#: GitHub spells some languages differently from the scan packs.
_LANGUAGE_ALIASES = {
    "rust": "Rust/Substrate",
    "typescript": "JavaScript/TypeScript",
    "javascript": "JavaScript/TypeScript",
    "c": "C/C++",
    "c++": "C/C++",
    "c#": "C#",
    "objective-c++": "Objective-C",
    "shell": "",
    "html": "",
    "css": "",
}

_USER_AGENT = "blackheart-early-discovery/1.0 (+https://github.com/itzebe/blackheart)"
_MAX_BYTES = 16_000_000
_GITHUB_SEARCH = "https://api.github.com/search/repositories"


class DiscoveryError(ValueError):
    """A source could not be read or parsed."""


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def slugify(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(value).lower()).strip("-")


def canonical_repo(value: str) -> str:
    """Reduce a GitHub URL or ``owner/name`` to a lowercase ``owner/name``."""
    s = str(value).strip()
    s = re.sub(r"^https?://(www\.)?github\.com/", "", s, flags=re.I)
    s = re.sub(r"^git@github\.com:", "", s)
    s = re.sub(r"\.git$", "", s).rstrip("/")
    parts = [p for p in s.split("/") if p]
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}".lower()
    return s.lower()


def _parse_time(value: Any) -> Optional[datetime]:
    """Parse an epoch, ISO-8601 or RFC-2822 timestamp into an aware UTC time."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if re.fullmatch(r"\d{9,}", text):
        try:
            return datetime.fromtimestamp(float(text), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso)
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except ValueError:
        pass
    try:
        from email.utils import parsedate_to_datetime

        dt = parsedate_to_datetime(text)
        if dt is None:
            return None
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (TypeError, ValueError, IndexError):
        return None


def _age_days(created_at: str, now: datetime) -> Optional[float]:
    dt = _parse_time(created_at)
    if dt is None:
        return None
    return max(0.0, (now - dt).total_seconds() / 86400.0)


def _normalize_language(value: str) -> str:
    if not value:
        return ""
    key = value.strip().lower()
    if key in _LANGUAGE_ALIASES:
        return _LANGUAGE_ALIASES[key]
    for name in SUPPORTED_LANGUAGES:
        if name.lower() == key:
            return name
    return ""


def _is_scannable(languages: Iterable[str]) -> bool:
    return any(lang in SUPPORTED_LANGUAGES for lang in languages)


def _get(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] not in (None, ""):
            return record[key]
    return None


def _reject(source: str, reason: str, record: Any) -> dict[str, Any]:
    return {"source": source, "reason": reason, "record": record}


# --------------------------------------------------------------------------- #
# The candidate model
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Candidate:
    """One newly seen target, as a lead that still needs an authorization check."""

    source: str
    source_id: str
    name: str
    kind: str
    url: str = ""
    venue: str = ""
    created_at: str = ""
    deadline: str = ""
    tvl_usd: float = 0.0
    languages: tuple[str, ...] = ()
    policy_url: str = ""
    repo_url: str = ""
    address: str = ""
    chain_id: int = 0
    authorization: str = "operator_only"
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise DiscoveryError(f"unknown kind {self.kind!r}")
        if self.authorization not in AUTHORIZATIONS:
            raise DiscoveryError(f"unknown authorization {self.authorization!r}")
        if not self.source or not self.source_id or not self.name:
            raise DiscoveryError("candidate needs source, source_id and name")

    @property
    def dedupe_key(self) -> str:
        return f"{self.source}:{self.source_id}"

    @property
    def identity_keys(self) -> tuple[str, ...]:
        """Keys that make this the *same* target seen on another feed."""
        keys: list[str] = []
        if self.repo_url:
            keys.append("repo:" + canonical_repo(self.repo_url))
        if self.address and self.chain_id:
            keys.append(f"address:{self.chain_id}:{self.address.lower()}")
        if self.kind in ("audit_contest", "bug_bounty", "protocol"):
            keys.append("protocol:" + slugify(self.name))
        keys.append("candidate:" + self.dedupe_key)
        return tuple(keys)

    def age_days(self, now: Optional[datetime] = None) -> Optional[float]:
        return _age_days(self.created_at, now or datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "source_id": self.source_id,
            "name": self.name,
            "kind": self.kind,
            "url": self.url,
            "venue": self.venue,
            "created_at": self.created_at,
            "deadline": self.deadline,
            "tvl_usd": self.tvl_usd,
            "languages": list(self.languages),
            "policy_url": self.policy_url,
            "repo_url": self.repo_url,
            "address": self.address,
            "chain_id": self.chain_id,
            "authorization": self.authorization,
            "dedupe_key": self.dedupe_key,
            "verdict": "CANDIDATE",
        }


@dataclass(frozen=True)
class CandidateRecord:
    candidate: Candidate
    status: str
    rank: int
    reasons: tuple[str, ...] = ()
    first_seen: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.candidate.to_dict(),
            "status": self.status,
            "rank": self.rank,
            "rank_reasons": list(self.reasons),
            "first_seen": self.first_seen,
        }


# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class SourceSpec:
    """One feed to read. ``url`` may be empty for the built-in GitHub search."""

    source: str
    url: str = ""
    kind: str = ""
    venue: str = ""
    authorization: str = ""
    mapping: dict[str, str] = field(default_factory=dict)
    url_prefix: str = ""
    max_age_days: int = 0
    min_tvl_usd: float = 0.0
    enabled: bool = True


#: The sources verified against their live endpoints. An operator can add
#: generic JSON or RSS feeds for contest platforms without this module guessing
#: an API that does not exist.
DEFAULT_SOURCES: tuple[SourceSpec, ...] = (
    SourceSpec("defillama", "https://api.llama.fi/protocols"),
    SourceSpec("github", ""),
    SourceSpec(
        "sherlock", "https://audits.sherlock.xyz/api/contests",
        kind="bug_bounty", venue="sherlock", authorization="policy_required",
        mapping={"name": "title", "url": "id", "created_at": "starts_at",
                 "deadline": "ends_at"},
        url_prefix="https://audits.sherlock.xyz/contests/",
    ),
    SourceSpec(
        "bugcrowd", "https://bugcrowd.com/engagements.json",
        kind="bug_bounty", venue="bugcrowd", authorization="policy_required",
        mapping={"name": "name", "url": "briefUrl", "deadline": "endsAt"},
        url_prefix="https://bugcrowd.com",
    ),
)


@dataclass
class DiscoveryConfig:
    sources: tuple[SourceSpec, ...] = DEFAULT_SOURCES
    ledger_path: str = "research/bounty-monitor/discovery/ledger.jsonl"
    out_dir: str = "research/bounty-monitor/discovery"
    registry_path: Optional[str] = None
    only_sources: tuple[str, ...] = ()
    max_age_days: int = 45
    min_tvl_usd: float = 100_000.0
    min_stars: int = 3
    timeout: int = 25
    now: str = ""
    live: bool = True
    dry_run: bool = False
    reseed: bool = False


# --------------------------------------------------------------------------- #
# Parsers
# --------------------------------------------------------------------------- #

def parse_defillama(
    records: Any,
    *,
    now: Optional[datetime] = None,
    max_age_days: int = 45,
    min_tvl_usd: float = 100_000.0,
) -> tuple[list[Candidate], list[dict[str, Any]]]:
    """New protocols from DeFiLlama's ``/protocols`` list.

    ``listedAt`` is when DeFiLlama first indexed the protocol -- the earliest
    public signal that real value is at stake. Children of a parent protocol and
    centralised exchanges are skipped; an old listing is rejected, not ranked
    down, because discovery is about *new* things.
    """
    now = now or datetime.now(timezone.utc)
    if not isinstance(records, list):
        raise DiscoveryError("defillama payload is not a list")
    out: list[Candidate] = []
    rejected: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            rejected.append(_reject("defillama", "record is not an object", record))
            continue
        name = str(record.get("name") or "").strip()
        if not name:
            rejected.append(_reject("defillama", "no name", record))
            continue
        if record.get("parentProtocol"):
            rejected.append(_reject("defillama", "child of an existing protocol", name))
            continue
        if str(record.get("category") or "").lower() == "cex":
            rejected.append(_reject("defillama", "centralised exchange, no on-chain surface", name))
            continue
        listed = _parse_time(record.get("listedAt"))
        if listed is None:
            rejected.append(_reject("defillama", "no listedAt timestamp", name))
            continue
        age = (now - listed).total_seconds() / 86400.0
        if age > max_age_days:
            rejected.append(_reject("defillama", f"listed {age:.0f}d ago (> {max_age_days}d)", name))
            continue
        try:
            tvl = float(record.get("tvl") or 0.0)
        except (TypeError, ValueError):
            tvl = 0.0
        if tvl < min_tvl_usd:
            rejected.append(_reject("defillama", f"tvl ${tvl:,.0f} below ${min_tvl_usd:,.0f}", name))
            continue
        slug = str(record.get("slug") or slugify(name))
        out.append(
            Candidate(
                source="defillama",
                source_id=str(record.get("id") or slug),
                name=name,
                kind="protocol",
                url=str(record.get("url") or f"https://defillama.com/protocol/{slug}"),
                venue="defillama",
                created_at=listed.isoformat(),
                tvl_usd=tvl,
                languages=(),
                authorization="policy_required",
                raw={
                    "slug": slug,
                    "category": record.get("category") or "",
                    "chains": list(record.get("chains") or []),
                    "audits": record.get("audits") or "",
                    "audit_links": record.get("audit_links") or [],
                    "forkedFrom": record.get("forkedFrom") or "",
                },
            )
        )
    return out, rejected


def parse_github(
    records: Any,
    *,
    now: Optional[datetime] = None,
    max_age_days: int = 30,
    min_stars: int = 3,
    languages: Iterable[str] = SUPPORTED_LANGUAGES,
) -> tuple[list[Candidate], list[dict[str, Any]]]:
    """New repositories from a GitHub search payload.

    A repository's ``created_at`` is the moment new code became public. Forks and
    archived repositories are skipped; a language with no scan pack is rejected
    with its name, never silently kept.

    A personal repository with no community signal -- not owned by an
    organisation, fewer than ``min_stars`` stars and no forks -- is rejected as a
    dump. A fresh copy of somebody else's code is not a newer program, and the
    GitHub fork flag does not mark a copy that was pushed rather than forked.
    ``min_stars=0`` disables the filter.
    """
    now = now or datetime.now(timezone.utc)
    wanted = {lang.lower() for lang in languages}
    items = records.get("items") if isinstance(records, dict) else records
    if not isinstance(items, list):
        raise DiscoveryError("github payload has no items list")
    out: list[Candidate] = []
    rejected: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            rejected.append(_reject("github", "item is not an object", item))
            continue
        full_name = str(item.get("full_name") or "").strip()
        if not full_name:
            rejected.append(_reject("github", "no full_name", item))
            continue
        if item.get("fork") or item.get("archived"):
            rejected.append(_reject("github", "fork or archived", full_name))
            continue
        language = _normalize_language(str(item.get("language") or ""))
        if not language or language.lower() not in wanted:
            rejected.append(_reject(
                "github", f"language {item.get('language') or 'unknown'!r} has no scan pack",
                full_name))
            continue
        created = _parse_time(item.get("created_at"))
        if created is None:
            rejected.append(_reject("github", "no created_at", full_name))
            continue
        age = (now - created).total_seconds() / 86400.0
        if age > max_age_days:
            rejected.append(_reject("github", f"created {age:.0f}d ago (> {max_age_days}d)", full_name))
            continue
        owner_raw = item.get("owner")
        owner: dict = owner_raw if isinstance(owner_raw, dict) else {}
        owner_type = str(owner.get("type") or "")
        stars = int(item.get("stargazers_count") or 0)
        forks = int(item.get("forks_count") or 0)
        if owner_type != "Organization" and stars < min_stars and forks == 0:
            rejected.append(_reject(
                "github",
                f"personal repository with no community signal "
                f"(owner {owner.get('login') or 'user'}, {stars} stars, {forks} forks)",
                full_name,
            ))
            continue
        html = str(item.get("html_url") or f"https://github.com/{full_name}")
        out.append(
            Candidate(
                source="github",
                source_id=full_name,
                name=full_name,
                kind="repository",
                url=html,
                venue="github",
                created_at=created.isoformat(),
                languages=(language,),
                repo_url=html,
                authorization="operator_only",
                raw={
                    "stars": stars,
                    "forks": forks,
                    "owner_type": owner_type,
                    "pushed_at": item.get("pushed_at") or "",
                    "description": item.get("description") or "",
                    "topics": list(item.get("topics") or []),
                },
            )
        )
    return out, rejected


def parse_feed(
    records: Any,
    *,
    source: str,
    kind: str,
    venue: str,
    authorization: str,
    mapping: Optional[dict[str, str]] = None,
    url_prefix: str = "",
    now: Optional[datetime] = None,
    max_age_days: int = 0,
    min_tvl_usd: float = 0.0,
) -> tuple[list[Candidate], list[dict[str, Any]]]:
    """Parse an operator-supplied JSON feed into candidates.

    The mapping is ``{candidate_field: record_key}``; every field is optional
    except ``name``. This is how a contest platform is added without inventing an
    endpoint: the operator points at the platform's own JSON or a snapshot of it.
    """
    now = now or datetime.now(timezone.utc)
    mapping = mapping or {}
    items = records
    if isinstance(records, dict):
        for key in ("items", "contests", "data", "programs", "results", "protocols",
                    "engagements"):
            if isinstance(records.get(key), list):
                items = records[key]
                break
    if not isinstance(items, list):
        raise DiscoveryError("feed payload is not a list")

    def value(record: dict[str, Any], name: str) -> Any:
        key = mapping.get(name, name)
        return _get(record, key)

    out: list[Candidate] = []
    rejected: list[dict[str, Any]] = []
    for record in items:
        if not isinstance(record, dict):
            rejected.append(_reject(source, "record is not an object", record))
            continue
        name = str(value(record, "name") or "").strip()
        if not name:
            rejected.append(_reject(source, "no name", record))
            continue
        created = _parse_time(value(record, "created_at"))
        if max_age_days and created is not None:
            age = (now - created).total_seconds() / 86400.0
            if age > max_age_days:
                rejected.append(_reject(source, f"created {age:.0f}d ago (> {max_age_days}d)", name))
                continue
        try:
            tvl = float(value(record, "tvl_usd") or 0.0)
        except (TypeError, ValueError):
            tvl = 0.0
        # A TVL floor is meaningful for a protocol, not for a contest or a repo.
        if kind == "protocol" and tvl < min_tvl_usd:
            rejected.append(_reject(source, f"tvl ${tvl:,.0f} below ${min_tvl_usd:,.0f}", name))
            continue
        raw_langs = value(record, "languages") or []
        if isinstance(raw_langs, str):
            raw_langs = [raw_langs]
        langs = tuple(
            lang for lang in (_normalize_language(str(x)) for x in raw_langs) if lang
        )
        url = str(value(record, "url") or "")
        if url_prefix and url and not url.startswith(("http://", "https://")):
            url = url_prefix.rstrip("/") + "/" + url.lstrip("/")
        source_id = str(value(record, "source_id") or value(record, "id") or url or name)
        try:
            chain_id = int(value(record, "chain_id") or 0)
        except (TypeError, ValueError):
            chain_id = 0
        deadline = _parse_time(value(record, "deadline"))
        try:
            out.append(Candidate(
                source=source,
                source_id=source_id,
                name=name,
                kind=kind,
                url=url,
                venue=venue,
                created_at=created.isoformat() if created else "",
                deadline=deadline.isoformat() if deadline else "",
                tvl_usd=tvl,
                languages=langs,
                policy_url=str(value(record, "policy_url") or ""),
                repo_url=str(value(record, "repo_url") or ""),
                address=str(value(record, "address") or ""),
                chain_id=chain_id,
                authorization=authorization,
                raw={"feed_record": record},
            ))
        except DiscoveryError as exc:
            rejected.append(_reject(source, str(exc), name))
    return out, rejected


def parse_rss(
    xml_text: str,
    *,
    source: str,
    kind: str,
    venue: str,
    authorization: str,
    now: Optional[datetime] = None,
    max_age_days: int = 0,
) -> tuple[list[Candidate], list[dict[str, Any]]]:
    """Parse an RSS 2.0 or Atom feed of announcements.

    ``xml.etree`` is used with a hard refusal of DTDs, so a hostile feed cannot
    expand entities. A malformed document is a gap, never an empty success.
    """
    now = now or datetime.now(timezone.utc)
    lowered = xml_text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise DiscoveryError("feed contains a DTD/entity declaration; refused")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise DiscoveryError(f"feed is not well-formed XML: {exc}") from exc

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1].lower()

    out: list[Candidate] = []
    rejected: list[dict[str, Any]] = []
    for node in root.iter():
        if local(node.tag) not in ("item", "entry"):
            continue
        title = ""
        link = ""
        published = ""
        for child in node:
            tag = local(child.tag)
            if tag == "title":
                title = (child.text or "").strip()
            elif tag == "link":
                link = child.get("href") or (child.text or "").strip()
            elif tag in ("pubdate", "updated", "published", "date"):
                published = (child.text or "").strip()
        if not title:
            rejected.append(_reject(source, "item has no title", link))
            continue
        created = _parse_time(published)
        if max_age_days and created is not None:
            age = (now - created).total_seconds() / 86400.0
            if age > max_age_days:
                rejected.append(_reject(source, f"published {age:.0f}d ago (> {max_age_days}d)", title))
                continue
        out.append(Candidate(
            source=source,
            source_id=link or title,
            name=title,
            kind=kind,
            url=link,
            venue=venue,
            created_at=created.isoformat() if created else "",
            authorization=authorization,
            raw={"published": published},
        ))
    return out, rejected


# --------------------------------------------------------------------------- #
# Dedupe, ranking, registry
# --------------------------------------------------------------------------- #

class CandidateLedger:
    """A durable, hash-chained record of every candidate already reported."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._log = ChainedLog(self.path)

    def seen_keys(self) -> set[str]:
        keys: set[str] = set()
        for content in self._log.state().values():
            if not isinstance(content, dict):
                continue
            if content.get("dedupe_key"):
                keys.add(str(content["dedupe_key"]))
            keys.update(str(k) for k in content.get("keys", []) if k)
        keys.discard("")
        return keys

    def first_seen(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for content in self._log.state().values():
            if not isinstance(content, dict):
                continue
            when = str(content.get("first_seen", ""))
            if content.get("dedupe_key"):
                out[str(content["dedupe_key"])] = when
            for key in content.get("keys", []):
                out.setdefault(str(key), when)
        return out

    def record(self, candidate: Candidate, first_seen: str) -> None:
        self._log.append(candidate.dedupe_key, {
            "dedupe_key": candidate.dedupe_key,
            "keys": list(candidate.identity_keys),
            "name": candidate.name,
            "kind": candidate.kind,
            "source": candidate.source,
            "first_seen": first_seen,
            "last_seen": utcnow(),
        })

    def verify(self) -> dict[str, Any]:
        return self._log.verify_integrity()


@dataclass(frozen=True)
class RegistryIndex:
    """Identity keys already covered by the watchlist, for REGISTERED detection."""

    keys: frozenset[str] = frozenset()

    @classmethod
    def from_targets(cls, targets: Iterable[Target]) -> "RegistryIndex":
        keys: set[str] = set()
        for target in targets:
            keys.add("protocol:" + slugify(target.slug))
            keys.add("protocol:" + slugify(target.name))
            for repo in target.repos:
                keys.add("repo:" + canonical_repo(repo.repo))
            for contract in target.contracts:
                keys.add(f"address:{contract.chain_id}:{contract.address.lower()}")
        return cls(frozenset(keys))

    def matches(self, candidate: Candidate) -> bool:
        return any(key in self.keys for key in candidate.identity_keys)


_VENUE_POINTS = {
    "audit_contest": 20,
    "bug_bounty": 20,
    "deployment": 10,
    "protocol": 15,
    "repository": 2,
}


def _freshness_points(age: Optional[float]) -> int:
    if age is None:
        return 0
    if age <= 3:
        return 20
    if age <= 7:
        return 16
    if age <= 14:
        return 12
    if age <= 30:
        return 8
    if age <= 90:
        return 3
    return 0


def _tvl_points(tvl: float) -> int:
    if tvl >= 100_000_000:
        return 34
    if tvl >= 10_000_000:
        return 26
    if tvl >= 1_000_000:
        return 18
    if tvl >= 100_000:
        return 10
    return 0


def _deadline_points(deadline: str, now: datetime) -> int:
    dt = _parse_time(deadline)
    if dt is None:
        return 0
    days = (dt - now).total_seconds() / 86400.0
    if days < 0:
        return 0
    if days <= 2:
        return 25
    if days <= 7:
        return 18
    if days <= 14:
        return 10
    if days <= 30:
        return 4
    return 0


def score_candidate(
    candidate: Candidate, *, now: Optional[datetime] = None
) -> tuple[int, tuple[str, ...]]:
    """Rank a candidate out of 100 with explicit components.

    This is **prioritisation metadata**, not eligibility. It orders the queue; it
    never decides whether a target may be worked or paid.
    """
    now = now or datetime.now(timezone.utc)
    score = 0
    reasons: list[str] = []

    age = candidate.age_days(now)
    fresh = _freshness_points(age)
    if fresh:
        score += fresh
        reasons.append(f"fresh: first seen {age:.0f}d ago (+{fresh})")

    deadline = _deadline_points(candidate.deadline, now)
    if deadline:
        score += deadline
        reasons.append(f"deadline: {candidate.deadline[:10]} (+{deadline})")

    tvl = _tvl_points(candidate.tvl_usd)
    if tvl:
        score += tvl
        reasons.append(f"value: tvl ${candidate.tvl_usd:,.0f} (+{tvl})")

    venue = _VENUE_POINTS.get(candidate.kind, 0)
    if venue:
        score += venue
        reasons.append(f"venue: {candidate.kind} (+{venue})")

    if _is_scannable(candidate.languages):
        # Feasibility, not opportunity: a random new repository is scannable
        # too, so this must never outrank money at stake or a live deadline.
        score += 6
        reasons.append("scannable: " + ", ".join(candidate.languages) + " (+6)")

    return min(100, score), tuple(reasons)


# --------------------------------------------------------------------------- #
# The run
# --------------------------------------------------------------------------- #

@dataclass
class DiscoveryReport:
    cycle_id: str
    started_at: str
    finished_at: str = ""
    duration_s: float = 0.0
    out_dir: str = ""
    ledger_path: str = ""
    records: list[CandidateRecord] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    exit_code: int = 0

    @property
    def new(self) -> list[CandidateRecord]:
        return [r for r in self.records if r.status == "NEW"]

    @property
    def seen(self) -> list[CandidateRecord]:
        return [r for r in self.records if r.status == "SEEN"]

    @property
    def registered(self) -> list[CandidateRecord]:
        return [r for r in self.records if r.status == "REGISTERED"]

    def counts(self) -> dict[str, int]:
        return {
            "new": len(self.new),
            "seen": len(self.seen),
            "registered": len(self.registered),
            "candidates": len(self.records),
            "rejected": len(self.rejected),
            "gaps": len(self.gaps),
            "sources": len(self.sources),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_id": self.cycle_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round(self.duration_s, 3),
            "out_dir": self.out_dir,
            "ledger_path": self.ledger_path,
            "sources": list(self.sources),
            "counts": self.counts(),
            "warnings": list(self.warnings),
            "exit_code": self.exit_code,
            "records": [r.to_dict() for r in self.records],
            "rejected": list(self.rejected),
            "gaps": list(self.gaps),
            "note": "a candidate is a lead, never a finding and never an authorization",
        }


def _http_text(url: str, *, timeout: int, max_bytes: int = _MAX_BYTES) -> str:
    headers = {"User-Agent": _USER_AGENT, "Accept": "application/json, application/xml;q=0.9, */*;q=0.8"}
    if "api.github.com" in url:
        headers["Accept"] = "application/vnd.github+json"
        token = os.environ.get("GITHUB_TOKEN", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    host = urllib.parse.urlsplit(url).hostname or url
    try:
        with paced(host), urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes + 1)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DiscoveryError(f"fetch failed: {exc}") from exc
    if len(raw) > max_bytes:
        raise DiscoveryError(f"response larger than {max_bytes} bytes")
    try:
        return raw.decode("utf-8", errors="replace")
    except (UnicodeError, LookupError) as exc:
        raise DiscoveryError(f"response is not text: {exc}") from exc


def _github_url(now: datetime, max_age_days: int) -> str:
    since = (now - timedelta(days=max_age_days)).strftime("%Y-%m-%d")
    query = f"language:Solidity created:>{since}"
    return f"{_GITHUB_SEARCH}?q={quote(query)}&sort=updated&order=desc&per_page=100"


def _parse_source(
    spec: SourceSpec,
    text: str,
    *,
    now: datetime,
    config: DiscoveryConfig,
) -> tuple[list[Candidate], list[dict[str, Any]]]:
    if spec.source == "defillama":
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DiscoveryError(f"defillama payload is not JSON: {exc}") from exc
        return parse_defillama(
            payload,
            now=now,
            max_age_days=spec.max_age_days or config.max_age_days,
            min_tvl_usd=spec.min_tvl_usd or config.min_tvl_usd,
        )
    if spec.source == "github":
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DiscoveryError(f"github payload is not JSON: {exc}") from exc
        return parse_github(
            payload,
            now=now,
            max_age_days=spec.max_age_days or config.max_age_days,
            min_stars=config.min_stars,
        )
    if spec.source in ("feed", "rss", "sherlock", "bugcrowd"):
        kind = spec.kind or "bug_bounty"
        venue = spec.venue or spec.source
        authorization = spec.authorization or "policy_required"
        if spec.source == "rss":
            return parse_rss(
                text, source=venue, kind=kind, venue=venue,
                authorization=authorization, now=now,
                max_age_days=spec.max_age_days or config.max_age_days,
            )
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DiscoveryError(f"feed payload is not JSON: {exc}") from exc
        return parse_feed(
            payload, source=venue, kind=kind, venue=venue,
            authorization=authorization, mapping=spec.mapping,
            url_prefix=spec.url_prefix, now=now,
            max_age_days=spec.max_age_days or config.max_age_days,
            min_tvl_usd=spec.min_tvl_usd or config.min_tvl_usd,
        )
    raise DiscoveryError(f"unknown source {spec.source!r}")


def _dedupe(candidates: list[Candidate]) -> list[Candidate]:
    chosen: dict[str, Candidate] = {}
    result: list[Candidate] = []
    for candidate in candidates:
        existing = next(
            (chosen[key] for key in candidate.identity_keys if key in chosen), None
        )
        if existing is None:
            result.append(candidate)
            for key in candidate.identity_keys:
                chosen[key] = candidate
            continue
        if _KIND_PRIORITY[candidate.kind] > _KIND_PRIORITY[existing.kind]:
            index = result.index(existing)
            result[index] = candidate
            for key in candidate.identity_keys + existing.identity_keys:
                chosen[key] = candidate
    return result


def run_discovery(
    config: DiscoveryConfig,
    *,
    fetch_text: Optional[Callable[[str], str]] = None,
    registry: Optional[Iterable[Target]] = None,
    ledger: Optional[CandidateLedger] = None,
) -> DiscoveryReport:
    """Read every enabled source and report the genuinely new candidates."""
    import time

    started = time.monotonic()
    started_at = utcnow()
    cycle_id = started_at.replace(":", "").replace("-", "").replace(".", "")[:15] + "Z"
    now = _parse_time(config.now) or datetime.now(timezone.utc)
    report = DiscoveryReport(
        cycle_id=cycle_id,
        started_at=started_at,
        out_dir=config.out_dir,
        ledger_path=config.ledger_path,
    )

    if registry is None:
        try:
            registry = load_registry(config.registry_path)
        except Exception as exc:  # noqa: BLE001 -- a missing registry must not stop discovery
            report.warnings.append(f"registry not loaded: {exc}")
            registry = ()
    index = RegistryIndex.from_targets(registry)

    ledger = ledger or CandidateLedger(config.ledger_path)
    seen = set() if config.reseed else ledger.seen_keys()
    first_seen = ledger.first_seen()

    specs = [s for s in config.sources if s.enabled]
    if config.only_sources:
        specs = [s for s in specs if s.source in config.only_sources]
    if not specs:
        report.gaps.append({
            "source": "(none)", "url": "",
            "reason": "no enabled source matched; an unread run is not a clean sweep",
        })

    collected: list[Candidate] = []
    for spec in specs:
        report.sources.append(spec.source if spec.source in ("defillama", "github") else (spec.venue or spec.source))
        url = spec.url or (_github_url(now, spec.max_age_days or config.max_age_days)
                           if spec.source == "github" else "")
        if not url:
            report.gaps.append({"source": spec.source, "url": "", "reason": "no url"})
            continue
        try:
            if fetch_text is not None:
                text = fetch_text(url)
            elif config.live:
                text = _http_text(url, timeout=config.timeout)
            else:
                raise DiscoveryError("network disabled; pass a fetcher or enable live")
        except Exception as exc:  # noqa: BLE001 -- a failed source is a gap, never a crash
            report.gaps.append({"source": spec.source, "url": url, "reason": str(exc)})
            continue
        try:
            parsed, rejected = _parse_source(spec, text, now=now, config=config)
        except Exception as exc:  # noqa: BLE001 -- an unreadable feed is a gap
            report.gaps.append({"source": spec.source, "url": url, "reason": str(exc)})
            continue
        collected.extend(parsed)
        report.rejected.extend(rejected)

    for candidate in _dedupe(collected):
        if index.matches(candidate):
            status = "REGISTERED"
        elif any(key in seen for key in candidate.identity_keys):
            status = "SEEN"
        else:
            status = "NEW"
        rank, reasons = score_candidate(candidate, now=now)
        discovered_at = first_seen.get(candidate.dedupe_key) or next(
            (first_seen[key] for key in candidate.identity_keys if key in first_seen), ""
        )
        report.records.append(CandidateRecord(
            candidate=candidate,
            status=status,
            rank=rank,
            reasons=reasons,
            first_seen=discovered_at,
        ))
        if status == "NEW" and not config.dry_run:
            ledger.record(candidate, started_at)

    report.records.sort(
        key=lambda r: (
            {"NEW": 0, "SEEN": 1, "REGISTERED": 2}[r.status],
            -r.rank,
            r.candidate.name.lower(),
        )
    )
    report.finished_at = utcnow()
    report.duration_s = time.monotonic() - started
    report.exit_code = 2 if report.gaps else 0
    return report


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def _rank_cell(record: CandidateRecord) -> str:
    return f"{record.rank:3d}"


def render_discovery(report: DiscoveryReport) -> str:
    """Render the cycle as Markdown, leading with the new candidates."""
    lines: list[str] = [
        f"# Early discovery {report.cycle_id}",
        "",
        f"Sources: {', '.join(report.sources) or '(none)'}  ",
        f"Candidates: {len(report.records)}  |  new: {len(report.new)}  |  "
        f"seen: {len(report.seen)}  |  registered: {len(report.registered)}  |  "
        f"gaps: {len(report.gaps)}",
        "",
        "> A candidate is a lead, never a finding and never an authorization.",
        "",
    ]

    if report.gaps:
        lines += ["## Gaps (a source that did not read is not a clean sweep)", ""]
        for gap in report.gaps:
            lines.append(f"- **{gap['source']}** `{gap['url']}`: {gap['reason']}")
        lines.append("")

    lines += ["## New candidates", ""]
    if not report.new:
        lines += ["_No new candidates this cycle._", ""]
    else:
        lines += ["| rank | name | kind | venue | first seen | why |", "| ---: | --- | --- | --- | --- | --- |"]
        for record in report.new:
            c = record.candidate
            why = "; ".join(record.reasons) or "no positive signal"
            link = c.url or c.policy_url or c.repo_url
            name = f"[{c.name}]({link})" if link else c.name
            lines.append(
                f"| {_rank_cell(record)} | {name} "
                f"| {c.kind} | {c.venue} | {c.created_at[:10] or '?'} | {why} |"
            )
        lines.append("")

    if report.seen:
        lines += ["## Seen before (not new)", ""]
        for record in report.seen:
            c = record.candidate
            lines.append(f"- {c.name} ({c.kind}, {c.venue}) rank {record.rank}")
        lines.append("")

    if report.registered:
        lines += [
            f"## Already on the watchlist ({len(report.registered)})",
            "",
            "_These identities are already covered; run `blackheart watch cycle` instead._",
            "",
        ]

    if report.rejected:
        lines += [f"## Rejected records ({len(report.rejected)})", ""]
        for item in report.rejected[:50]:
            lines.append(f"- {item['source']}: {item['reason']} — `{item['record']}`")
        if len(report.rejected) > 50:
            lines.append(f"- … and {len(report.rejected) - 50} more")
        lines.append("")

    if report.warnings:
        lines += ["## Warnings", ""]
        lines += [f"- {warning}" for warning in report.warnings]
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_discovery(report: DiscoveryReport, out_dir: str | Path) -> dict[str, str]:
    """Write the cycle JSON and Markdown, plus the latest new-candidate digest."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cycle_json = out / f"{report.cycle_id}.json"
    cycle_md = out / f"{report.cycle_id}.md"
    cycle_json.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    markdown = render_discovery(report)
    cycle_md.write_text(markdown, encoding="utf-8")
    latest = out / "NEW-CANDIDATES.md"
    latest.write_text(markdown, encoding="utf-8")
    return {
        "json": str(cycle_json),
        "markdown": str(cycle_md),
        "latest": str(latest),
    }
