"""Where a program comes from: the watchlist, an operator file, a directory feed.

A :class:`ProgramCandidate` is one program's own record. It carries only facts
that were read from that program (policy URLs marked official, repositories,
contracts, participation facts); it never borrows another program's scope.

Three loaders ship here:

* :func:`load_registry_candidates` -- the watchtower registry
  (``blackheart/watch/targets.json``), which already separates policy URLs from
  scope URLs and records participation facts per program.
* :func:`load_file_candidates` -- an operator's JSON file, for a program the
  registry does not know. The shape is the candidate's own ``to_dict``.
* :func:`load_candidates` -- one entry point over both, so the CLI has one flag.

A candidate is not an authorization. ``submission_permitted`` is copied from the
program's own participation facts and defaults to false; the recruiter never
sets it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

__all__ = [
    "ProgramCandidate",
    "candidate_from_target",
    "load_candidates",
    "load_file_candidates",
    "load_registry_candidates",
]

#: Where the watchlist registry lives, relative to the repository.
DEFAULT_REGISTRY = Path(__file__).resolve().parents[1] / "watch" / "targets.json"


@dataclass(frozen=True)
class ProgramCandidate:
    """One published program and the scope its own documents name."""

    slug: str
    name: str = ""
    platform: str = ""
    program_status: str = "UNVERIFIED"
    policy_urls: tuple[str, ...] = ()
    scope_urls: tuple[str, ...] = ()
    known_issue_urls: tuple[str, ...] = ()
    repos: tuple[str, ...] = ()
    contracts: tuple[dict, ...] = ()
    submission_permitted: bool = False
    value_class: str = "medium"
    focus: tuple[str, ...] = ()
    restrictions: tuple[str, ...] = ()
    notes: str = ""

    @property
    def active(self) -> bool:
        return self.program_status == "ACTIVE"

    @property
    def documents(self) -> tuple[str, ...]:
        """Every document the preflight must read, official policy first."""
        seen: list[str] = []
        for url in (*self.policy_urls, *self.scope_urls, *self.known_issue_urls):
            if url and url not in seen:
                seen.append(url)
        return tuple(seen)

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "name": self.name,
            "platform": self.platform,
            "program_status": self.program_status,
            "policy_urls": list(self.policy_urls),
            "scope_urls": list(self.scope_urls),
            "known_issue_urls": list(self.known_issue_urls),
            "repos": list(self.repos),
            "contracts": [dict(c) for c in self.contracts],
            "submission_permitted": self.submission_permitted,
            "value_class": self.value_class,
            "focus": list(self.focus),
            "restrictions": list(self.restrictions),
            "notes": self.notes,
        }


def candidate_from_target(target: Any) -> ProgramCandidate:
    """Read one registry target as a candidate, keeping only official pages."""
    policies = tuple(p.url for p in getattr(target, "policy_urls", ()) if p.official)
    scope = tuple(p.url for p in getattr(target, "policy_urls", ())
                  if p.official and p.kind == "scope")
    known = tuple(
        issue.evidence for issue in getattr(target, "known_issues", ())
        if getattr(issue, "evidence", ""))
    return ProgramCandidate(
        slug=target.slug,
        name=target.name,
        platform=",".join(getattr(target, "platforms", ()) or ()),
        program_status=target.program_status,
        # A scope page is a policy page too; keep it out of the policy list so the
        # assessment reads the rules first and the scope as its own document.
        policy_urls=tuple(u for u in policies if u not in scope),
        scope_urls=scope,
        known_issue_urls=known,
        repos=tuple(r.repo for r in getattr(target, "repos", ())),
        contracts=tuple(
            {"key": c.key, "chain_id": c.chain_id, "address": c.address,
             "name": c.name, "proxy": c.proxy}
            for c in getattr(target, "contracts", ())),
        submission_permitted=bool(getattr(target, "submission_permitted", False)),
        value_class=getattr(target, "value_class", "medium"),
        focus=tuple(getattr(target, "focus", ()) or ()),
        restrictions=tuple(getattr(target, "restrictions", ()) or ()),
        notes=getattr(target, "notes", ""),
    )


def load_registry_candidates(path: str | Path = "", *, group: str = "") -> list[ProgramCandidate]:
    """Every registry target as a candidate, optionally one group."""
    from ..watch.registry import load_registry

    targets = load_registry(str(path) if path else None)
    return [candidate_from_target(t) for t in targets if not group or t.group == group]


def load_file_candidates(path: str | Path) -> list[ProgramCandidate]:
    """Candidates from an operator JSON file (``{"programs": [...]}`` or a list)."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    rows: Iterable[Any] = payload.get("programs", []) if isinstance(payload, dict) else payload
    out: list[ProgramCandidate] = []
    for row in rows:
        if not isinstance(row, dict) or not row.get("slug"):
            raise ValueError("each program needs a slug")
        out.append(ProgramCandidate(
            slug=str(row["slug"]),
            name=str(row.get("name") or row["slug"]),
            platform=str(row.get("platform") or ""),
            program_status=str(row.get("program_status") or "UNVERIFIED"),
            policy_urls=tuple(row.get("policy_urls") or ()),
            scope_urls=tuple(row.get("scope_urls") or ()),
            known_issue_urls=tuple(row.get("known_issue_urls") or ()),
            repos=tuple(row.get("repos") or ()),
            contracts=tuple(row.get("contracts") or ()),
            submission_permitted=bool(row.get("submission_permitted", False)),
            value_class=str(row.get("value_class") or "medium"),
            focus=tuple(row.get("focus") or ()),
            restrictions=tuple(row.get("restrictions") or ()),
            notes=str(row.get("notes") or ""),
        ))
    return out


def load_candidates(*, registry: str | Path = "", file: str | Path = "",
                    group: str = "") -> list[ProgramCandidate]:
    """Candidates from the registry, the operator file, or both, deduplicated."""
    out: list[ProgramCandidate] = []
    if file:
        out.extend(load_file_candidates(file))
    if registry or not file:
        out.extend(load_registry_candidates(registry, group=group))
    seen: set[str] = set()
    unique: list[ProgramCandidate] = []
    for candidate in out:
        if candidate.slug in seen:
            continue
        seen.add(candidate.slug)
        unique.append(candidate)
    return unique


def find_candidate(slug: str, *, registry: str | Path = "",
                   file: str | Path = "") -> Optional[ProgramCandidate]:
    for candidate in load_candidates(registry=registry, file=file):
        if candidate.slug == slug:
            return candidate
    return None
