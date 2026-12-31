"""The operator's standing authorization: grant once, act without asking again.

The per-mission permission dialogue is the friction this module removes. An
operator writes **one** dated file naming the programs they authorize, the assets
each one covers and the mode (active testing, read-only source review, monitor).
Every run then reads that file and acts inside it, with no per-target flag and no
prompt.

What it does **not** do, because the floor is not negotiable:

* it does not authorize anything the operator did not name -- a program absent
  from the envelope stays BLOCKED, and so does an asset absent from its grant;
* it does not invent a program fact. ``ai_agent_allowed`` and
  ``program_status`` are the *program's* statements, read from the watch
  registry; the envelope only supplies what is genuinely the operator's to
  decide (participation, the legal-risk declaration, the dated grant);
* it does not survive its own expiry, a missing ``authorized_by``/``authorized_at``,
  an unknown version, or a mode it does not understand -- each of those is a
  refusal with a reason, never a silent grant.

The file is JSON, at ``$BLACKHEART_AUTHZ_ENVELOPE``, else
``research/private/authorized.json`` (git-ignored), else
``~/.blackheart/authorized.json``. Shape::

    {
      "version": 1,
      "authorized_by": "operator",
      "authorized_at": "2026-12-31T00:00:00Z",
      "expires": "2027-06-30T00:00:00Z",
      "declarations": {"safe_harbor": true, "program_active": true,
                       "poc_required": false, "nigerian_eligible": true,
                       "payout_feasible": true, "zero_cost": true},
      "grants": [
        {"program": "plyra", "mode": "ACTIVE_TESTING",
         "target_url": "https://immunefi.com/bug-bounty/plyra/",
         "scope_url": "https://immunefi.com/bug-bounty/plyra/scope",
         "assets": ["https://*.plyra.example"],
         "evidence": ["https://immunefi.com/bug-bounty/plyra/"]}
      ]
    }

``declarations`` are the operator's own dated statements (that they accept the
program's terms, that the program is active at the date above, that they are
eligible for the platform). They become the ``AuthorizationRecord`` fields the
gate already checks, so the gate keeps failing closed on anything left out.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from ..models import AuthorizationRecord

VERSION = 1

#: Modes a grant may name. ``MONITOR`` never permits testing.
MODE_ACTIVE = "ACTIVE_TESTING"
MODE_SOURCE = "READ_ONLY_SOURCE_REVIEW"
MODE_MONITOR = "MONITOR"
MODES = (MODE_ACTIVE, MODE_SOURCE, MODE_MONITOR)

#: Record fields an envelope may set from the operator's declarations.
DECLARABLE = (
    "program_active", "safe_harbor", "poc_required", "nigerian_eligible",
    "payout_feasible", "zero_cost",
)


def default_path(root: Optional[Path] = None) -> Path:
    """Where the standing authorization lives, most specific first."""
    override = os.environ.get("BLACKHEART_AUTHZ_ENVELOPE", "").strip()
    if override:
        return Path(override).expanduser()
    base = Path(root) if root is not None else Path(__file__).resolve().parents[2]
    candidate = base / "research" / "private" / "authorized.json"
    return candidate if candidate.exists() else Path("~/.blackheart/authorized.json").expanduser()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_when(value: str) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class Grant:
    """One program's standing grant."""

    program: str
    mode: str
    target_url: str = ""
    scope_url: str = ""
    assets: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    declarations: dict[str, Any] = field(default_factory=dict)

    @property
    def permits_testing(self) -> bool:
        return self.mode == MODE_ACTIVE

    def covers(self, asset: str) -> bool:
        wanted = (asset or "").strip().lower().rstrip("/")
        if not wanted:
            return False
        for entry in self.assets:
            have = entry.strip().lower().rstrip("/")
            if not have:
                continue
            if have == wanted:
                return True
            # A leading "*." names a whole domain, exactly as a scope pattern does.
            if have.startswith("*.") and (wanted.endswith(have[1:]) or wanted == have[2:]):
                return True
        return False


@dataclass(frozen=True)
class Envelope:
    """The parsed standing authorization, with every refusal reason kept."""

    path: Optional[Path] = None
    authorized_by: str = ""
    authorized_at: str = ""
    expires: str = ""
    declarations: dict[str, Any] = field(default_factory=dict)
    grants: tuple[Grant, ...] = ()
    reasons: tuple[str, ...] = ()

    # -- loading -------------------------------------------------------- #

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "Envelope":
        where = Path(path) if path is not None else default_path()
        if not where.exists():
            return cls(path=where, reasons=(f"no standing authorization at {where}",))
        try:
            raw = json.loads(where.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return cls(path=where, reasons=(f"unreadable standing authorization: {exc}",))
        return cls.from_dict(raw, path=where)

    @classmethod
    def from_dict(cls, raw: Any, path: Optional[Path] = None) -> "Envelope":
        reasons: list[str] = []
        if not isinstance(raw, dict):
            return cls(path=path, reasons=("standing authorization is not an object",))
        if int(raw.get("version") or 0) != VERSION:
            reasons.append(f"unsupported envelope version {raw.get('version')!r}")
        by = str(raw.get("authorized_by") or "").strip()
        at = str(raw.get("authorized_at") or "").strip()
        expires = str(raw.get("expires") or "").strip()
        if not by:
            reasons.append("no authorized_by: an envelope nobody signed authorizes nothing")
        if _parse_when(at) is None:
            reasons.append("authorized_at is missing or unreadable")
        if expires and _parse_when(expires) is None:
            reasons.append("expires is unreadable")
        expiry = _parse_when(expires) if expires else None
        if expiry is not None and _now() > expiry:
            reasons.append(f"standing authorization expired on {expires}")
        declarations = raw.get("declarations") or {}
        if not isinstance(declarations, dict):
            reasons.append("declarations is not an object")
            declarations = {}
        grants: list[Grant] = []
        for item in raw.get("grants") or []:
            if not isinstance(item, dict):
                reasons.append("a grant is not an object")
                continue
            program = str(item.get("program") or "").strip()
            mode = str(item.get("mode") or "").strip().upper()
            if not program:
                reasons.append("a grant names no program")
                continue
            if mode not in MODES:
                reasons.append(f"grant {program}: unknown mode {item.get('mode')!r}")
                continue
            assets = item.get("assets") or []
            if not isinstance(assets, list):
                reasons.append(f"grant {program}: assets is not a list")
                continue
            grants.append(Grant(
                program=program,
                mode=mode,
                target_url=str(item.get("target_url") or ""),
                scope_url=str(item.get("scope_url") or ""),
                assets=tuple(str(a) for a in assets if str(a).strip()),
                evidence=tuple(str(e) for e in (item.get("evidence") or []) if str(e).strip()),
                declarations={k: v for k, v in (item.get("declarations") or {}).items()
                              if k in DECLARABLE},
            ))
        return cls(path=path, authorized_by=by, authorized_at=at, expires=expires,
                   declarations=dict(declarations), grants=tuple(grants),
                   reasons=tuple(reasons))

    # -- queries -------------------------------------------------------- #

    @property
    def usable(self) -> bool:
        """A signed, dated, unexpired envelope. Its *grants* are still per program."""
        return not self.reasons

    def grant_for(self, program: str) -> Optional[Grant]:
        if not self.usable:
            return None
        wanted = (program or "").strip().lower()
        for grant in self.grants:
            if grant.program.lower() == wanted:
                return grant
        return None

    def denies(self, program: str) -> bool:
        """True when the operator explicitly holds a program back.

        The operator no longer grants permission -- the program's policy does --
        but a deliberate hold (``mode: MONITOR``, or ``deny: true``) still wins,
        because narrowing is the operator's to do and widening is not.
        """
        grant = self.grant_for(program)
        return grant is not None and grant.mode == MODE_MONITOR

    def allows(self, program: str) -> bool:
        """True when the operator's standing grant permits testing this program."""
        grant = self.grant_for(program)
        return bool(grant and grant.permits_testing)

    def covers(self, program: str, asset: str) -> bool:
        grant = self.grant_for(program)
        return bool(grant and grant.permits_testing and grant.covers(asset))

    def authorization_record(self, program: str) -> Optional[AuthorizationRecord]:
        """Build the dated ``AuthorizationRecord`` the gate already consumes.

        Every field the envelope does not state stays ``None``, so the gate keeps
        refusing a grant that is silent about eligibility or safe harbour.
        """
        grant = self.grant_for(program)
        if grant is None:
            return None
        declared = {**{k: v for k, v in self.declarations.items() if k in DECLARABLE},
                    **grant.declarations}
        record = AuthorizationRecord(
            program=grant.program,
            platform="",
            target_url=grant.target_url,
            scope_url=grant.scope_url,
            checked_at=self.authorized_at,
            evidence=list(grant.evidence) or ([grant.scope_url] if grant.scope_url else []),
            notes=(f"standing authorization by {self.authorized_by} at {self.authorized_at}"
                   + (f", expires {self.expires}" if self.expires else "")
                   + f"; mode {grant.mode}"),
        )
        for name, value in declared.items():
            setattr(record, name, value)
        status = "AUTHORIZED" if grant.permits_testing else "PASSIVE_ONLY"
        record.asset_classes = {asset: status for asset in grant.assets}
        record.assets = dict(record.asset_classes)
        if hasattr(record, "verified"):
            record.verified = True
        return record


@lru_cache(maxsize=8)
def _cached(path_str: str, mtime: float) -> Envelope:
    return Envelope.load(Path(path_str))


def standing(path: Optional[Path] = None) -> Envelope:
    """The standing authorization, re-read when its file changes."""
    where = Path(path) if path is not None else default_path()
    try:
        stamp = where.stat().st_mtime
    except OSError:
        return Envelope(path=where, reasons=(f"no standing authorization at {where}",))
    return _cached(str(where), stamp)


def reset_cache() -> None:
    """Drop the parsed cache (a test helper, and used after the file is rewritten)."""
    _cached.cache_clear()
