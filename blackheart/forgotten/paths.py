"""Forgotten-path discovery: find the execution paths nobody is looking at.

A scanner tests the surface it was told about. The bugs that survive audits and
scanners live in the paths that are *still reachable* but are no longer part of
the documented workflow: a deprecated setter, a legacy migration hook, a fallback
that dispatches to an old implementation, an alternate selector for the same
function, an initializer that was never locked, a role nobody revoked, a dormant
dependency.

The mission's principle, made executable here:

    Never assume that the absence of a known attack means the absence of a
    vulnerability. Never assume that a system's intended operating conditions
    describe all of its actual security-relevant behaviour.

This module enumerates those paths from the :class:`~blackheart.forgotten.surface.TargetSurface`
and, crucially, answers the three questions that separate a *path* from a *lead*:

  1. **Is it reachable?** (a real entry point on the executable target)
  2. **What privileges does it require?** (the guard, if any)
  3. **Can it cause a security-relevant transition?** (does it mutate a protected asset)

A path that is reachable, needs no privilege the attacker lacks, and mutates a
protected asset is a *candidate lead* -- not a finding. A path that is documented
and guarded is reported as such and deprioritised. Nothing here executes the
target; reachability is established against the surface and, where an executable
target is supplied, against the operations the target actually declares
(:func:`reconcile`).

Source and bytecode/state are reconciled wherever both are available: an
operation present in source but absent from the executable target is recorded as
``SOURCE_ONLY`` (and is a *discrepancy worth a look*, not an assumption that it is
dead); an operation present on the target but absent from source is
``TARGET_ONLY`` (a genuinely forgotten surface).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional

from ..models import utcnow
from .surface import SurfaceOperation, TargetSurface

# --------------------------------------------------------------------------- #
# The path kinds -- the mission's list, as data
# --------------------------------------------------------------------------- #

PATH_KINDS: tuple[tuple[str, str], ...] = (
    ("deprecated-function", "a deprecated / legacy function"),
    ("old-implementation", "an old contract implementation still reachable"),
    ("proxy-history", "a proxy/beacon implementation reachable by history"),
    ("undocumented-function", "a public function outside the documented workflow"),
    ("fallback-receive", "a fallback / receive path"),
    ("alternate-selector", "an alternate selector for the same behaviour"),
    ("delegatecall-path", "a delegatecall / external-call path"),
    ("init-leftover", "an initialization / migration leftover"),
    ("stale-role", "a historical role assignment or permission"),
    ("stale-approval", "a stale approval / authorization"),
    ("dormant-dependency", "a dormant external dependency"),
    ("cross-contract-entry", "an unexpected cross-contract entry point"),
    ("callback-transition", "a callback-driven state transition"),
    ("conditional-function", "a function reachable only in an unusual state"),
)

KIND_TITLE = dict(PATH_KINDS)


class Reachability(str, Enum):
    """Whether a path can actually be taken on the target being tested."""

    REACHABLE = "reachable"          # declared on the executable target, unguarded or attacker-guarded
    PRIVILEGED = "privileged"        # reachable only with a role the attacker lacks
    UNREACHABLE = "unreachable"      # not present on the executable target
    UNKNOWN = "unknown"              # no executable target to check against


class Reconciliation(str, Enum):
    """How source and the executable target agree about an operation."""

    BOTH = "source+target"
    SOURCE_ONLY = "source-only"
    TARGET_ONLY = "target-only"
    UNCHECKED = "unchecked"


@dataclass
class ForgottenPath:
    """One reachable-but-overlooked execution path, with its reachability evidence."""

    path_id: str
    kind: str
    target: str
    subject: str                     # operation / slot / dependency the path is about
    description: str
    reachability: Reachability = Reachability.UNKNOWN
    reconciliation: Reconciliation = Reconciliation.UNCHECKED
    requires_privilege: tuple[str, ...] = ()
    mutates_protected_asset: bool = False
    security_relevant: bool = False
    evidence: list[str] = field(default_factory=list)
    unknowns: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utcnow)

    def is_candidate_lead(self) -> bool:
        """Reachable, needs no privilege the attacker lacks, and moves a protected asset."""
        return (self.reachability is Reachability.REACHABLE
                and self.security_relevant
                and not self.requires_privilege)

    def to_dict(self) -> dict:
        return {
            "path_id": self.path_id,
            "kind": self.kind,
            "kind_title": KIND_TITLE.get(self.kind, self.kind),
            "target": self.target,
            "subject": self.subject,
            "description": self.description,
            "reachability": self.reachability.value,
            "reconciliation": self.reconciliation.value,
            "requires_privilege": list(self.requires_privilege),
            "mutates_protected_asset": self.mutates_protected_asset,
            "security_relevant": self.security_relevant,
            "candidate_lead": self.is_candidate_lead(),
            "evidence": list(self.evidence),
            "unknowns": list(self.unknowns),
            "created_at": self.created_at,
        }


@dataclass
class ForgottenPathReport:
    """Every path investigated, and an honest tally."""

    target: str
    paths: list[ForgottenPath] = field(default_factory=list)
    surface_unknowns: list[str] = field(default_factory=list)

    def add(self, p: ForgottenPath) -> ForgottenPath:
        self.paths.append(p)
        return p

    def candidates(self) -> list[ForgottenPath]:
        return [p for p in self.paths if p.is_candidate_lead()]

    def by_kind(self, kind: str) -> list[ForgottenPath]:
        return [p for p in self.paths if p.kind == kind]

    def kinds_investigated(self) -> list[str]:
        return sorted({p.kind for p in self.paths})

    def discrepancies(self) -> list[ForgottenPath]:
        """Source/target disagreements -- a path to reconcile before trusting either."""
        return [p for p in self.paths
                if p.reconciliation in (Reconciliation.SOURCE_ONLY, Reconciliation.TARGET_ONLY)]

    def verdict_line(self) -> str:
        cands = self.candidates()
        if cands:
            return (f"{len(cands)} candidate lead(s) among {len(self.paths)} path(s): "
                    f"{', '.join(sorted({p.kind for p in cands}))}. These are paths to "
                    f"TEST, not vulnerabilities.")
        return (f"{len(self.paths)} path(s) investigated across "
                f"{len(self.kinds_investigated())} kind(s); no reachable, unprivileged, "
                f"asset-moving path found. This is 'not found on the read surface', NOT "
                f"a proof the paths are safe.")

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "verdict": self.verdict_line(),
            "paths": [p.to_dict() for p in self.paths],
            "candidates": [p.to_dict() for p in self.candidates()],
            "discrepancies": [p.to_dict() for p in self.discrepancies()],
            "kinds_investigated": self.kinds_investigated(),
            "surface_unknowns": list(self.surface_unknowns),
        }


# --------------------------------------------------------------------------- #
# Reconciliation against the executable target
# --------------------------------------------------------------------------- #

def reconcile(surface: TargetSurface, target: Any) -> dict[str, Reconciliation]:
    """Map each surface operation to how source and the executable target agree.

    ``target`` is an executable :class:`~blackheart.statespace.model.SequenceTarget`
    (or ``None``). With no target, every operation is ``UNCHECKED`` -- never
    assumed present.
    """
    if target is None:
        return {name: Reconciliation.UNCHECKED for name in surface.names()}
    try:
        target_ops = {op.name for op in target.ops()}
    except Exception:  # noqa: BLE001 -- a target that cannot list ops is unchecked
        return {name: Reconciliation.UNCHECKED for name in surface.names()}
    out: dict[str, Reconciliation] = {}
    for name in surface.names():
        out[name] = Reconciliation.BOTH if name in target_ops else Reconciliation.SOURCE_ONLY
    return out


def _op_mutates(op: SurfaceOperation) -> bool:
    """Does the operation look like it changes protected state?"""
    if op.mutability in ("view", "pure"):
        return False
    # A mutating function with no asset hint may still write state; be inclusive
    # here (this flag drives *priority*, the verifier decides the rest).
    return True


def _security_relevant(surface: TargetSurface, op: SurfaceOperation) -> bool:
    """Is a transition through this operation security-relevant?

    True when it mutates state and either touches a declared asset, is guarded
    (so it is *meant* to be protected), or is a value-moving operation by name.
    """
    if not _op_mutates(op):
        return False
    if op.guard_roles:
        return True
    low = op.name.lower()
    if any(k in low for k in ("transfer", "withdraw", "mint", "burn", "deposit",
                              "approve", "upgrade", "initialize", "setowner",
                              "admin", "sweep", "rescue", "claim")):
        return True
    return bool(surface.assets)


# --------------------------------------------------------------------------- #
# Discovery rules
# --------------------------------------------------------------------------- #

def discover(surface: TargetSurface, *, target: Any = None,
             history: Any = None) -> ForgottenPathReport:
    """Enumerate the overlooked paths of a target surface.

    Every rule reads the surface (and, when supplied, the deployment history) and
    records what it found *and* what it could not establish. Nothing is asserted
    reachable unless the executable target declares it.
    """
    report = ForgottenPathReport(target=surface.target,
                                 surface_unknowns=list(surface.unknowns))
    recon = reconcile(surface, target)

    def mk(kind: str, subject: str, description: str, *,
           privilege: Iterable[str] = (), security: bool = False,
           evidence: Iterable[str] = (), unknowns: Iterable[str] = (),
           forced_reach: Optional[Reachability] = None) -> ForgottenPath:
        r = forced_reach or _reach(recon.get(subject, Reconciliation.UNCHECKED), privilege)
        path = ForgottenPath(
            path_id=f"FP-{surface.target}-{kind}-{subject}",
            kind=kind, target=surface.target, subject=subject, description=description,
            reachability=r, reconciliation=recon.get(subject, Reconciliation.UNCHECKED),
            requires_privilege=tuple(privilege),
            mutates_protected_asset=security, security_relevant=security,
            evidence=list(evidence), unknowns=list(unknowns),
        )
        return report.add(path)

    for op in surface.operations:
        sec = _security_relevant(surface, op)
        priv = op.guard_roles
        ev = [f"surface:{op.name}", op.source] if op.source else [f"surface:{op.name}"]

        if op.deprecated:
            mk("deprecated-function", op.name,
               f"'{op.name}' is deprecated/legacy but is still declared on the surface",
               privilege=priv, security=sec, evidence=ev,
               unknowns=(["the deprecation may be documentation-only"] if not priv else []))

        if not op.documented and not op.deprecated:
            mk("undocumented-function", op.name,
               f"'{op.name}' is public but outside the documented workflow",
               privilege=priv, security=sec, evidence=ev,
               unknowns=(["no documented-entry-point list was available, so "
                          "'undocumented' is a structural observation"] if
                         not surface.documented_entry_points else []))

        if op.mutability == "payable" or op.name in ("fallback", "receive"):
            mk("fallback-receive", op.name,
               f"'{op.name}' accepts value / dispatches unmatched calls",
               privilege=priv, security=True, evidence=ev,
               unknowns=(["payable dispatch target is not resolved from the surface"]))

        if op.name in surface.initializers:
            mk("init-leftover", op.name,
               f"'{op.name}' is an initializer; it must be uncallable after setup",
               privilege=priv, security=True, evidence=ev)

        if any(k in op.name.lower() for k in ("approve", "allowance", "permit")):
            mk("stale-approval", op.name,
               f"'{op.name}' creates or consumes an approval that may outlive its purpose",
               privilege=priv, security=True, evidence=ev)

        if op.guard_roles and any(k in op.name.lower() for k in ("grant", "revoke", "role", "admin")):
            mk("stale-role", op.name,
               f"'{op.name}' changes a role; a historical grant may persist",
               privilege=priv, security=True, evidence=ev)

    # Delegatecall / external-call paths.
    for site in surface.delegatecall_sites:
        caller = site.split("->")[0]
        mk("delegatecall-path", caller,
           f"'{caller}' performs a delegatecall ({site}); code runs in the proxy's context",
           privilege=(surface.operation(caller).guard_roles
                      if surface.operation(caller) else ()),
           security=True, evidence=[f"surface:delegatecall:{site}"])

    # Dormant dependencies.
    for dep in surface.dependencies:
        mk("dormant-dependency", dep,
           f"'{dep}' is an external dependency that may be stale or uncontrolled",
           security=True, evidence=[f"surface:dependency:{dep}"])

    # Cross-contract entry points.
    for boundary in surface.trust_boundaries:
        mk("cross-contract-entry", boundary,
           f"'{boundary}' is a trust boundary; a peer may enter through it",
           security=True, evidence=[f"surface:boundary:{boundary}"])

    # Callback-driven transitions: value-moving ops that call out.
    for op in surface.operations:
        if any(k in op.name.lower() for k in ("withdraw", "redeem", "claim", "flashloan", "borrow")):
            mk("callback-transition", op.name,
               f"'{op.name}' moves value and may hand control to a callback before settling",
               privilege=op.guard_roles, security=True, evidence=[f"surface:{op.name}"])

    # Proxy history (from the deployment record, when present).
    if history is not None:
        _history_paths(surface, history, report, mk)

    # Alternate selectors: two names sharing a selector is a real collision signal;
    # a name with a known selector but no documented entry point is an alternate
    # route to the same behaviour.
    seen_sel: dict[str, list[str]] = {}
    for op in surface.operations:
        sel = op.selector()
        if sel:
            seen_sel.setdefault(sel, []).append(op.name)
    for sel, names in seen_sel.items():
        if len(names) > 1:
            mk("alternate-selector", "+".join(sorted(names)),
               f"operations {sorted(names)} share selector {sel} (collision or alias)",
               security=True, evidence=[f"surface:selector:{sel}"],
               unknowns=["a shared selector may be a parser artifact; verify against bytecode"])

    # Conditional functions: mutating ops with a stated precondition but no guard.
    for op in surface.operations:
        model_pre = getattr(op, "precondition", "")
        if model_pre and not op.guard_roles and _op_mutates(op):
            mk("conditional-function", op.name,
               f"'{op.name}' is gated only by a state precondition, not a role",
               security=_security_relevant(surface, op), evidence=[f"surface:{op.name}"])

    return report


def _reach(recon: Reconciliation, privilege: Iterable[str]) -> Reachability:
    if recon is Reconciliation.UNCHECKED:
        return Reachability.UNKNOWN
    if recon is Reconciliation.SOURCE_ONLY:
        return Reachability.UNREACHABLE
    return Reachability.PRIVILEGED if tuple(privilege) else Reachability.REACHABLE


def _history_paths(surface: TargetSurface, history: Any, report: ForgottenPathReport, mk) -> None:
    """Add paths that only the deployment history reveals (old implementations)."""
    impls = getattr(history, "implementations", None) or []
    for impl in impls:
        if getattr(impl, "current", False):
            continue
        address = getattr(impl, "address", "") or "unknown"
        mk("old-implementation", address,
           f"a previous implementation {address} exists in the deployment history",
           security=True,
           evidence=[f"history:implementation:{address}"],
           unknowns=["whether the previous implementation is still delegatecall-reachable "
                     "is not established without a bytecode check"],
           forced_reach=Reachability.UNKNOWN)
