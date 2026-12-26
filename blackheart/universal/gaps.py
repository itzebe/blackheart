"""Capability gaps: exactly what this environment needs and this host lacks.

Discovery says what the target *is*; this module says what that implies and what
is missing, with one status per capability that a later stage can act on. The
statuses are deliberately not a boolean:

``PRESENT``       the binary resolves on this host (checked, not assumed)
``INSTALLABLE``   a registered, pinned recipe can install it (free, no key)
``MANUAL``        no safe automated recipe; the operator installs it, docs named
``UNREGISTERED``  the environment needs a tool the registry has never heard of;
                  this is the honest "the toolchain must grow" signal
``LIBRARY``       a dependency, not a binary -- reported, never gated on

The gap analysis is built on the existing :func:`blackheart.toolchain.provision.plan_provision`
(so it cannot disagree with ``ingest --install-tools``) and adds the descriptor's
local runtimes and analysers that the language registry does not carry.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..toolchain.provision import PROVISION_SPECS, plan_provision
from .discovery import TechnologyReport

__all__ = ["CapabilityGap", "GapReport", "analyse_gaps", "needs_search",
           "render_gaps"]

_SAFE_KINDS = frozenset({"pip", "cargo", "go", "npm", "engines", "solc"})
_MANUAL_KINDS = frozenset({"manual", "library", "install.sh", "apt"})


@dataclass
class CapabilityGap:
    capability: str
    required_for: str
    status: str
    tool: str = ""
    kind: str = ""
    command: str = ""
    docs: str = ""
    note: str = ""
    required: bool = True
    #: Proposals from a web search for this capability (never an install).
    proposals: list = field(default_factory=list)

    @property
    def blocking(self) -> bool:
        """A missing *required* executable blocks execution.

        A library is the project's own dependency and never gates; a recommended
        analyser the environment does not need to run is reported without
        blocking, because calling it required would make every tree permanently
        incomplete for a tool nobody installed.
        """
        return self.required and self.status in ("INSTALLABLE", "MANUAL", "UNREGISTERED")

    def to_dict(self) -> dict:
        return {"capability": self.capability, "required_for": self.required_for,
                "status": self.status, "tool": self.tool, "kind": self.kind,
                "proposals": list(self.proposals),
                "command": self.command, "docs": self.docs, "note": self.note,
                "required": self.required, "blocking": self.blocking}


@dataclass
class GapReport:
    source: str
    gaps: list[CapabilityGap] = field(default_factory=list)
    compile: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def present(self) -> list[CapabilityGap]:
        return [g for g in self.gaps if g.status == "PRESENT"]

    @property
    def installable(self) -> list[CapabilityGap]:
        return [g for g in self.gaps if g.status == "INSTALLABLE"]

    @property
    def manual(self) -> list[CapabilityGap]:
        return [g for g in self.gaps if g.status in ("MANUAL", "UNREGISTERED")]

    @property
    def searchable(self) -> list[CapabilityGap]:
        """Manual gaps a search filled with at least one installable proposal."""
        return [g for g in self.manual
                if any(p.get("installable") for p in g.proposals if isinstance(p, dict))]

    @property
    def searched(self) -> bool:
        return any(g.proposals for g in self.gaps)

    @property
    def blocking(self) -> list[CapabilityGap]:
        return [g for g in self.gaps if g.blocking]

    @property
    def status(self) -> str:
        if not self.gaps:
            return "BLOCKED"
        if not self.blocking:
            return "READY"
        if all(g.status == "INSTALLABLE" for g in self.blocking):
            return "INSTALLABLE"
        return "INCOMPLETE"

    def to_dict(self) -> dict:
        return {
            "source": self.source, "status": self.status,
            "present": [g.to_dict() for g in self.present],
            "installable": [g.to_dict() for g in self.installable],
            "manual": [g.to_dict() for g in self.manual],
            "blocking": [g.capability for g in self.blocking],
            "searchable": [g.capability for g in self.searchable],
            "compile": list(self.compile), "notes": list(self.notes),
        }


def needs_search(gap: "CapabilityGap") -> bool:
    """Whether a gap is one the web could fill.

    A *required* capability the registry cannot supply is the case: MANUAL and
    UNREGISTERED mean "a recipe is missing", which is exactly what a search can
    propose. A present or installed tool is not searched, and neither is an
    optional one -- installing an optional analyser is an operator's choice, not
    a gap in the engagement.
    """
    return gap.required and gap.status in ("MANUAL", "UNREGISTERED")


def _search_for_gap(gap: "CapabilityGap", search, *, limit: int) -> list[dict]:
    """Ask the web for the tool a gap names, and keep the proposals as evidence.

    Never installs: a search is how the layer fills the registry's own blind spot,
    and the operator's acceptance is what changes the host.
    """
    if search is None:
        return []
    capability = (gap.tool or gap.capability).replace(" for ", " ")
    try:
        result = search.search(capability, limit=limit)
    except Exception as exc:  # noqa: BLE001 -- a failed search is a gap
        return [{"error": f"{type(exc).__name__}: {exc}"}]
    return [c.to_dict() for c in result.candidates]


def analyse_gaps(report: TechnologyReport, *,
                 resolver: Optional[Callable[..., Any]] = None,
                 search=None, search_limit: int = 3) -> GapReport:
    """Compute the gap report for a discovered technology report."""
    gaps: list[CapabilityGap] = []
    seen: set[str] = set()

    # 1. Registered tools per detected language (the shared planner).
    plan = plan_provision(report.root, resolver=resolver)
    for step in plan.steps:
        if not step.tool:
            gaps.append(CapabilityGap(
                capability=f"{step.language} toolchain",
                required_for=f"{step.language} analysis",
                status="UNREGISTERED",
                note="no verified toolchain is registered for this language"))
            continue
        spec = step.spec
        if step.installed is True:
            status = "PRESENT"
        elif step.installed is None:
            status = "LIBRARY"
        elif spec is not None and spec.kind in _SAFE_KINDS:
            status = "INSTALLABLE"
        elif spec is not None and spec.kind in ("manual", "install.sh", "apt"):
            status = "MANUAL"
        else:
            status = "UNREGISTERED"
        required = True
        note = ""
        if (report.ecosystem_tools
                and step.tool.casefold() not in set(report.ecosystem_tools)):
            # The language registry covers every variant of a language; the
            # descriptor names the variant this tree actually is. A tool the
            # descriptor never names is reported, never required.
            required = False
            note = (f"not named by the {report.ecosystem} descriptor; the "
                    f"registry lists it for another variant of {step.language}")
        gaps.append(CapabilityGap(
            capability=f"{step.tool} for {step.language}",
            required_for=f"{step.language} analysis",
            status=status, tool=step.tool,
            kind=(spec.kind if spec else "unregistered"),
            command=(spec.command if spec else ""),
            docs=(spec.docs if spec else ""),
            note=note, required=required,
        ))
        seen.add(step.tool.casefold())

    # 2. The descriptor's local runtimes and analysers, if the registry missed them.
    for req in report.requirements:
        if req.name.casefold() in seen:
            continue
        spec = PROVISION_SPECS.get(req.name.casefold())
        if req.available:
            status = "PRESENT"
        elif spec is not None and spec.kind in _SAFE_KINDS:
            status = "INSTALLABLE"
        elif spec is not None:
            status = "MANUAL"
        else:
            status = "UNREGISTERED"
        gaps.append(CapabilityGap(
            capability=f"{req.name} ({req.purpose})",
            required_for=req.purpose, status=status, tool=req.name,
            required=req.required,
            kind=(spec.kind if spec else req.kind),
            command=(spec.command if spec else ""),
            docs=(spec.docs if spec else ""),
            note=("" if spec else
                  "no pinned recipe is registered; the operator installs it from "
                  "the environment's official documentation"),
        ))
        seen.add(req.name.casefold())

    notes = list(plan.notes)
    if report.ecosystem == "unknown":
        notes.append("the ecosystem is unknown; only the generic scanner and the "
                     "language readers can act until a descriptor exists")
    # 3. For every capability still missing, search the web for a tool the
    #    registry does not know. This is the registry's own blind spot made
    #    visible: an installable proposal is named, and nothing is installed.
    if search is not None:
        for gap in gaps:
            if not needs_search(gap):
                continue
            gap.proposals = _search_for_gap(gap, search, limit=search_limit)

    return GapReport(source=report.root, gaps=gaps, compile=list(plan.compile),
                     notes=notes)


def render_gaps(report: GapReport) -> str:
    lines = [f"capability gaps: {report.status}"]
    for gap in report.gaps:
        suffix = f" -> {gap.command}" if gap.command else (f" ({gap.note})" if gap.note else "")
        lines.append(f"  [{gap.status:12}] {gap.capability}{suffix}")
    return "\n".join(lines)
