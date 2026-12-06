"""PoC-first hypothesis probes: a lead is never a finding.

The Polymesh and Morpheus engagements taught this the hard way. Static reasoning
produced plausible leads -- a "freeze bypass", a "referrer accounting" bug, a
"claim-lock" variant -- that a *runnable* probe refuted. Only the probe settled
them. This module makes that discipline explicit and machine-checkable:

* a :class:`Probe` is a hypothesis plus the exact command that would settle it;
* a probe that has not run is ``UNFALSIFIED`` -- a lead, never a finding;
* a probe that ran and failed ``REFUTED`` the hypothesis (recorded, not lost);
* a probe that ran and passed ``CONFIRMED`` it, and :meth:`ProbeLedger.record`
  refuses ``CONFIRMED`` without the observed evidence, mirroring the findings
  repository's evidence gate.

Nothing here runs a probe. It records what was actually run and refuses to
upgrade a hypothesis beyond what was observed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

UNFALSIFIED = "UNFALSIFIED"
REFUTED = "REFUTED"
CONFIRMED = "CONFIRMED"
UNTESTABLE = "UNTESTABLE"

STATUSES = (UNFALSIFIED, REFUTED, CONFIRMED, UNTESTABLE)


class ProbeRefused(RuntimeError):
    """A ``CONFIRMED`` probe with no evidence, or an unknown status."""


@dataclass
class Probe:
    """One hypothesis and the command that settles it."""

    hypothesis_id: str
    claim: str
    command: str
    expected: str = ""
    observed: str = ""
    exit_code: Optional[int] = None
    status: str = UNFALSIFIED
    detail: str = ""

    def as_dict(self) -> dict:
        return {
            "hypothesis_id": self.hypothesis_id,
            "claim": self.claim,
            "command": self.command,
            "expected": self.expected,
            "observed": self.observed,
            "exit_code": self.exit_code,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass
class ProbeLedger:
    probes: list[Probe] = field(default_factory=list)

    def record(self, probe: Probe) -> Probe:
        if probe.status not in STATUSES:
            raise ProbeRefused(f"unknown probe status {probe.status!r}")
        if probe.status == CONFIRMED and not probe.observed.strip():
            raise ProbeRefused(
                f"probe {probe.hypothesis_id!r} claims CONFIRMED with no observed "
                "evidence; a lead is never a finding"
            )
        self.probes.append(probe)
        return probe

    def by_status(self, status: str) -> list[Probe]:
        return [p for p in self.probes if p.status == status]

    def summary(self) -> dict:
        return {
            "total": len(self.probes),
            "unfalsified": len(self.by_status(UNFALSIFIED)),
            "refuted": len(self.by_status(REFUTED)),
            "confirmed": len(self.by_status(CONFIRMED)),
            "untestable": len(self.by_status(UNTESTABLE)),
        }

    def as_dicts(self) -> list[dict]:
        return [p.as_dict() for p in self.probes]


def settle(*, hypothesis_id: str, claim: str, command: str, expected: str,
           ran: bool, exit_code: Optional[int] = None,
           observed: str = "") -> Probe:
    """Map a probe run to a status. Never ``CONFIRMED`` without observed output."""
    if not ran:
        return Probe(hypothesis_id, claim, command, expected=expected,
                     status=UNFALSIFIED,
                     detail="probe not run; a lead, not a finding")
    if exit_code == 0 and observed.strip():
        return Probe(hypothesis_id, claim, command, expected=expected,
                     observed=observed, exit_code=exit_code, status=CONFIRMED)
    return Probe(hypothesis_id, claim, command, expected=expected,
                 observed=observed, exit_code=exit_code, status=REFUTED,
                 detail=(observed.strip() or f"probe exited {exit_code}"))


#: The command that settles an action, by kind. A template, not a run.
_PROBE_COMMAND = {
    "witness": "blackheart poc run --sequence <steps> --rpc <RPC>",
    "claim": "blackheart interrogate <path> --claim <key>",
    "flow": "blackheart dataflow <path>",
    "chain": "blackheart manipulation probe <path> --primitive <id> --rpc <RPC>",
    "primitive": "blackheart manipulation probe <path> --primitive <id> --rpc <RPC>",
    "function": "blackheart interrogate <path>",
}


def probe_for_action(action) -> Probe:
    """An ``UNFALSIFIED`` probe naming the exact command that would settle ``action``.

    The command is a template: ``<path>``/``<key>``/``<RPC>`` are left for the
    operator to fill, because a guessed path would be a fake probe. Only the
    target that is *already known* (a primitive id) is substituted.
    """
    kind = getattr(action, "kind", "")
    target = str(getattr(action, "target", ""))
    command = _PROBE_COMMAND.get(kind, "blackheart hunt <path> --compatibility <record>")
    if kind in ("primitive", "chain"):
        command = command.replace("<id>", target)
    return Probe(
        hypothesis_id=str(getattr(action, "id", "")),
        claim=getattr(action, "reason", "") or getattr(action, "detail", ""),
        command=command,
        expected=f"{kind} {target} settles as FOUND or REFUTED",
        status=UNFALSIFIED,
        detail="a lead is never a finding; run the probe",
    )


__all__ = [
    "Probe", "ProbeLedger", "ProbeRefused", "settle", "probe_for_action",
    "UNFALSIFIED", "REFUTED", "CONFIRMED", "UNTESTABLE", "STATUSES",
]
