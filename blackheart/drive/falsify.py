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


def _record_id(probe: Probe) -> str:
    import hashlib

    digest = hashlib.sha256(
        f"{probe.hypothesis_id}|{probe.command}|{probe.status}".encode()
    ).hexdigest()[:16]
    return f"falsify:{probe.hypothesis_id}:{digest}"


def probe_from_run(run, *, hypothesis_id: str, claim: str, command: str,
                   expected: str) -> Probe:
    """Map a fork runner's ``ProbeRun`` to a falsification status.

    ``PASS`` is a reproduction of the declared scenario (``CONFIRMED``); ``FAIL``
    is a refutation (``REFUTED``); ``BLOCKED`` and ``INCOMPLETE`` are never read
    as a refutation -- they are ``UNTESTABLE`` / ``UNFALSIFIED``.
    """
    run_status = str(getattr(run, "status", ""))
    mapping = {"PASS": CONFIRMED, "FAIL": REFUTED,
               "BLOCKED": UNTESTABLE, "INCOMPLETE": UNFALSIFIED}
    status = mapping.get(run_status, UNTESTABLE)
    detail = str(getattr(run, "detail", "") or "")
    return Probe(hypothesis_id=hypothesis_id, claim=claim, command=command,
                 expected=expected, observed=detail, status=status,
                 detail=f"{run_status}: {detail}" if detail else run_status)


def settle_spec(spec: dict, *, compatibility, target_component: str,
                repository: str, commit: str = "", rpc_url: str = "",
                block=None, timeout: int = 600, runner=None) -> Probe:
    """Run a declared probe spec through the gated fork runner and settle it.

    A spec without a ``scenario`` or a ``lead`` is ``UNFALSIFIED`` -- the prober
    never invents calldata, so there is nothing to run.
    """
    from ..manipulation.prober import run_probe

    scenario = spec.get("scenario") or {}
    lead = str(spec.get("lead") or spec.get("primitive") or "")
    hypothesis_id = str(spec.get("hypothesis_id") or lead)
    claim = str(spec.get("claim") or "")
    command = str(spec.get("command") or "")
    expected = str(spec.get("expected") or "")
    if not lead or not scenario.get("calls"):
        return Probe(hypothesis_id=hypothesis_id, claim=claim, command=command,
                     expected=expected, status=UNFALSIFIED,
                     detail=("no lead/scenario; write a spec with a 'lead' and a "
                             "'scenario', or run `blackheart manipulation probe "
                             "--lead <id> --template` for a skeleton"))
    run = run_probe(lead, scenario, compatibility=compatibility,
                    target_component=target_component or lead,
                    repository=repository, commit=commit, rpc_url=rpc_url,
                    block=block, timeout=timeout, runner=runner)
    return probe_from_run(run, hypothesis_id=hypothesis_id, claim=claim,
                          command=command, expected=expected)


def remember_probe(probe: Probe, memory, *, target: str = "",
                   vulnerability_class: str = "") -> Optional[str]:
    """Write a settled probe to the research memory; return the record id.

    A ``REFUTED`` probe becomes ``DISPROVEN`` (the hypothesis engine then refuses
    to re-run it without new evidence). A ``CONFIRMED`` reproduction is
    ``UNCONFIRMED`` -- a PASS reproduces the declared scenario, it is not a
    finding. An ``UNFALSIFIED``/``UNTESTABLE`` probe settled nothing and is not
    written.
    """
    from ..models import InvestigationStatus, ResearchRecord

    if probe.status == REFUTED:
        status = InvestigationStatus.DISPROVEN.value
    elif probe.status == CONFIRMED:
        status = InvestigationStatus.UNCONFIRMED.value
    else:
        return None
    record = ResearchRecord(
        record_id=_record_id(probe),
        target=target or probe.hypothesis_id,
        vulnerability_class=vulnerability_class,
        hypothesis=probe.claim,
        commands=[probe.command] if probe.command else [],
        expected_outcome=probe.expected,
        actual_outcome=probe.observed,
        false_positive_reason=probe.detail if probe.status == REFUTED else "",
        lessons=[probe.detail] if probe.detail else [],
        status=status,
    )
    memory.save(record)
    return record.record_id


#: The real command that settles an action, by kind (verified against `--help`).
#: Only known values are filled; a guessed record/repository/RPC would be fake.
_PROBE_COMMAND = {
    "witness": ("blackheart poc run --compatibility <RECORD> "
                "--target-component {target} --repository <repository>"),
    "claim": "blackheart interrogate {path}",
    "flow": "blackheart dataflow {path}",
    "chain": ("blackheart falsify run --spec <spec-{target}.json> "
              "--compatibility <RECORD> --repository <repository> --rpc <RPC>"),
    "primitive": ("blackheart falsify run --spec <spec-{target}.json> "
                  "--compatibility <RECORD> --repository <repository> --rpc <RPC>"),
    "function": "blackheart interrogate {path}",
    "protocol": "blackheart pipeline --source {path} --protocol --contract {caller}",
}


def probe_for_action(action, *, path: str = "") -> Probe:
    """An ``UNFALSIFIED`` probe naming the exact, *real* command that settles ``action``.

    Every command matches the CLI as shipped (checked against ``--help``). Only
    values already known are filled -- the drive's ``path`` and the action's
    target; a compatibility record, repository, scenario file and RPC are left as
    placeholders, because guessing them would be a fake probe.
    """
    kind = getattr(action, "kind", "")
    target = str(getattr(action, "target", ""))
    template = _PROBE_COMMAND.get(kind, "blackheart hunt --target <fixture>")
    caller = target.partition(" -> ")[0].strip()
    command = (template.replace("{target}", target)
                       .replace("{caller}", caller)
                       .replace("{path}", path or "<path>"))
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
    "probe_from_run", "settle_spec", "remember_probe",
    "UNFALSIFIED", "REFUTED", "CONFIRMED", "UNTESTABLE", "STATUSES",
]
