"""Executable checks for classes an invariant model cannot express.

An invariant model asks what a state machine can reach. Some classes are not a
state machine at all: a wallet that renders one action and signs another, an RPC
that answers with a different balance than the chain holds, a prompt that pastes
tool output into an instruction, a verifying key with no ceremony behind it, a
transaction that does not fit. For those, the honest instrument is a *check*: a
deterministic, offline-or-injectable function over the artifact the class lives
in, which returns leads with their evidence and states the limitation it cannot
close.

A check is not a search engine and a lead is never a finding. Every check is
listed in :data:`CHECKS`, and the taxonomy ledger resolves a ``LEAD`` row against
this registry, so a row cannot claim a check that does not exist.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

#: A check produced a lead, found nothing, could not run, or ran incompletely.
LEAD = "LEAD"
NO_LEADS = "NO_LEADS"
BLOCKED = "BLOCKED"
INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True)
class Lead:
    """One observation a check makes, with the evidence that produced it."""

    rule: str
    title: str
    evidence: dict[str, Any] = field(default_factory=dict)
    severity: str = "medium"

    def to_dict(self) -> dict:
        return {"rule": self.rule, "title": self.title,
                "severity": self.severity, "evidence": dict(self.evidence)}


@dataclass
class CheckResult:
    """What one check observed, and what it could not see."""

    check_id: str
    status: str
    leads: list[Lead] = field(default_factory=list)
    limitation: str = ""
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def clean(self) -> bool:
        """A check is only clean when it ran and found nothing -- never blocked."""
        return self.status == NO_LEADS

    def to_dict(self) -> dict:
        return {"check": self.check_id, "status": self.status,
                "leads": [lead.to_dict() for lead in self.leads],
                "limitation": self.limitation, "detail": dict(self.detail)}


@dataclass(frozen=True)
class CheckSpec:
    """One registered check: its id, the class it covers, and how to run it."""

    check_id: str
    title: str
    limitation: str
    runner: Callable[..., CheckResult]


def _spec(check_id: str, title: str, limitation: str,
          runner: Callable[..., CheckResult]) -> CheckSpec:
    return CheckSpec(check_id, title, limitation, runner)


def _registry() -> dict[str, CheckSpec]:
    from .chain_truth import check_chain_truth
    from .dns_integrity import inspect_dns
    from .metadata import verify_metadata
    from .prompt_boundary import inspect_prompt
    from .rwys import check_evm, check_solana
    from .solana_tx import check_plan
    from .zk_ceremony import inspect_ceremony

    specs = [
        _spec("rwys-evm", "Read what you sign: EVM calldata against the declared intent",
              "the check compares the calldata to the intent it is given; it cannot "
              "see what a UI actually rendered",
              check_evm),
        _spec("rwys-solana", "Read what you sign: a Solana message against the declared intent",
              "the check decodes a legacy message; a versioned message with address "
              "lookup tables is reported, not guessed",
              check_solana),
        _spec("chain-truth", "Two independent endpoints must agree on the same read",
              "agreement between two endpoints is not proof of correctness; a "
              "single endpoint is INCOMPLETE, never clean",
              check_chain_truth),
        _spec("metadata-integrity", "A token's metadata content must match its on-chain hash",
              "the check binds content to the hash it is given; it does not prove the "
              "hash on chain is the right one",
              verify_metadata),
        _spec("dns-integrity", "A frontend domain's DNS posture (DNSSEC, CAA, records)",
              "an observation of the records now; it is not proof of a hijack and it "
              "does not see a registrar compromise",
              inspect_dns),
        _spec("solana-txcheck", "A Solana transaction plan: ALT freeze, signer supply, size",
              "the plan is declared; the check does not assemble the transaction itself",
              check_plan),
        _spec("prompt-boundary", "Untrusted content must be framed before it enters a prompt",
              "the check reads a template; it does not run the agent or see the "
              "content that will arrive",
              inspect_prompt),
        _spec("zk-ceremony", "A verifying key must carry the ceremony that produced it",
              "a transcript proves provenance was recorded, never that the ceremony "
              "was honest",
              inspect_ceremony),
    ]
    return {spec.check_id: spec for spec in specs}


def check_ids() -> tuple[str, ...]:
    return tuple(sorted(CHECKS))


def get(check_id: str) -> CheckSpec:
    if check_id not in CHECKS:
        raise KeyError(f"unknown check: {check_id} (known: {', '.join(check_ids())})")
    return CHECKS[check_id]


def result(check_id: str, status: str, leads: list[Lead] | None = None,
           detail: dict[str, Any] | None = None) -> CheckResult:
    """Build a result with the check's own limitation attached."""
    return CheckResult(check_id=check_id, status=status, leads=leads or [],
                       limitation=CHECKS[check_id].limitation, detail=detail or {})


def summarise(results: list[CheckResult]) -> str:
    """One line per check: status, lead count, and the first lead's rule."""
    lines = []
    for res in results:
        head = f"{res.check_id:18s} {res.status:10s} {len(res.leads)} lead(s)"
        if res.leads:
            head += f" -- {res.leads[0].rule}: {res.leads[0].title}"
        lines.append(head)
    return "\n".join(lines)


#: Every registered check, by id. The taxonomy ledger resolves against this.
#: Built at the end of the module so each check module can import ``result``.
CHECKS: dict[str, CheckSpec] = _registry()
