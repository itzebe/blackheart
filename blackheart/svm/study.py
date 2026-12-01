"""Study the target first, then try to disprove the idea before spending a probe.

A probe costs a live call and, worse, invites belief in whatever it returns. So
BLACKHEART studies first: it binds the source tree, reads the chain metadata,
and then attempts to *disprove* the hypothesis with the cheapest evidence
available. A hypothesis that can be killed offline is killed, and no probe runs.
A hypothesis that could not be tested at all is not "probably fine" -- it is
``UNTESTABLE`` and the probe is refused.

Only a hypothesis that survived a real attempt may be probed. This is the same
rule as ``blackheart belief``, applied one layer earlier: falsify before you
believe, and refuse when you could not.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .accounts import AccountError, AltTable, decode_cpi_contexts, read_u64, resolve_contexts
from .rpc import SvmRpc, SvmRpcError

REFUTED = "REFUTED"
SURVIVED = "SURVIVED"
UNTESTABLE = "UNTESTABLE"

STATUSES = (REFUTED, SURVIVED, UNTESTABLE)


class StudyError(RuntimeError):
    """The hypothesis was not studied, was disproved, or could not be tested."""

    def __init__(self, message: str, report: "StudyReport | None" = None):
        super().__init__(message)
        self.report = report


@dataclass(frozen=True)
class StudyClaim:
    """One checkable statement, with what was actually done about it."""

    statement: str
    method: str
    outcome: str
    evidence: str

    def __post_init__(self) -> None:
        if self.outcome not in STATUSES:
            raise ValueError(f"unknown outcome {self.outcome!r}")

    def to_dict(self) -> dict:
        return {"statement": self.statement, "method": self.method,
                "outcome": self.outcome, "evidence": self.evidence}


@dataclass(frozen=True)
class StudyReport:
    hypothesis: str
    target: str
    claims: tuple[StudyClaim, ...]
    digest: str
    status: str

    def to_dict(self) -> dict:
        return {"hypothesis": self.hypothesis, "target": self.target,
                "digest": self.digest, "status": self.status,
                "claims": [c.to_dict() for c in self.claims]}

    def dumps(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def save(self, path: str | Path) -> Path:
        destination = Path(path)
        destination.write_text(self.dumps(), encoding="utf-8")
        return destination

    @classmethod
    def load(cls, path: str | Path) -> "StudyReport":
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            hypothesis=payload["hypothesis"], target=payload["target"],
            digest=payload["digest"], status=payload["status"],
            claims=tuple(StudyClaim(**c) for c in payload["claims"]),
        )

    @property
    def refuted(self) -> tuple[StudyClaim, ...]:
        return tuple(c for c in self.claims if c.outcome == REFUTED)

    @property
    def untestable(self) -> tuple[StudyClaim, ...]:
        return tuple(c for c in self.claims if c.outcome == UNTESTABLE)


def _aggregate(claims: tuple[StudyClaim, ...]) -> str:
    """A single refutation kills the idea; one untested claim blocks the probe."""
    if any(c.outcome == REFUTED for c in claims):
        return REFUTED
    if any(c.outcome == UNTESTABLE for c in claims) or not claims:
        return UNTESTABLE
    return SURVIVED


def _source_digest(path: str | Path | None) -> str:
    if path is None:
        return ""
    from ..belief.ledger import tree_digest

    return tree_digest(path)


def _check_program_deployed(rpc: SvmRpc, program: str) -> StudyClaim:
    statement = "the program is deployed and executable"
    try:
        account = rpc.account(program)
    except SvmRpcError as exc:
        return StudyClaim(statement, "getAccountInfo", UNTESTABLE, str(exc))
    if not account:
        return StudyClaim(statement, "getAccountInfo", REFUTED,
                          f"{program} does not exist")
    executable = bool(account.get("executable"))
    return StudyClaim(
        statement, "getAccountInfo",
        SURVIVED if executable else REFUTED,
        f"{program} executable={executable} owner={account.get('owner')}",
    )


def _check_alt_resolves(rpc: SvmRpc, market: str, alt: str, cpi_offset: int) -> StudyClaim:
    statement = "every CPI account index the market stores resolves inside its lookup table"
    try:
        market_data = rpc.account_bytes(market)
        table = AltTable.from_bytes(alt, rpc.account_bytes(alt))
        contexts, _ = decode_cpi_contexts(market_data, cpi_offset)
        resolved = resolve_contexts(contexts, table)
    except (SvmRpcError, AccountError) as exc:
        return StudyClaim(statement, "cpi_accounts x address-lookup-table",
                          UNTESTABLE, str(exc))
    if not contexts:
        return StudyClaim(statement, "cpi_accounts x address-lookup-table",
                          UNTESTABLE, "the market stores no CPI contexts at that offset")
    return StudyClaim(
        statement, "cpi_accounts x address-lookup-table", SURVIVED,
        f"{len(contexts)} contexts resolved: "
        + ", ".join(r["pubkey"][:8] for r in resolved),
    )


def _check_watermark_mirror(
    rpc: SvmRpc, market: str, alt: str, cpi_offset: int, emissions_offset: int
) -> StudyClaim:
    """The Lead-B invariant: a stored watermark must equal the external claimable.

    When it does, a hypothesis that depends on the two drifting apart is dead,
    and it dies here -- offline, before a single probe is spent.
    """
    statement = "the market watermark equals the position's reported claimable"
    try:
        market_data = rpc.account_bytes(market)
        table = AltTable.from_bytes(alt, rpc.account_bytes(alt))
        contexts, _ = decode_cpi_contexts(market_data, cpi_offset)
        if not contexts:
            raise AccountError("no CPI contexts")
        targets = [r["pubkey"] for r in resolve_contexts(contexts, table)]
        count = int.from_bytes(market_data[emissions_offset:emissions_offset + 4], "little")
        watermarks = [
            read_u64(market_data, emissions_offset + 4 + i * 72 + 64)
            for i in range(count)
        ]
    except (SvmRpcError, AccountError) as exc:
        return StudyClaim(statement, "market watermark x position claimable",
                          UNTESTABLE, str(exc))

    # Any of the resolved accounts may hold the reported claimable; a check that
    # looks only at the first one reports "survived" for the wrong reason.
    claimable: list[int] = []
    holders: dict[int, str] = {}
    for target in targets:
        try:
            values = _scan_claimables(rpc.account_bytes(target))
        except SvmRpcError:
            continue
        for value in values:
            holders.setdefault(value, target)
        claimable.extend(values)
    if not claimable:
        return StudyClaim(statement, "market watermark x position claimable",
                          UNTESTABLE, "no claimable field found in the position account")
    matches = [w for w in watermarks if w in claimable]
    if matches:
        return StudyClaim(
            statement, "market watermark x position claimable", REFUTED,
            f"watermarks {watermarks} appear verbatim in "
            f"{holders[matches[0]]}: the mirror is exact, so it cannot drift",
        )
    return StudyClaim(
        statement, "market watermark x position claimable", SURVIVED,
        f"watermarks {watermarks} not found among position values {claimable[:6]}",
    )


def _scan_claimables(data: bytes) -> list[int]:
    """Plausible u64 claimable values: large, but not key material."""
    out = []
    for offset in range(0, len(data) - 8):
        value = int.from_bytes(data[offset:offset + 8], "little")
        if 1_000_000 < value < 10 ** 18:
            out.append(value)
    return out


def study(
    hypothesis: str,
    *,
    path: str | Path | None = None,
    rpc_url: str | None = None,
    program: str | None = None,
    market: str | None = None,
    alt: str | None = None,
    cpi_offset: int | None = None,
    emissions_offset: int | None = None,
    extra_checks: tuple[StudyClaim, ...] = (),
) -> StudyReport:
    """Study everything available, then try to disprove the hypothesis.

    Each check that cannot be run is recorded as ``UNTESTABLE`` rather than
    skipped: an untested claim must block the probe, or the gate is theatre.
    """
    claims: list[StudyClaim] = list(extra_checks)
    rpc = SvmRpc(rpc_url) if rpc_url else None

    if program:
        if rpc is None:
            claims.append(StudyClaim("the program is deployed and executable",
                                     "getAccountInfo", UNTESTABLE, "no RPC endpoint given"))
        else:
            claims.append(_check_program_deployed(rpc, program))
    if market and alt and cpi_offset is not None:
        if rpc is None:
            claims.append(StudyClaim(
                "every CPI account index the market stores resolves inside its lookup table",
                "cpi_accounts x address-lookup-table", UNTESTABLE, "no RPC endpoint given"))
        else:
            claims.append(_check_alt_resolves(rpc, market, alt, cpi_offset))
            if emissions_offset is not None:
                claims.append(_check_watermark_mirror(
                    rpc, market, alt, cpi_offset, emissions_offset))

    frozen = tuple(claims)
    return StudyReport(
        hypothesis=hypothesis, target=str(path) if path else (program or market or ""),
        claims=frozen, digest=_source_digest(path), status=_aggregate(frozen),
    )


def require_studied(report: StudyReport | None, *, path: str | Path | None = None) -> None:
    """Fail closed: no probe without a surviving, current study."""
    if report is None:
        raise StudyError(
            "no study: the hypothesis has not been examined; run `blackheart svm study` first")
    if report.status == REFUTED:
        detail = "; ".join(f"{c.statement} -- {c.evidence}" for c in report.refuted)
        raise StudyError(f"the hypothesis was disproved; do not probe: {detail}", report)
    if report.status != SURVIVED:
        detail = "; ".join(f"{c.statement} -- {c.evidence}" for c in report.untestable)
        raise StudyError(f"the hypothesis could not be tested: {detail}", report)
    if path is not None:
        current = _source_digest(path)
        if report.digest and report.digest != current:
            raise StudyError(
                "the study is stale: the target changed since it was examined; "
                "re-run `blackheart svm study`", report)


__all__ = [
    "REFUTED", "SURVIVED", "UNTESTABLE", "StudyClaim", "StudyReport",
    "StudyError", "study", "require_studied",
]
