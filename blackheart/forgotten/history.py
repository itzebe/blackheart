"""Historical and deployment intelligence: what the target *was*, not only what it is.

A contract is a snapshot of a decision. The decision had a history: an
implementation was replaced, an owner changed, a role was granted and never
revoked, a migration ran and left a hook behind. A security review that reads only
the current source is reading the last page of the story.

This module records that history as **observations**, and it is scrupulous about
the difference between a fact it saw and a fact it assumed:

  * Every observation carries its provenance -- block number, transaction hash,
    chain id, source URL, and the retrieval date. A fact with no provenance is
    not recorded as a fact.
  * Current state and historical state are **separate fields**. A caller that
    needs the historical view cannot accidentally read the current one.
  * Missing history is recorded as *missing* (an explicit ``gaps`` entry), never
    fabricated. The module has no network code: a live reader populates it from
    an authorized read-only RPC, and the offline tests populate it from recorded
    fixtures. Both produce the same structure, so a test can assert on the shape
    without pretending to have chain access.

Nothing here executes a transaction or touches a live chain. It is a data model
plus an honest reader interface.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from ..models import utcnow

# --------------------------------------------------------------------------- #
# Provenance
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Provenance:
    """Where a historical fact came from. No fact is recorded without one."""

    source: str                      # "rpc:eth_getCode" | "fixture" | "etherscan" | ...
    retrieved_at: str = field(default_factory=utcnow)
    chain_id: Optional[int] = None
    block_number: Optional[int] = None
    tx_hash: str = ""
    address: str = ""
    url: str = ""
    note: str = ""

    def is_grounded(self) -> bool:
        """A provenance is grounded when it names a source and at least one locator."""
        locators = [self.block_number, self.tx_hash, self.address, self.url]
        return bool(self.source) and any(x not in (None, "") for x in locators)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "retrieved_at": self.retrieved_at,
            "chain_id": self.chain_id,
            "block_number": self.block_number,
            "tx_hash": self.tx_hash,
            "address": self.address,
            "url": self.url,
            "note": self.note,
        }


# --------------------------------------------------------------------------- #
# Facts
# --------------------------------------------------------------------------- #

@dataclass
class ImplementationRecord:
    """One implementation a proxy has delegated to."""

    address: str
    current: bool = False
    since_block: Optional[int] = None
    until_block: Optional[int] = None
    tx_hash: str = ""
    provenance: Optional[Provenance] = None

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "current": self.current,
            "since_block": self.since_block,
            "until_block": self.until_block,
            "tx_hash": self.tx_hash,
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


@dataclass
class RoleChange:
    """A historical role grant or revocation."""

    role: str
    holder: str
    granted: bool
    block_number: Optional[int] = None
    tx_hash: str = ""
    provenance: Optional[Provenance] = None

    def to_dict(self) -> dict:
        return {
            "role": self.role,
            "holder": self.holder,
            "granted": self.granted,
            "block_number": self.block_number,
            "tx_hash": self.tx_hash,
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


@dataclass
class ConfigChange:
    """A historical configuration change (an oracle address, a fee, a limit)."""

    key: str
    old_value: Any
    new_value: Any
    block_number: Optional[int] = None
    tx_hash: str = ""
    provenance: Optional[Provenance] = None

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "block_number": self.block_number,
            "tx_hash": self.tx_hash,
            "provenance": self.provenance.to_dict() if self.provenance else None,
        }


# --------------------------------------------------------------------------- #
# The history
# --------------------------------------------------------------------------- #

@dataclass
class DeploymentHistory:
    """The deployment and state history of one target.

    ``current`` holds facts observed at the latest block; ``historical`` holds
    facts observed at earlier blocks. They are never merged: a consumer must ask
    for the view it wants.
    """

    target: str
    chain_id: Optional[int] = None
    address: str = ""
    creation_tx: str = ""
    creation_block: Optional[int] = None
    implementations: list[ImplementationRecord] = field(default_factory=list)
    role_changes: list[RoleChange] = field(default_factory=list)
    config_changes: list[ConfigChange] = field(default_factory=list)
    migrations: list[dict] = field(default_factory=list)
    current: dict = field(default_factory=dict)
    historical: dict = field(default_factory=dict)
    source_provenance: list[Provenance] = field(default_factory=list)
    verified_source_hash: str = ""
    deployed_code_hash: str = ""
    gaps: list[str] = field(default_factory=list)
    environment: dict = field(default_factory=dict)

    # -- builders -------------------------------------------------------- #

    def add_implementation(self, address: str, *, current: bool = False,
                           since_block: Optional[int] = None,
                           until_block: Optional[int] = None,
                           tx_hash: str = "",
                           provenance: Optional[Provenance] = None) -> ImplementationRecord:
        rec = ImplementationRecord(address=address, current=current,
                                   since_block=since_block, until_block=until_block,
                                   tx_hash=tx_hash, provenance=provenance)
        self.implementations.append(rec)
        return rec

    def add_role_change(self, role: str, holder: str, granted: bool, **kw: Any) -> RoleChange:
        rec = RoleChange(role=role, holder=holder, granted=granted, **kw)
        self.role_changes.append(rec)
        return rec

    def add_config_change(self, key: str, old_value: Any, new_value: Any,
                          **kw: Any) -> ConfigChange:
        rec = ConfigChange(key=key, old_value=old_value, new_value=new_value, **kw)
        self.config_changes.append(rec)
        return rec

    def add_gap(self, reason: str) -> None:
        if reason not in self.gaps:
            self.gaps.append(reason)

    # -- queries --------------------------------------------------------- #

    def prior_implementations(self) -> list[ImplementationRecord]:
        return [i for i in self.implementations if not i.current]

    def current_implementation(self) -> Optional[ImplementationRecord]:
        for i in self.implementations:
            if i.current:
                return i
        return None

    def live_roles(self) -> dict[str, list[str]]:
        """Roles currently held, derived by replaying grants/revocations in order.

        A grant/revocation with no block number cannot be ordered, so it is
        recorded as a gap rather than guessed.
        """
        held: dict[str, set[str]] = {}
        orderable = [r for r in self.role_changes if r.block_number is not None]
        if len(orderable) != len(self.role_changes):
            self.add_gap("some role changes have no block number and cannot be ordered")
        for r in sorted(orderable, key=lambda r: (r.block_number, r.tx_hash)):
            bucket = held.setdefault(r.role, set())
            if r.granted:
                bucket.add(r.holder)
            else:
                bucket.discard(r.holder)
        return {role: sorted(holders) for role, holders in held.items()}

    def stale_grants(self) -> list[RoleChange]:
        """Grants that were never followed by a revocation for the same holder."""
        live = self.live_roles()
        out: list[RoleChange] = []
        for r in self.role_changes:
            if not r.granted:
                continue
            if r.holder in live.get(r.role, []):
                out.append(r)
        return out

    def ungrounded_facts(self) -> list[str]:
        """Facts recorded without grounded provenance -- a defect in the record."""
        bad: list[str] = []
        for i in self.implementations:
            if i.provenance is None or not i.provenance.is_grounded():
                bad.append(f"implementation {i.address}")
        for r in self.role_changes:
            if r.provenance is None or not r.provenance.is_grounded():
                bad.append(f"role-change {r.role}->{r.holder}")
        for c in self.config_changes:
            if c.provenance is None or not c.provenance.is_grounded():
                bad.append(f"config-change {c.key}")
        return bad

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "chain_id": self.chain_id,
            "address": self.address,
            "creation_tx": self.creation_tx,
            "creation_block": self.creation_block,
            "implementations": [i.to_dict() for i in self.implementations],
            "role_changes": [r.to_dict() for r in self.role_changes],
            "config_changes": [c.to_dict() for c in self.config_changes],
            "migrations": list(self.migrations),
            "current": dict(self.current),
            "historical": dict(self.historical),
            "source_provenance": [p.to_dict() for p in self.source_provenance],
            "verified_source_hash": self.verified_source_hash,
            "deployed_code_hash": self.deployed_code_hash,
            "gaps": list(self.gaps),
            "ungrounded_facts": self.ungrounded_facts(),
            "environment": dict(self.environment),
        }

    def verdict_line(self) -> str:
        gaps = len(self.gaps)
        ungrounded = len(self.ungrounded_facts())
        stale = len(self.stale_grants())
        if ungrounded:
            return (f"HISTORY NOT TRUSTWORTHY: {ungrounded} fact(s) lack grounded "
                    f"provenance. Fix the record before reasoning from it.")
        if not self.implementations and not self.role_changes:
            return (f"NO HISTORY RECORDED for {self.target}: {gaps} gap(s). Absence of "
                    f"history is NOT evidence the history is clean.")
        return (f"{len(self.implementations)} implementation(s), "
                f"{len(self.role_changes)} role change(s), {len(self.config_changes)} "
                f"config change(s); {stale} grant(s) never revoked; {gaps} gap(s). "
                f"Historical facts are observations, not findings.")


# --------------------------------------------------------------------------- #
# Reading history -- from recorded data or an authorized read-only source
# --------------------------------------------------------------------------- #

def from_records(target: str, records: dict) -> DeploymentHistory:
    """Build a history from an already-recorded mapping (a fixture or a JSON dump).

    ``records`` uses the same shape as :meth:`DeploymentHistory.to_dict`. Any
    field the record lacks is left absent *and* recorded as a gap, so a partial
    fixture produces a history that says what it does not know.
    """
    h = DeploymentHistory(
        target=target,
        chain_id=records.get("chain_id"),
        address=records.get("address", ""),
        creation_tx=records.get("creation_tx", ""),
        creation_block=records.get("creation_block"),
        current=dict(records.get("current", {})),
        historical=dict(records.get("historical", {})),
        verified_source_hash=records.get("verified_source_hash", ""),
        deployed_code_hash=records.get("deployed_code_hash", ""),
        migrations=list(records.get("migrations", [])),
        environment=dict(records.get("environment", {})),
    )
    for impl in records.get("implementations", []) or []:
        prov = impl.get("provenance")
        h.add_implementation(
            impl.get("address", ""), current=bool(impl.get("current")),
            since_block=impl.get("since_block"), until_block=impl.get("until_block"),
            tx_hash=impl.get("tx_hash", ""),
            provenance=Provenance(**prov) if isinstance(prov, dict) else None,
        )
    for r in records.get("role_changes", []) or []:
        prov = r.get("provenance")
        h.add_role_change(
            r.get("role", ""), r.get("holder", ""), bool(r.get("granted")),
            block_number=r.get("block_number"), tx_hash=r.get("tx_hash", ""),
            provenance=Provenance(**prov) if isinstance(prov, dict) else None,
        )
    for c in records.get("config_changes", []) or []:
        prov = c.get("provenance")
        h.add_config_change(
            c.get("key", ""), c.get("old_value"), c.get("new_value"),
            block_number=c.get("block_number"), tx_hash=c.get("tx_hash", ""),
            provenance=Provenance(**prov) if isinstance(prov, dict) else None,
        )
    for p in records.get("source_provenance", []) or []:
        h.source_provenance.append(Provenance(**p) if isinstance(p, dict) else p)
    for gap in records.get("gaps", []) or []:
        h.add_gap(gap)

    # Record what the fixture did not establish, rather than assuming it.
    if h.chain_id is None:
        h.add_gap("chain id not recorded")
    if not h.creation_tx:
        h.add_gap("creation transaction not recorded")
    if not h.implementations:
        h.add_gap("no implementation history recorded (may be a non-proxy)")
    if h.verified_source_hash and h.deployed_code_hash and \
            h.verified_source_hash != h.deployed_code_hash:
        h.add_gap("verified source hash differs from deployed code hash (drift)")
    return h


def history_from_surface(surface: Any) -> DeploymentHistory:
    """A minimal history from a surface alone -- explicit that it is minimal."""
    h = DeploymentHistory(target=getattr(surface, "target", "target"),
                          chain_id=getattr(surface, "environment", {}).get("chain_id"))
    h.add_gap("no deployment history was read; only the current surface is known")
    return h
