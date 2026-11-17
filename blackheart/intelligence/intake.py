"""Autonomous target intake: from a real, unfamiliar program to a drivable model.

Mission §3-§4 ("Stage One/Two") require BLACKHEART to *select* a target that
belongs to a real project with an independently verifiable paid bounty program,
*verify* the deployment and the program's authorization basis, and then *build*
the intelligence model -- all with provenance and confidence, and without
fabricating any of it.

This module is the orchestrator that ties the pieces together:

  1. **Program eligibility** -- the existing
     :mod:`blackheart.eligibility` gate decides whether the program is worth
     entering at all (``nigerian_eligible`` + ``payout_feasible`` etc.). This
     module never flips an unproven fact to True; a documented fact that cannot be
     established stays ``"unknown"`` and blocks.
  2. **Deployment verification** -- every target address is checked with a real
     read-only ``eth_getCode`` against the chain, so "the contract exists at this
     address on this chain" is an observation, not a claim.
  3. **Model construction** -- the Solidity AST front-end
     (:mod:`blackheart.intelligence.solidity` +
     :mod:`blackheart.intelligence.model_builder`) turns the target's own source
     into a :class:`~blackheart.statespace.model.SystemModel` with per-element
     confidence (CONFIRMED / ASSUMED / UNKNOWN) and provenance.

It introduces no engine and executes nothing. Its output is a single
:class:`TargetIntake` artefact: the model, the surface, the intelligence record,
the deployment facts, the eligibility verdict, and the honest list of what could
not be established.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from ..eligibility import ProgramEligibility, evaluate
from .model_builder import BuiltModel, build_model
from .solidity import (
    DeploymentFact,
    SoliditySourceIntelligence,
    extract_from_project,
    verify_deployment,
)


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class TargetContract:
    """One contract in the target, its role, and where its address comes from."""

    key: str
    label: str
    address: str = ""
    role: str = "core"                          # core | token | dependency | registry
    #: how the address was established (documented URL, on-chain read, ...)
    address_source: str = ""

    def to_dict(self) -> dict:
        return {
            "key": self.key, "label": self.label, "address": self.address,
            "role": self.role, "address_source": self.address_source,
        }


@dataclass
class TargetDescriptor:
    """A real project's target: identity, chain, source, and bounty program."""

    project: str
    chain: str
    rpc_url: str
    source_repo: str
    source_revision: str = ""
    local_source: str = ""                      # path to a local checkout (optional)
    contracts: list[TargetContract] = field(default_factory=list)
    program: Optional[ProgramEligibility] = None
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "project": self.project, "chain": self.chain, "rpc_url": self.rpc_url,
            "source_repo": self.source_repo, "source_revision": self.source_revision,
            "local_source": self.local_source,
            "contracts": [c.to_dict() for c in self.contracts],
            "program": self.program.to_dict() if self.program else None,
            "notes": self.notes,
        }


@dataclass
class TargetIntake:
    """The complete, honest result of taking in one target."""

    descriptor: TargetDescriptor
    built_at: str = ""
    deployment_facts: list[DeploymentFact] = field(default_factory=list)
    eligibility: dict = field(default_factory=dict)
    built_model: Optional[BuiltModel] = None
    source_intelligence: Optional[SoliditySourceIntelligence] = None
    unknowns: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def authorized_for_local_testing(self) -> bool:
        """Local-fork testing is permitted when the program passed the gate.

        Note the *scope* of this: it authorizes building the model and running the
        engine against a **local fork** of the target. It does not authorize
        anything against production; the fork adapter never broadcasts.
        """
        return bool(self.eligibility.get("viable"))

    def to_dict(self) -> dict:
        return {
            "descriptor": self.descriptor.to_dict(),
            "built_at": self.built_at,
            "deployment_facts": [f.to_dict() for f in self.deployment_facts],
            "eligibility": self.eligibility,
            "authorized_for_local_testing": self.authorized_for_local_testing(),
            "model": self.built_model.to_dict() if self.built_model else None,
            "unknowns": list(self.unknowns),
            "errors": list(self.errors),
        }

    def write(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return p


def verify_deployments(descriptor: TargetDescriptor, *,
                       timeout: float = 20.0) -> list[DeploymentFact]:
    """Check every contract address really holds code on the named chain."""
    facts: list[DeploymentFact] = []
    for c in descriptor.contracts:
        if not c.address:
            facts.append(DeploymentFact(
                label=c.label, address="", chain=descriptor.chain,
                verified=False, detail="no address recorded for this contract",
            ))
            continue
        facts.append(verify_deployment(
            descriptor.rpc_url, c.address, label=c.label,
            chain=descriptor.chain, timeout=timeout,
        ))
    return facts


def take_in(descriptor: TargetDescriptor, *,
            target_contract: str,
            source_root: Optional[str] = None,
            solc: Optional[str] = None,
            include_bases: bool = True,
            verify: bool = True) -> TargetIntake:
    """Run the full intake: verify deployments, gate the program, build the model.

    ``source_root`` defaults to ``descriptor.local_source``. When no local source
    is available the model cannot be built from AST, and that is recorded as an
    explicit error rather than papered over -- a model built from anything other
    than the target's own source would be a model of a different system.
    """
    intake = TargetIntake(descriptor=descriptor, built_at=_utcnow())

    if verify:
        intake.deployment_facts = verify_deployments(descriptor)
        for fact in intake.deployment_facts:
            if not fact.verified:
                intake.unknowns.append(
                    f"{fact.label}: deployment not verified ({fact.detail})"
                )

    if descriptor.program is not None:
        intake.eligibility = evaluate(descriptor.program).to_dict()
        if not intake.eligibility.get("viable"):
            intake.unknowns.append(
                "program did not pass the eligibility gate: "
                + "; ".join(intake.eligibility.get("blockers", []))
            )
    else:
        intake.eligibility = {"viable": False, "blockers": ["no program recorded"]}
        intake.unknowns.append("no bounty program recorded for this target")

    root = source_root or descriptor.local_source
    if not root:
        intake.errors.append(
            "no local source checkout; cannot build a model from the target's own "
            "source (a model from anything else would describe a different system)"
        )
        return intake

    try:
        intel = extract_from_project(root, solc=solc)
    except Exception as exc:  # noqa: BLE001 - extraction failure is a recorded fact
        intake.errors.append(f"source extraction failed: {exc}")
        return intake
    intake.source_intelligence = intel

    deployment_facts = {
        "deployment_verified": ", ".join(
            f"{f.label}@{f.address} ({f.code_size}B)" for f in intake.deployment_facts
            if f.verified
        ) or "",
        "chain": descriptor.chain,
    }
    try:
        built = build_model(intel, target_contract, include_bases=include_bases,
                            deployment_facts=deployment_facts,
                            revision=descriptor.source_revision)
    except KeyError as exc:
        intake.errors.append(str(exc))
        return intake
    intake.built_model = built

    # Surface signals the AST could not decide remain UNKNOWN -- recorded, so a
    # later execution can close them, and so "I did not look" never reads as
    # "not vulnerable".
    for signal in built.surface.unknown():
        intake.unknowns.append(f"attack surface signal UNKNOWN: {signal}")
    return intake
