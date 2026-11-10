"""Engagement orchestration: one object that ties the whole attack loop together.

An engagement owns a private workspace (ledger + evidence), an authorization
decision, and the full pipeline:

    authorization gate -> objectives -> attack surface -> chains -> testing ->
    invariant breaking -> verification -> report.

Every stage refuses to run active operations without an AUTHORIZED decision. The
class is deliberately free of I/O beyond its own private tree so it can be driven by
the CLI, by tests, or by an agent.
"""

from __future__ import annotations

import os
from typing import Any, Callable

from .authorization import AuthorizationError, AuthorizationGate
from .chains import ChainGenerator
from .evidence import EvidenceStore
from .ledger import Ledger
from .models import (
    CONFIRMED,
    AttackChain,
    AttackerObjective,
    BountyProgram,
    Finding,
)
from .objectives import ObjectiveEngine
from .report import ReportGenerator
from .surface import AttackSurface
from .util import utc_now
from .verification import Verifier


class Engagement:
    def __init__(self, program: BountyProgram, root: str, asset: str | None = None):
        self.program = program
        self.root = root
        os.makedirs(root, exist_ok=True)
        self.ledger = Ledger(os.path.join(root, "ledger"))
        self.evidence = EvidenceStore(os.path.join(root, "evidence"))
        self.gate = AuthorizationGate(os.path.join(root, "evidence"))
        self.asset = asset or (program.in_scope[0].name if program.in_scope else "")

    # -- authorization -----------------------------------------------------
    def verify_authorization(self) -> dict[str, Any]:
        out = os.path.join(self.root, "authorization", "pre_campaign.json")
        record = self.gate.verify_and_save(self.program, out)
        return record

    def decide(self) -> Any:
        decision = self.gate.decide(self.program, self.asset)
        self.gate.append_decision(os.path.join(self.root, "ledger", "authorization.json"), decision)
        return decision

    def require_active(self) -> Any:
        return self.gate.require_active(self.program, self.asset)

    # -- objectives and chains --------------------------------------------
    def generate_objectives(
        self,
        entry_points: list[str] | None = None,
        trust_boundaries: list[str] | None = None,
        categories: list[str] | None = None,
    ) -> list[AttackerObjective]:
        engine = ObjectiveEngine()
        objectives = engine.generate(
            target=self.asset,
            entry_points=entry_points,
            trust_boundaries=trust_boundaries,
            categories=categories,
        )
        for o in engine.prioritize(objectives):
            self.ledger.add_objective(o)
        return objectives

    def generate_chains(
        self, objectives: list[AttackerObjective], contracts: list[str] | None = None
    ) -> list[AttackChain]:
        gen = ChainGenerator()
        chains = gen.generate(target=self.asset, objectives=objectives, contracts=contracts)
        for c in chains:
            self.ledger.add_chain(c)
        return chains

    # -- testing -----------------------------------------------------------
    def run_stateful_hunt(
        self,
        system_factory: Callable[[], Any],
        invariants: list[Any],
        runs: int = 400,
        steps: int = 30,
        seed: int = 0,
        arg_generators: dict[str, Callable[[Any], dict[str, Any]]] | None = None,
        reachability: Callable[[list[Any], str], str] | None = None,
    ) -> dict[str, Any]:
        """Run the invariant-breaking engine. Requires AUTHORIZED (local testing)."""
        self.require_active()
        from .invariants import FuzzEngine

        engine = FuzzEngine(
            system_factory=system_factory,
            invariants=invariants,
            arg_generators=arg_generators,
        )
        result = engine.hunt(runs=runs, steps=steps, seed=seed, reachability=reachability)
        ev = self.evidence.put_json(
            "invariant_counterexample",
            "stateful-hunt",
            result,
            program_id=self.program.program_id,
            description=f"stateful invariant hunt runs={runs} steps={steps} seed={seed}",
        )
        self.ledger.add_evidence(ev)
        return result

    # -- verification and reporting ---------------------------------------
    def verify_finding(self, finding: Finding, gate_evidence: dict[str, Any], verifier: Verifier) -> Finding:
        verifier.apply_gates(finding, gate_evidence)
        verifier.verify(finding)
        self.ledger.add_finding(finding)
        return finding

    def write_report(self, finding: Finding) -> dict[str, str]:
        gen = ReportGenerator(os.path.join(self.root, "reports"))
        paths = gen.generate(finding, self.program.to_dict())
        for p in paths.values():
            ev = self.evidence.put_text(
                "report",
                os.path.basename(p),
                open(p, encoding="utf-8").read(),
                suffix=os.path.splitext(p)[1],
                finding_id=finding.finding_id,
                program_id=self.program.program_id,
            )
            self.ledger.add_evidence(ev)
        return paths

    def summary(self) -> dict[str, Any]:
        s = self.ledger.summary()
        s.update(
            {
                "program": self.program.program_id,
                "asset": self.asset,
                "generated_at": utc_now(),
            }
        )
        return s
