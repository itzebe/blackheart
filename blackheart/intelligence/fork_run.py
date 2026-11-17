"""Run the exploitation loop against a real target on a local fork.

This is the driver that connects the Mission 10 front-end to the Mission 09
engines: it takes a :class:`~blackheart.intelligence.fork_case.ForkCaseSpec`
(real deployed addresses on a chain, real ABI), builds a drivable
:class:`~blackheart.statespace.runtime.evm.EvmCase`, and runs the *unchanged*
adaptive exploitation loop and independent verifier against a **local fork** of
the chain.

Safety, stated plainly:

  * the anvil node forks the chain read-only; every write lands on the ephemeral
    local node, never on the chain;
  * the case is authorized through the same ``LocalScope`` gate the rest of the
    engine uses, and the scope reference names the fork and the real addresses;
  * nothing is signed or broadcast.

The output is an evidence-backed report: what was executed, the sequences tried,
the minimal sequence found (if any), the verifier's independent disposition, and
the honest list of what could not be reached.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..exploitation.loop import AdaptiveExploitationLoop, CampaignReport, LoopBudget
from ..exploitation.strategies import StrategyBudget
from ..statespace.runtime.authz import LocalScope
from ..statespace.runtime.base import ExecutionBudget, RuntimeTarget
from ..statespace.runtime.evm import EvmCase, EvmExecutionAdapter
from .fork_case import ForkCaseSpec, build_fork_case, fork_case_scope_reference


def fork_scope(case: EvmCase, spec: ForkCaseSpec) -> LocalScope:
    """The authorization record for a local-fork run.

    ``allowed_hosts`` is loopback only: the fork node is local, and even the RPC
    the fork was seeded from is not contacted by the engine during the run.
    """
    return LocalScope(
        asset=case.name,
        authorized=True,
        reference=fork_case_scope_reference(spec),
        allowed_hosts=("127.0.0.1", "::1"),
        notes=("local mainnet fork; real in-scope bytecode; no transaction is "
               "broadcast and no production state is touched"),
    )


def build_fork_target(spec: ForkCaseSpec, *,
                      max_operations: int = 2_000_000,
                      control: bool = False) -> tuple[EvmExecutionAdapter, RuntimeTarget]:
    """Build a loaded adapter + target for a fork case.

    ``control`` is accepted for interface parity with the local-case driver but a
    real fork has no "patched control"; callers that need a control must supply a
    separate spec. Passing ``control=True`` here is a no-op and is reported by the
    runner as "no control", never silently treated as one.
    """
    case = build_fork_case(spec)
    adapter = EvmExecutionAdapter(
        case, fork_scope(case, spec),
        budget=ExecutionBudget(max_operations=max_operations),
    )
    adapter.load()
    return adapter, RuntimeTarget(adapter)


@dataclass
class ForkRunReport:
    case: str
    fork_url: str
    fork_block: Optional[int]
    executed: bool = False
    elapsed_seconds: float = 0.0
    operations: list[str] = field(default_factory=list)
    sequences_tried: int = 0
    steps_executed: int = 0
    violations: int = 0
    verified_exploits: int = 0
    minimal_sequence: list[dict] = field(default_factory=list)
    verdict: str = ""
    independently_verified: bool = False
    campaign: Optional[dict] = None
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: source-fidelity check: does the deployed bytecode match the artifact we
    #: modelled? See :mod:`blackheart.intelligence.reconcile`. Recorded on every
    #: run so a campaign can never be read as "we attacked the code we modelled"
    #: unless the reconciliation says so.
    reconciliation: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "case": self.case, "fork_url": self.fork_url,
            "fork_block": self.fork_block, "executed": self.executed,
            "elapsed_seconds": self.elapsed_seconds, "operations": list(self.operations),
            "sequences_tried": self.sequences_tried,
            "steps_executed": self.steps_executed, "violations": self.violations,
            "verified_exploits": self.verified_exploits,
            "minimal_sequence": self.minimal_sequence, "verdict": self.verdict,
            "independently_verified": self.independently_verified,
            "campaign": self.campaign, "errors": list(self.errors),
            "notes": list(self.notes),
            "reconciliation": list(self.reconciliation),
        }


def _steps_executed(graph: Optional[dict]) -> int:
    """Sum the steps actually executed across every attempt in the graph.

    The graph's per-attempt ``steps_executed`` is the ground truth (it is set
    from the search's ``steps_evaluated``); the campaign's own iteration records
    do not carry it. Reporting 0 here would understate real execution, so we read
    it back from the record of what ran.
    """
    if not isinstance(graph, dict):
        return 0
    total = 0
    for node in graph.get("nodes", []):
        for attempt in node.get("attempts", []):
            total += int(attempt.get("steps_executed", 0) or 0)
    return total


def _reconcile_spec(spec: ForkCaseSpec, node) -> list[dict]:
    """Check every bound contract's deployed code against its artifact.

    Reads the deployed runtime code from the running (fork) node and compares it
    to the compiled artifact the model was built from. Returns one record per
    contract. Never raises: a check that cannot run is reported as UNKNOWN, not
    silently skipped.
    """
    from .reconcile import UNKNOWN, reconcile
    out: list[dict] = []
    for binding in spec.contracts:
        try:
            artifact_path = Path(binding.artifact)
            data = json.loads(artifact_path.read_text(encoding="utf-8"))
            deployed = node.rpc.call("eth_getCode", [binding.address, "latest"])
            rec = reconcile(
                contract=binding.key, address=binding.address,
                deployed_hex=deployed or "",
                artifact_hex=(data.get("deployedBytecode") or {}).get("object", ""),
                abi=data.get("abi"),
                method_identifiers=data.get("methodIdentifiers"),
            )
            out.append(rec.to_dict())
        except Exception as exc:  # noqa: BLE001 - a failed check is a recorded fact
            out.append({"contract": binding.key, "address": binding.address,
                        "verdict": UNKNOWN, "agrees": False,
                        "notes": [f"reconciliation could not run: {exc}"]})
    return out


def run_fork_case(spec: ForkCaseSpec, *,
                  budget: Optional[LoopBudget] = None,
                  strategy_budget: Optional[StrategyBudget] = None,
                  verify: bool = True) -> ForkRunReport:
    """Run the adaptive exploitation loop against the fork and report honestly."""
    report = ForkRunReport(case=spec.name, fork_url=spec.fork_url,
                           fork_block=spec.fork_block)

    def factory() -> RuntimeTarget:
        return build_fork_target(spec)[1]

    # Read the model + operation list once, then release the probe instance so the
    # loop and the verifier start their own fresh nodes without holding two at once.
    adapter, target = build_fork_target(spec)
    try:
        report.operations = list(adapter.operations())
        model = target.model()
        # Source fidelity: verify the deployed code matches the artifact we model,
        # before any conclusion is drawn from attacking it.
        try:
            report.reconciliation = _reconcile_spec(spec, adapter.node)
            for rec in report.reconciliation:
                if not rec.get("agrees", False):
                    report.notes.append(
                        f"source fidelity: {rec['contract']} deployed code does NOT "
                        f"match our artifact ({rec.get('verdict')}); conclusions are "
                        "about the deployed code, not the modelled source")
        except Exception as exc:  # noqa: BLE001 - never let a check abort the run
            report.notes.append(f"source-fidelity check could not run: {exc}")
    except Exception as exc:  # noqa: BLE001 - a build failure is a recorded fact
        report.errors.append(f"could not build the fork target: {exc}")
        return report
    finally:
        adapter.close()

    loop = AdaptiveExploitationLoop(
        factory, model=model, budget=budget or LoopBudget(),
        strategy_budget=strategy_budget, target_kind="evm-fork",
        verify_exploits=verify,
    )
    t0 = time.monotonic()
    try:
        campaign: CampaignReport = loop.run()
    except Exception as exc:  # noqa: BLE001 - surface, do not hide
        report.errors.append(f"campaign raised: {exc}")
        adapter.close()
        return report
    report.elapsed_seconds = round(time.monotonic() - t0, 4)
    report.executed = True
    report.campaign = campaign.to_dict()
    report.verdict = (campaign.verdict or {}).get("verdict", "")
    report.sequences_tried = sum(it.sequences_tried for it in campaign.iterations)
    report.violations = sum(it.violations for it in campaign.iterations)
    report.steps_executed = _steps_executed(campaign.graph)
    report.verified_exploits = sum(
        1 for p in campaign.pocs if p.get("independently_verified")
    )
    report.independently_verified = report.verified_exploits > 0
    if campaign.pocs:
        first = campaign.pocs[0]
        report.minimal_sequence = first.get("sequence", [])
    adapter.close()
    if not report.violations:
        report.notes.append(
            "no violation was produced by this campaign; this is NOT evidence the "
            "target is secure -- see the campaign's coverage and unexplored areas"
        )
    return report
