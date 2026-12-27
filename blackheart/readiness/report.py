"""One honest readiness report for a source mission.

The report composes the live toolchain check with the layers that decide whether
a target can be modelled, scoped and reproduced. It never upgrades a missing
piece into a green status: an absent compiler is ``BLOCKED``, a target with
unrepresentable reachable functions is ``INCOMPLETE``, and an unverified policy
scope is ``UNVERIFIED``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .toolchain import ToolchainReadiness, check_toolchain


@dataclass
class ReadinessReport:
    toolchain: ToolchainReadiness
    checks: dict[str, Any] = field(default_factory=dict)
    blockers: list[str] = field(default_factory=list)
    status: str = "READY"

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "toolchain": self.toolchain.to_dict(),
            "checks": self.checks,
            "blockers": list(self.blockers),
        }


def build_report(
    *, path: Optional[str] = None, policy_text: Optional[str] = None,
    abi: Optional[list[dict]] = None, address: str = "", chain_id: int = 1,
) -> ReadinessReport:
    report = ReadinessReport(toolchain=check_toolchain())
    if not report.toolchain.ready:
        report.blockers.append(
            "missing required tools: " + ", ".join(report.toolchain.missing))

    if path:
        from ..hypothesis.mining import mine_from_surfaces
        from ..ingest import ingest
        from ..ingest.ir import build_ir, compile_ast
        from ..ingest.model_coverage import coverage_for_contract
        from ..ingest.synthesize import synthesize

        try:
            surface = ingest(path)
            invariants = mine_from_surfaces(surface.contracts)
            report.checks["surface"] = {
                "contracts": len(surface.contracts),
                "functions": len(surface.functions),
                "invariants": [i.to_dict() for i in invariants],
            }
            if not invariants:
                report.blockers.append("no falsifiable invariant was mined from the surface")
            entry = Path(path).expanduser()
            if entry.is_file() and entry.suffix == ".sol":
                ast, sources = compile_ast(entry)
                ir = build_ir(ast, sources)
                report.checks["ir"] = ir.summary()
                if not ir.summary()["complete"]:
                    report.blockers.append(
                        "the IR has reachable functions outside the model")
            # A concrete model-coverage number for the first contract is more
            # honest than reporting only the scanner's function count.
            if surface.contracts:
                first = surface.contracts[0]
                target, srep = synthesize(first)
                coverage = coverage_for_contract(first, srep, target)
                report.checks["model_coverage"] = coverage.summary
                if not coverage.complete:
                    report.blockers.append(coverage.block_message())
        except Exception as exc:  # noqa: BLE001 -- readiness must report, not crash
            report.checks["surface"] = {"error": str(exc)}
            report.blockers.append(f"source inspection failed: {exc}")

    if policy_text is not None:
        from ..program_intel.scope_binding import bind_policy

        binding = bind_policy(policy_text)
        report.checks["scope"] = binding.to_dict()
        if not binding.verified:
            report.blockers.append(
                "policy scope is unverified: " + "; ".join(binding.uncertainties))

    if abi is not None:
        from ..engines.fork_harness import generate_fork_harness

        try:
            harness = generate_fork_harness(abi, address=address, chain_id=chain_id)
            report.checks["fork_harness"] = harness.to_dict()
        except (TypeError, ValueError) as exc:
            report.checks["fork_harness"] = {"error": str(exc)}
            report.blockers.append(f"fork harness generation failed: {exc}")

    if report.blockers:
        report.status = "INCOMPLETE"
        if not report.toolchain.ready:
            report.status = "BLOCKED"
    return report


__all__ = ["ReadinessReport", "build_report"]
