"""A real-execution backend: a declarative reproduction on a forked EVM.

This is the universal seam for ``blackheart fork-repro``. Any probe that asks the
registry for ``evm-chain`` + ``reproduce`` is routed here, and the adapter runs
the same declarative spec the CLI runs -- it adds no reproduction logic of its
own. It declares ``real-execution`` because the test runs on a forked EVM, and it
declares its limits (no broadcast, Solidity only) rather than hiding them.
"""

from __future__ import annotations

import os
from dataclasses import replace

from .adapter import (
    AdapterState,
    Capabilities,
    CapabilityError,
    ExecutionAdapter,
    Observation,
    ProbeRequest,
    ProbeResult,
)


class ForkEvmAdapter(ExecutionAdapter):
    name = "fork-evm"
    declared = Capabilities(
        target_types=("evm-chain", "protocol-implementation"),
        operations=("execute", "reproduce"),
        tools={"forge": True},
        network=True,
        evidence_tier="real-execution",
        limitations=[
            "ephemeral fork only; never broadcasts to a live chain",
            "Solidity/EVM targets only",
            "needs Foundry and a reachable RPC",
            "a reproduction is not a priced finding",
        ],
        safety_constraints=["read-only fork; no production state is written"],
    )

    def __init__(self, rpc_url: str = "", block=None) -> None:
        self.rpc_url = rpc_url or os.environ.get("BLACKHEART_ETH_RPC", "")
        self.block = block
        super().__init__()

    def _probe(self) -> ProbeResult:
        from ..engines.solidity.base import resolve_tool

        if resolve_tool("forge") is None:
            return ProbeResult(AdapterState.UNSUPPORTED, "forge is not installed")
        rpc = self.rpc_url
        if not rpc:
            from ..rpc import resolve_rpc

            resolved = resolve_rpc("mainnet")
            rpc = resolved.url if resolved.ok else ""
        if not rpc:
            return ProbeResult(
                AdapterState.MISCONFIGURED,
                "no RPC endpoint (pass --rpc or set BLACKHEART_ETH_RPC)",
            )
        self.rpc_url = rpc
        return ProbeResult(
            AdapterState.READY, f"forge + {rpc}",
            replace(self.declared, tools={"forge": True}),
        )

    def _execute(self, request: ProbeRequest, caps: Capabilities) -> Observation:
        from ..repro import ReproCase, load_specs, run_case
        from ..toolchain.enforce import self_test_record

        spec = request.params.get("spec")
        if spec is None:
            raise CapabilityError(
                "fork-evm needs params['spec'] (a spec dict or a JSON path)"
            )
        case = (ReproCase.from_dict(spec) if isinstance(spec, dict)
                else load_specs([spec])[0])
        outcome = run_case(
            case,
            compatibility=request.params.get("compatibility") or self_test_record(),
            repository=request.params.get("repository", "blackheart"),
            commit=request.params.get("commit", ""),
            rpc_url=self.rpc_url,
            block=self.block,
        )
        return Observation(
            adapter=self.name,
            target=request.target,
            operation=request.operation,
            ok=outcome.reproduced,
            evidence_tier=caps.evidence_tier,
            facts=outcome.to_dict(),
            limitation="a reproduction is not a priced finding",
        )
