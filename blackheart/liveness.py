"""Universal deployment-liveness gate.

A source-level witness is not a live vulnerability. Before a finding may be
called ``CONFIRMED`` or rendered as a submission, it must prove that the code it
describes is actually deployed, that a verified source exists for that address,
and that the source recompiles to the deployed runtime. This module is the one
classifier every layer uses, so the answer cannot differ between the finding
repository, the report renderer and the bounty gate.

Statuses:

* ``LIVE`` -- verified source is bound to real deployed runtime code;
* ``NOT_DEPLOYED`` -- the truth record names no verified deployment (no code,
  no verified source, or a bytecode-only record);
* ``STALE_SOURCE`` -- verified source exists but is not bound to the runtime;
* ``UNKNOWN`` -- no truth record, an unread chain, or an incomplete record.

A ``LIVE`` result is not a safety claim: it proves the source matches the
runtime, not that the runtime is safe.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional


class DeploymentLiveness(str, Enum):
    LIVE = "LIVE"
    NOT_DEPLOYED = "NOT_DEPLOYED"
    STALE_SOURCE = "STALE_SOURCE"
    UNKNOWN = "UNKNOWN"


_VERIFIED_STATUSES = ("SOURCE_VERIFIED", "IMPLEMENTATION_VERIFIED")


@dataclass
class LivenessResult:
    """The liveness answer, with the truth record it was derived from."""

    status: str
    reason: str
    truth: dict = field(default_factory=dict)

    @property
    def live(self) -> bool:
        return self.status == DeploymentLiveness.LIVE.value

    def to_dict(self) -> dict:
        return {"status": self.status, "reason": self.reason,
                "truth": dict(self.truth)}


def classify_deployment_truth(payload: Any) -> tuple[str, str]:
    """Classify a deployment-truth record as LIVE / NOT_DEPLOYED / STALE_SOURCE / UNKNOWN.

    The check is deliberately narrow and fail-closed: only a record that names an
    address and chain, carries verified source, and reproduces the deployed
    runtime is ``LIVE``. Anything else is a named negative, never a silent pass.
    """
    if not isinstance(payload, dict) or not payload:
        return DeploymentLiveness.UNKNOWN.value, "no deployment truth record"

    if str(payload.get("kind") or "") == "web":
        from .ingest.truth import validate_web_service_truth

        ok, reason = validate_web_service_truth(payload)
        if ok:
            return DeploymentLiveness.LIVE.value, reason
        return DeploymentLiveness.UNKNOWN.value, reason

    status = str(payload.get("status") or "")
    if status == "BYTECODE_ONLY":
        # The address does have code; what it lacks is a verified source, so the
        # runtime cannot be bound to source. Saying "not deployed" here would
        # talk an operator past a live target.
        return (
            DeploymentLiveness.NOT_DEPLOYED.value,
            "deployment truth status is BYTECODE_ONLY: the address has code but "
            "no verified source, so the runtime is not verified against a live "
            "deployment",
        )
    if status not in _VERIFIED_STATUSES:
        # ``UNAVAILABLE`` means the chain could not be read. Nothing is claimed
        # about the address, and an unread chain is never a clean result.
        return (
            DeploymentLiveness.UNKNOWN.value,
            f"deployment truth status is {status or 'missing'}; "
            "nothing is claimed about the address",
        )

    from .ingest.truth import validate_deployment_truth

    ok, reason = validate_deployment_truth(payload)
    if ok:
        return DeploymentLiveness.LIVE.value, reason
    return DeploymentLiveness.STALE_SOURCE.value, reason


def check_deployment_liveness(
    address: str,
    rpc_url: str = "",
    *,
    chain_id: Optional[int] = None,
    at_block: Optional[int] = None,
    client: Any = None,
    source_client: Any = None,
    recompile: Any = None,
    include_paths: Iterable[str] = (),
    remappings: Iterable[str] = (),
) -> LivenessResult:
    """Read a deployment and classify its liveness. Read-only; no transaction.

    When ``rpc_url`` is empty and no ``client`` is supplied, a live endpoint is
    resolved from the chain registry. An unresolved endpoint is ``UNKNOWN`` with
    the resolution error, never a clean result.
    """
    if not rpc_url and client is None:
        from .rpc import resolve_rpc

        resolution = resolve_rpc(str(chain_id or "mainnet"))
        if not resolution.ok:
            return LivenessResult(
                DeploymentLiveness.UNKNOWN.value,
                f"no RPC endpoint: {resolution.error or 'unresolved'}", {})
        rpc_url = resolution.url

    from .ingest.truth import deployment_truth

    truth = deployment_truth(
        address, rpc_url, at_block=at_block, client=client,
        source_client=source_client, recompile=recompile,
        include_paths=include_paths, remappings=remappings)
    payload = truth.to_dict()
    status, reason = classify_deployment_truth(payload)
    return LivenessResult(status, reason, payload)
