"""One record for deployment truth: chain facts, proxy, and verified source.

``deployed`` answers "is there code at this address"; ``attest`` answers "does a
verified source exist". This module joins them without blurring the difference:

* ``BYTECODE_ONLY`` -- real code, no verified source;
* ``SOURCE_VERIFIED`` -- the proxy/target itself has verified source;
* ``IMPLEMENTATION_VERIFIED`` -- a proxy's implementation has verified source;
* ``UNVERIFIED`` -- no code was read;
* ``UNAVAILABLE`` -- the chain read failed.

A verified source is not a semantic equivalence proof. The record carries the
compiler and the source fingerprint, and says so.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..deployed import DeployedContract, verify_contract
from ..verified_source import Attestation, attest

STATUSES = ("UNAVAILABLE", "UNVERIFIED", "BYTECODE_ONLY", "SOURCE_VERIFIED",
            "IMPLEMENTATION_VERIFIED")


@dataclass
class DeploymentTruth:
    status: str
    address: str = ""
    chain_id: Optional[int] = None
    block_number: Optional[int] = None
    code_sha256: str = ""
    code_size: int = 0
    proxy: bool = False
    proxy_kind: str = ""
    implementation: str = ""
    admin: str = ""
    source_status: str = ""
    source_compiler: str = ""
    source_fingerprint: str = ""
    source_files: list[str] = field(default_factory=list)
    implementation_source_status: str = ""
    limitations: list[str] = field(default_factory=list)

    @property
    def has_verified_source(self) -> bool:
        return self.status in ("SOURCE_VERIFIED", "IMPLEMENTATION_VERIFIED")

    def to_dict(self) -> dict:
        return {
            "status": self.status, "address": self.address,
            "chain_id": self.chain_id, "block_number": self.block_number,
            "code_sha256": self.code_sha256, "code_size": self.code_size,
            "proxy": self.proxy, "proxy_kind": self.proxy_kind,
            "implementation": self.implementation, "admin": self.admin,
            "source_status": self.source_status,
            "source_compiler": self.source_compiler,
            "source_fingerprint": self.source_fingerprint,
            "source_files": list(self.source_files),
            "implementation_source_status": self.implementation_source_status,
            "has_verified_source": self.has_verified_source,
            "limitations": list(self.limitations),
            "note": "verified source is not a semantic equivalence proof",
        }


def _source_fields(att: Optional[Attestation]) -> tuple[str, str, str, list[str]]:
    if att is None:
        return "", "", "", []
    fingerprint = ""
    if att.bundle is not None and att.verified:
        fingerprint = att.bundle.fingerprint()
    return att.status, att.compiler, fingerprint, list(att.files)


def truth_for_deployment(
    deployed: DeployedContract,
    *,
    attestation: Optional[Attestation] = None,
    implementation_attestation: Optional[Attestation] = None,
) -> DeploymentTruth:
    """Join deployment facts with an already-fetched attestation (no network)."""
    if not deployed.verified:
        status = "UNAVAILABLE" if deployed.limitations else "UNVERIFIED"
        return DeploymentTruth(status, deployed.address, deployed.chain_id,
                               deployed.block_number, deployed.code_sha256,
                               deployed.code_size, deployed.proxy,
                               deployed.proxy_kind, deployed.implementation,
                               deployed.admin, limitations=list(deployed.limitations))
    source_status, compiler, fingerprint, files = _source_fields(attestation)
    impl_status, _, _, _ = _source_fields(implementation_attestation)
    if source_status == "verified":
        status = "SOURCE_VERIFIED"
    elif deployed.proxy and impl_status == "verified":
        status = "IMPLEMENTATION_VERIFIED"
    else:
        status = "BYTECODE_ONLY"
    limitations = list(deployed.limitations)
    if status == "BYTECODE_ONLY":
        limitations.append("no verified source was found for this deployment")
    if deployed.proxy and impl_status != "verified":
        limitations.append("the proxy implementation has no verified source")
    return DeploymentTruth(
        status, deployed.address, deployed.chain_id, deployed.block_number,
        deployed.code_sha256, deployed.code_size, deployed.proxy,
        deployed.proxy_kind, deployed.implementation, deployed.admin,
        source_status, compiler, fingerprint, files, impl_status, limitations,
    )


def deployment_truth(
    address: str,
    rpc_url: str,
    *,
    at_block: Optional[int] = None,
    client: Any = None,
    source_client: Any = None,
) -> DeploymentTruth:
    """Read chain facts and verified source, without sending a transaction."""
    deployed = verify_contract(address, rpc_url, at_block=at_block, client=client)
    if not deployed.verified or deployed.chain_id is None:
        return truth_for_deployment(deployed)
    att = attest(deployed.chain_id, address, client=source_client)
    impl_att = None
    if deployed.proxy and deployed.implementation:
        impl_att = attest(deployed.chain_id, deployed.implementation,
                          client=source_client)
    return truth_for_deployment(deployed, attestation=att,
                                implementation_attestation=impl_att)
