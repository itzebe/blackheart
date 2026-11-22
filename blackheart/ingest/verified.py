"""From a verified deployment to a certified model, in one honest chain.

The steps are the ones an operator would run by hand:

1. attest the deployed address against Sourcify (read-only);
2. scan the verified Solidity and build an executable model;
3. certify the model with the bounded-exhaustive search.

Nothing is inferred across a gap. An address Sourcify does not have is
``NOT_VERIFIED``; a contract whose functions the interpreter cannot read is
``UNMODELLED``; a blocked execution is ``BLOCKED``; and a negative is
``NO_VIOLATION`` only *within the printed bound*, never "secure".

The attestation is bound to the model by the bundle fingerprint, so a report can
always name the exact source it reasoned about.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..verified_source import Attestation, attest
from .solidity import ContractSurface, scan_source
from .synthesize import SynthesisReport, SynthesizedTarget, synthesize


@dataclass
class VerifiedModel:
    status: str  # NOT_VERIFIED | ERROR | UNMODELLED | CERTIFIED | NO_VIOLATION | BLOCKED
    attestation: dict
    binding: dict
    contract: str = ""
    report: Optional[SynthesisReport] = None
    certificate: dict = field(default_factory=dict)
    reasons: tuple[str, ...] = field(default_factory=tuple)
    target: Optional[SynthesizedTarget] = field(default=None, repr=False)

    @property
    def certified(self) -> bool:
        return self.status == "CERTIFIED"

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "attestation": dict(self.attestation),
            "binding": dict(self.binding),
            "contract": self.contract,
            "certificate": dict(self.certificate),
            "reasons": list(self.reasons),
            "report": (self.report.__dict__ if self.report is not None else None),
        }


def _binding(att: Attestation) -> dict:
    bundle = att.bundle
    return {
        "chain_id": att.chain_id,
        "address": att.address,
        "status": att.status,
        "compiler": att.compiler,
        "files": list(att.files),
        "source_fingerprint": bundle.fingerprint() if bundle is not None else "",
    }


def _solidity_files(att: Attestation) -> dict[str, str]:
    bundle = att.bundle
    if bundle is None:
        return {}
    files = getattr(bundle, "files", {}) or {}
    return {path: text for path, text in files.items()
            if path.endswith(".sol") and isinstance(text, str)}


def _best_contract(contracts: tuple[ContractSurface, ...]) -> Optional[ContractSurface]:
    if not contracts:
        return None
    return max(contracts, key=lambda c: (
        sum(1 for f in c.functions if f.externally_callable), len(c.state_vars), c.name))


def build_verified_model(
    chain_id: int,
    address: str,
    *,
    client: Optional[Any] = None,
    max_depth: int = 4,
) -> VerifiedModel:
    """Attest, model and certify one deployed address. Never raises for a gap."""
    att = attest(chain_id, address, client=client)
    binding = _binding(att)
    if not att.verified:
        return VerifiedModel(status="NOT_VERIFIED", attestation=att.to_dict(),
                             binding=binding, reasons=(att.reason or att.status,))

    files = _solidity_files(att)
    if not files:
        return VerifiedModel(status="UNMODELLED", attestation=att.to_dict(),
                             binding=binding,
                             reasons=("the verified bundle has no Solidity source",))

    try:
        contracts = tuple(
            contract for path, source in sorted(files.items())
            for contract in scan_source(source, path)
        )
    except Exception as exc:  # noqa: BLE001 -- a scanner failure is reported, not hidden
        return VerifiedModel(status="ERROR", attestation=att.to_dict(),
                             binding=binding, reasons=(f"scan failed: {exc}",))

    contract = _best_contract(contracts)
    if contract is None:
        return VerifiedModel(status="UNMODELLED", attestation=att.to_dict(),
                             binding=binding,
                             reasons=("no contract surface recovered from the source",))

    try:
        target, report = synthesize(contract)
    except Exception as exc:  # noqa: BLE001
        return VerifiedModel(status="ERROR", attestation=att.to_dict(),
                             binding=binding, contract=contract.name,
                             reasons=(f"synthesis failed: {exc}",))

    modelled = tuple(m for m in report.modelled_ops)
    if not modelled:
        return VerifiedModel(status="UNMODELLED", attestation=att.to_dict(),
                             binding=binding, contract=contract.name, report=report,
                             reasons=("no externally callable function could be modelled",))

    from ..discovery.certify import certify_exhaustive
    from ..toolchain.enforce import CompatibilityError

    try:
        certificate = certify_exhaustive(target, max_depth=max_depth)
    except CompatibilityError as exc:
        return VerifiedModel(status="BLOCKED", attestation=att.to_dict(),
                             binding=binding, contract=contract.name, report=report,
                             reasons=(str(exc),))
    except Exception as exc:  # noqa: BLE001
        return VerifiedModel(status="ERROR", attestation=att.to_dict(),
                             binding=binding, contract=contract.name, report=report,
                             reasons=(f"certification failed: {exc}",))

    status = "CERTIFIED" if certificate.proven else "NO_VIOLATION"
    reasons = ()
    if not certificate.proven:
        reasons = (f"no violation within depth {max_depth} over the modelled surface; "
                   "this is a bound, not a proof of safety",)
    return VerifiedModel(status=status, attestation=att.to_dict(), binding=binding,
                         contract=contract.name, report=report,
                         certificate=certificate.to_dict(), reasons=reasons,
                         target=target)
