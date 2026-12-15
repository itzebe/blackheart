"""Run a blind region's calldata against the target and its guarded control."""

from __future__ import annotations

from dataclasses import dataclass

from ..evm_fuzz import differential_fuzz
from .regions import BlindRegion

DIVERGENCE = "DIVERGENCE"
NO_DIVERGENCE = "NO_DIVERGENCE"
UNRESOLVED = "UNRESOLVED"
BLOCKED = "BLOCKED"
NO_BLIND_REGIONS = "NO_BLIND_REGIONS"


@dataclass(frozen=True)
class BlindspotResult:
    status: str
    regions: tuple[BlindRegion, ...] = ()
    checked: int = 0
    identical: int = 0
    divergences: tuple[dict, ...] = ()
    reason: str = ""

    def found(self) -> bool:
        return self.status == DIVERGENCE

    def verdict_line(self) -> str:
        if self.status == DIVERGENCE:
            return (f"DIVERGENCE in a blind region: {len(self.divergences)} of "
                    f"{self.checked} calldata differ between target and control")
        if self.status == NO_DIVERGENCE:
            return (f"not found within budget ({self.checked} calldata): the "
                    "region is unmodelled, so this is not a clean result")
        if self.status == NO_BLIND_REGIONS:
            return "no blind region: every reachable function was modelled"
        return f"{self.status} — {self.reason}"

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "verdict": self.verdict_line(),
            "checked": self.checked,
            "identical": self.identical,
            "divergences": [dict(d) for d in self.divergences],
            "regions": [r.to_dict() for r in self.regions],
            "reason": self.reason,
        }


def run_campaign(target_code: bytes, control_code: bytes, *,
                 regions: tuple[BlindRegion, ...] = (),
                 calldatas=(), storage: dict | None = None) -> BlindspotResult:
    """Differential execution of the blind regions' calldata.

    A divergence is a **lead**: it says the two revisions behave differently on
    input the model could not reason about. Without a control there is no
    oracle, and the answer is ``UNRESOLVED`` -- never a clean run.
    """
    if not regions:
        return BlindspotResult(NO_BLIND_REGIONS)
    if not target_code:
        return BlindspotResult(BLOCKED, regions=regions,
                               reason="no target runtime bytecode")
    if not control_code:
        return BlindspotResult(
            UNRESOLVED, regions=regions,
            reason=("no guarded control: a divergence needs a twin to compare "
                    "against; a blind region without a control is not fuzzable"))
    calldatas = list(calldatas)
    if not calldatas:
        return BlindspotResult(BLOCKED, regions=regions,
                               reason="no calldata seed for the blind regions")
    report = differential_fuzz(target_code, control_code, calldatas,
                               storage=storage)
    status = DIVERGENCE if report.found else NO_DIVERGENCE
    return BlindspotResult(
        status, regions=regions, checked=report.checked,
        identical=report.identical,
        divergences=tuple(d.to_dict() for d in report.divergences))
