"""Record the observed differential that turns a web lead into impact evidence.

A probe result says a response looked vulnerable. This layer re-sends a benign
request and the attack request and records the difference (or its absence), so the
triage gate cites an observation rather than a claim. It never upgrades a lead to
a finding.
"""

from __future__ import annotations

from dataclasses import dataclass

from .gate import with_param


@dataclass
class ImpactEvidence:
    kind: str
    differential: bool
    detail: str
    baseline: str
    attack: str

    def to_dict(self) -> dict:
        return {"kind": self.kind, "differential": self.differential,
                "detail": self.detail, "baseline": self.baseline, "attack": self.attack}


def _body(status: int, body: bytes) -> str:
    return f"HTTP {status} len={len(body)} sha={hash(body) & 0xFFFFFFFF:08x}"


def impact_evidence(probe, kind: str, benign: str, attack: str) -> ImpactEvidence:
    """Send a benign and an attack request and record whether the response differs."""
    probe._authorize()
    b_url = with_param(probe.base_url, probe.param, benign)
    a_url = with_param(probe.base_url, probe.param, attack)
    b_status, _h, b_body = probe._get(b_url)
    a_status, _h, a_body = probe._get(a_url)
    differential = (b_status, b_body) != (a_status, a_body)
    return ImpactEvidence(
        kind, differential,
        "the attack response differs from the benign one" if differential
        else "the attack response is indistinguishable from the benign one",
        _body(b_status, b_body), _body(a_status, a_body),
    )
