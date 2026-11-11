"""Deterministic local reproduction harness (mission Part 4, Stage D).

Stage D is the one stage where **no model is involved**. It takes a hypothesis and
attempts to reproduce the claimed security impact with BLACKHEART's own
deterministic invariant engine, recording the exact seed/sequence so the result is
reproducible on demand.

The reproduction is deliberately conservative:

  * it maps a hypothesis's vulnerability class to the executable target that
    demonstrates that class (the differential pairs), then
  * fuzzes the target for an **attacker-reachable** invariant violation, and
  * requires the matching *guarded* control to show none -- so a target that
    breaks for everyone (a non-discriminating harness) is not counted as a
    reproduction.

If the class cannot be mapped to a local target, or no attacker-reachable
violation is found, ``reproduced`` is False and the run cannot reach CONFIRMED.
That is the whole point: model agreement is not evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..evidence import EvidenceStore
from ..invariants import FuzzConfig, StatefulFuzzer
from ..invariants.registry import get_spec, make_target
from .adversarial import CandidateHypothesis, ReproductionResult


# Class -> differential pair that demonstrates it. Only classes with a real
# executable target are listed; a class absent here cannot be reproduced locally.
CLASS_TO_PAIR: dict[str, tuple[str, str]] = {
    "rounding-precision": ("vulnerable", "safe"),
    "accounting-manipulation": ("vulnerable", "safe"),
    "state-inconsistency": ("vulnerable", "safe"),
    "oracle-manipulation": ("lending-oracle", "lending-oracle-guarded"),
    "replay-forgery": ("permit-replay", "permit-guarded"),
    "signature-bypass": ("permit-replay", "permit-guarded"),
    "proxy-initializer": ("proxy-initializer", "proxy-guarded"),
    "privilege-escalation": ("proxy-initializer", "proxy-guarded"),
    "callback-reentrancy": ("callback-reentrancy", "callback-guarded"),
    "access-control": ("access-control", "access-guarded"),
}

# Keyword hints so a free-text class ("share inflation") still maps to a pair.
CLASS_HINTS: tuple[tuple[str, tuple[str, str]], ...] = (
    ("inflat", ("vulnerable", "safe")),
    ("share", ("vulnerable", "safe")),
    ("donation", ("vulnerable", "safe")),
    ("reentran", ("callback-reentrancy", "callback-guarded")),
    ("callback", ("callback-reentrancy", "callback-guarded")),
    ("oracle", ("lending-oracle", "lending-oracle-guarded")),
    ("price", ("lending-oracle", "lending-oracle-guarded")),
    ("replay", ("permit-replay", "permit-guarded")),
    ("signature", ("permit-replay", "permit-guarded")),
    ("permit", ("permit-replay", "permit-guarded")),
    ("initializ", ("proxy-initializer", "proxy-guarded")),
    ("proxy", ("proxy-initializer", "proxy-guarded")),
    ("access", ("access-control", "access-guarded")),
    ("owner", ("access-control", "access-guarded")),
)


def pair_for(hypothesis: CandidateHypothesis) -> Optional[tuple[str, str]]:
    cls = hypothesis.vulnerability_class.lower()
    if cls in CLASS_TO_PAIR:
        return CLASS_TO_PAIR[cls]
    blob = f"{cls} {hypothesis.statement.lower()} {hypothesis.component.lower()}"
    for needle, pair in CLASS_HINTS:
        if needle in blob:
            return pair
    return None


@dataclass
class LocalReproducer:
    """Fuzzes the mapped target and its control for an attacker-reachable break."""

    runs: int = 400
    steps: int = 10
    seed: int = 0
    evidence_root: str | Path = "research/private/evolve/evidence"

    def reproduce(self, hypothesis: CandidateHypothesis) -> ReproductionResult:
        pair = pair_for(hypothesis)
        if pair is None:
            return ReproductionResult(
                reproduced=False,
                detail=(f"no local target demonstrates class "
                        f"'{hypothesis.vulnerability_class}'; cannot reproduce deterministically"),
            )
        vuln_name, guarded_name = pair
        try:
            get_spec(vuln_name)
            get_spec(guarded_name)
        except KeyError as exc:  # pragma: no cover - registry is static
            return ReproductionResult(reproduced=False, detail=f"unknown target: {exc}",
                                      error=str(exc))

        cfg = FuzzConfig(runs=self.runs, steps_per_run=self.steps, seed=self.seed)
        try:
            v_report = StatefulFuzzer(make_target(vuln_name), cfg).run()
            g_report = StatefulFuzzer(make_target(guarded_name), cfg).run()
        except Exception as exc:  # a harness failure is not a reproduction
            return ReproductionResult(reproduced=False, detail=f"harness error: {exc}",
                                      error=str(exc))

        v_reach = [f for f in v_report.failures if f.reachable_by_attacker]
        reproduced = bool(v_reach) and len(g_report.failures) == 0
        detail = (
            f"{vuln_name}: {len(v_report.failures)} violation(s), "
            f"{len(v_reach)} attacker-reachable; "
            f"{guarded_name} control: {len(g_report.failures)} violation(s) "
            f"-> {'DISCRIMINATING' if reproduced else 'NOT discriminating'}"
        )
        evidence_ids: list[str] = []
        if reproduced:
            failure = v_reach[0]
            store = EvidenceStore(self.evidence_root)
            ev = store.put_json({
                "hypothesis": hypothesis.to_dict(),
                "target": vuln_name,
                "guarded_control": guarded_name,
                "invariant": failure.inv_id,
                "seed": failure.seed,
                "minimal_sequence": [s.to_dict() for s in failure.minimal_sequence],
                "fuzz_config": {"runs": self.runs, "steps": self.steps, "seed": self.seed},
            }, kind="reproduction", description=f"{hypothesis.hyp_id}: {failure.inv_id}")
            evidence_ids.append(ev.evidence_id)
        return ReproductionResult(
            reproduced=reproduced,
            command=(f"python3 -m blackheart differential --runs {self.runs} "
                     f"--steps {self.steps} --seed {self.seed}"),
            detail=detail, evidence_ids=evidence_ids,
        )
