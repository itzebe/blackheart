"""Run a manipulation lead's probe on a fork, honestly.

The catalog's ``probe`` is prose: it names the test but does not supply the
calldata. This module turns a *declarative* fork scenario (the concrete calls,
caller, calldata, value, funding and the balance deltas that prove the outcome)
into a Foundry test and runs it through the compatibility-gated fork runner. It
never invents calldata: without a scenario the answer is ``INCOMPLETE``, and a
``PASS`` is a reproduction of the declared scenario, never a finding.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ..fork_scenario import render_fork_scenario_test, run_fork_scenario, scenario_from_dict
from .catalog import BY_ID

INCOMPLETE = "INCOMPLETE"
PASS = "PASS"
FAIL = "FAIL"
BLOCKED = "BLOCKED"
HONESTY = ("A PASS is a reproduction of the declared scenario, not a finding. "
           "The prober never invents calldata: an empty scenario is INCOMPLETE.")


def probe_template(primitive_id: str) -> dict:
    """A JSON skeleton the operator fills in; the probe text names the test."""
    primitive = BY_ID[primitive_id]
    zero = "0x" + "0" * 40
    return {
        "lead": primitive.id,
        "name": primitive.name,
        "probe": primitive.probe,
        "evidence": primitive.evidence,
        "status": INCOMPLETE,
        "reason": "supply the calls/calldata; the probe names the test",
        "scenario": {
            "name": primitive.id,
            "calls": [{"target": zero, "data": "0x", "caller": zero,
                       "value": 0, "expect_revert": False}],
            "fund": {},
            "balance_deltas": [{"address": zero, "delta": 0}],
        },
    }


@dataclass(frozen=True)
class ProbeRun:
    lead: str
    status: str
    detail: str
    scenario: Optional[dict] = None
    limitations: str = ""

    def to_dict(self) -> dict:
        return {
            "lead": self.lead,
            "status": self.status,
            "detail": self.detail,
            "scenario": self.scenario,
            "limitations": self.limitations,
            "honesty": HONESTY,
        }


def render_probe(scenario_payload: dict) -> str:
    """Render the scenario to a standalone Foundry test (no run)."""
    return render_fork_scenario_test(scenario_from_dict(scenario_payload))


def run_probe(primitive_id: str, scenario_payload: dict, *,
              compatibility: Any, target_component: str, repository: str,
              commit: str = "", rpc_url: str = "", block: Optional[int] = None,
              timeout: int = 600, runner: Any = None) -> ProbeRun:
    """Run the scenario through the gate; report the runner's own status."""
    primitive = BY_ID[primitive_id]
    try:
        scenario = scenario_from_dict(scenario_payload)
    except ValueError as exc:
        return ProbeRun(primitive_id, INCOMPLETE,
                        f"scenario is invalid: {exc}",
                        limitations=primitive.limitations)
    outcome = run_fork_scenario(
        scenario, compatibility=compatibility,
        target_component=target_component, repository=repository, commit=commit,
        rpc_url=rpc_url, block=block, timeout=timeout, runner=runner)
    return ProbeRun(primitive_id, outcome.status, outcome.detail,
                    scenario=scenario_payload, limitations=primitive.limitations)
