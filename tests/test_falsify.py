"""PoC-first falsification: a lead is never a finding until a probe settles it."""

from __future__ import annotations

import pytest

from blackheart.drive import drive
from blackheart.drive.falsify import (
    CONFIRMED,
    REFUTED,
    UNFALSIFIED,
    Probe,
    ProbeLedger,
    ProbeRefused,
    probe_for_action,
    settle,
)

VULNERABLE = """
contract Vault {
    address public owner;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) external { owner = newOwner; }
}
"""


def test_settle_maps_a_run_to_a_status():
    not_run = settle(hypothesis_id="h1", claim="x", command="c", expected="e", ran=False)
    assert not_run.status == UNFALSIFIED
    refuted = settle(hypothesis_id="h2", claim="x", command="c", expected="e",
                     ran=True, exit_code=1, observed="reverted")
    assert refuted.status == REFUTED
    confirmed = settle(hypothesis_id="h3", claim="x", command="c", expected="e",
                       ran=True, exit_code=0, observed="assertion held")
    assert confirmed.status == CONFIRMED


def test_ledger_refuses_confirmed_without_observed_evidence():
    ledger = ProbeLedger()
    with pytest.raises(ProbeRefused):
        ledger.record(Probe("h", "x", "c", status=CONFIRMED))
    ledger.record(Probe("h", "x", "c", status=CONFIRMED, observed="ran, held"))
    assert ledger.summary()["confirmed"] == 1


def test_probe_for_action_names_the_command_and_is_unfalsified():
    class Action:
        id = "primitive:Vault:reentrancy"
        kind = "primitive"
        target = "Vault"
        reason = "reentrancy lead"

    probe = probe_for_action(Action())
    assert probe.status == UNFALSIFIED
    assert "manipulation probe" in probe.command
    assert "Vault" in probe.command


def test_drive_attaches_a_probe_to_a_lead_it_cannot_certify(tmp_path):
    path = tmp_path / "Vault.sol"
    path.write_text(VULNERABLE)
    result = drive(str(path), budget=20, max_depth=3,
                   findings_root=str(tmp_path / "f"), evidence_root=str(tmp_path / "e"))
    blocked = [s for s in result.steps if s.status == "BLOCKED"]
    assert blocked, "the fork-only lead should be BLOCKED"
    assert all(s.probe for s in blocked), "a BLOCKED lead must carry its probe"
    assert all(s.probe["status"] == UNFALSIFIED for s in blocked)
    assert result.probes, "the probe must be surfaced, not buried"
    assert "## probes" in result.render()
    assert result.as_dict()["probes"]
