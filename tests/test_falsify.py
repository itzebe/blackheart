"""PoC-first falsification: a lead is never a finding until a probe settles it."""

from __future__ import annotations

import pytest

from blackheart.drive import drive
from blackheart.drive.falsify import (
    CONFIRMED,
    REFUTED,
    UNFALSIFIED,
    UNTESTABLE,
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
    assert "falsify run" in probe.command
    assert "Vault" in probe.command


def test_probe_commands_use_only_real_cli_flags():
    from blackheart.drive.falsify import _PROBE_COMMAND

    for kind, command in _PROBE_COMMAND.items():
        for invented in ("--primitive", "--claim", "--sequence", "--key"):
            assert invented not in command, f"{kind} uses a fake flag: {command}"


def test_probe_for_action_fills_the_known_path():
    class Action:
        id = "flow:Vault.deposit"
        kind = "flow"
        target = "Vault.deposit"
        reason = "unprivileged flow"

    probe = probe_for_action(Action(), path="/src/Vault.sol")
    assert "/src/Vault.sol" in probe.command
    assert "{path}" not in probe.command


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


class _Run:
    def __init__(self, status: str, detail: str = "") -> None:
        self.status = status
        self.detail = detail


def test_probe_from_run_maps_runner_statuses():
    from blackheart.drive.falsify import probe_from_run

    def settle_run(status):
        return probe_from_run(_Run(status, status.lower()),
                              hypothesis_id="h", claim="c", command="x", expected="e")

    assert settle_run("PASS").status == CONFIRMED
    assert settle_run("FAIL").status == REFUTED
    assert settle_run("BLOCKED").status == UNTESTABLE
    assert settle_run("INCOMPLETE").status == UNFALSIFIED


def test_settle_spec_without_scenario_is_unfalsified():
    from blackheart.drive.falsify import settle_spec

    probe = settle_spec({"hypothesis_id": "h", "claim": "c"}, compatibility=None,
                        target_component="T", repository="r")
    assert probe.status == UNFALSIFIED


def test_remember_probe_writes_disproven_not_a_finding(tmp_path):
    from blackheart.drive.falsify import Probe, remember_probe
    from blackheart.models import InvestigationStatus
    from blackheart.research import ResearchMemory

    memory = ResearchMemory(str(tmp_path), engagement="t")
    rid = remember_probe(Probe("h1", "c", "cmd", observed="reverted",
                               status=REFUTED), memory, target="T")
    assert rid
    # an unfalsified lead settles nothing and is not written
    assert remember_probe(Probe("h2", "c", "cmd", status=UNFALSIFIED),
                          memory, target="T") is None
    records = memory.search(target="T")
    assert any(r.status == InvestigationStatus.DISPROVEN.value for r in records)


def test_falsify_record_cli_remembers_a_refutation(tmp_path, capsys):
    import argparse

    from blackheart.cli import cmd_falsify

    args = argparse.Namespace(
        falsify_cmd="record", hypothesis_id="h", claim="c", command="pytest",
        expected="e", ran=True, exit=1, observed="failed", memory=str(tmp_path),
        engagement="t", json=False)
    rc = cmd_falsify(args)
    assert rc == 0
    out = capsys.readouterr().out
    assert "REFUTED" in out
    assert "remembered" in out
