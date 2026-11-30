"""Acceptance bar for fork reproduction: specs, renderer, statuses, measurement."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from blackheart.repro import CASES, case, measure, render_case, run_case
from blackheart.repro.spec import Call, ReproCase, SpecError
from blackheart.toolchain.enforce import self_test_record


def _fake_runner(*passed: str):
    """A forge stand-in: report the requested --match-test in a chosen bucket."""

    def runner(command: list[str], cwd: str, timeout: int) -> subprocess.CompletedProcess:
        name = command[command.index("--match-test") + 1]
        bucket = "passed" if name in passed else "failed"
        payload = {
            "test/Poc.t.sol": {
                "passed": [f"{name}()"] if bucket == "passed" else [],
                "failed": [f"{name}()"] if bucket == "failed" else [],
            }
        }
        return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")

    return runner


# -- specs ------------------------------------------------------------------ #

def test_corpus_ids_are_unique_and_known() -> None:
    assert len({item.case_id for item in CASES}) == len(CASES)
    for item in CASES:
        assert case(item.case_id) is item


def test_unknown_case_raises() -> None:
    with pytest.raises(KeyError):
        case("does-not-exist")


def test_spec_rejects_statement_injection() -> None:
    with pytest.raises(SpecError):
        Call("target", "f()", ("1; selfdestruct(address(0))",))
    with pytest.raises(SpecError):
        Call("target", "f()", ("{",))


def test_spec_rejects_out_of_range_revert() -> None:
    with pytest.raises(SpecError):
        replace(CASES[1], control_revert_at=5)


def test_spec_rejects_missing_assertion() -> None:
    with pytest.raises(SpecError):
        replace(CASES[1], vulnerable_assertions=())


# -- renderer --------------------------------------------------------------- #

def test_every_case_renders_two_tests_without_forge_std() -> None:
    for item in CASES:
        solidity = render_case(item)
        assert "contract BlackheartReproTest" in solidity
        assert f"test_{item.test_id}_vulnerable" in solidity
        assert f"test_{item.test_id}_control" in solidity
        assert "forge-std" not in solidity
        assert f'import {{{item.vulnerable}' in solidity


def test_render_is_deterministic() -> None:
    assert render_case(CASES[0]) == render_case(CASES[0])


def test_zeroing_is_opt_out() -> None:
    option = replace(CASES[0], zero_deployed_balances=False)
    assert "vm.deal(address(target), 0)" not in render_case(option)
    assert "vm.deal(address(target), 0)" in render_case(CASES[0])


def test_control_uses_the_control_attack() -> None:
    solidity = render_case(case("permit-replay"))
    # The control permits carry the single-use hash; the vulnerable ones do not.
    assert solidity.count('keccak256("sig-1")') == 2
    assert 'vm.expectRevert(bytes("signature already used"))' in solidity


# -- statuses (injected runner, no forge, no network) ----------------------- #

def test_status_reproduced() -> None:
    item = CASES[0]
    outcome = run_case(
        item,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(f"test_{item.test_id}_vulnerable", f"test_{item.test_id}_control"),
    )
    assert outcome.status == "REPRODUCED"
    assert outcome.forked is True


def test_status_not_reproduced() -> None:
    item = CASES[0]
    outcome = run_case(
        item,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(f"test_{item.test_id}_control"),
    )
    assert outcome.status == "NOT_REPRODUCED"


def test_status_control_also_vulnerable() -> None:
    item = CASES[0]
    outcome = run_case(
        item,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(f"test_{item.test_id}_vulnerable"),
    )
    assert outcome.status == "CONTROL_ALSO_VULNERABLE"


def test_unavailable_without_rpc() -> None:
    outcome = run_case(CASES[0], compatibility=self_test_record(), rpc_url="")
    assert outcome.status == "UNAVAILABLE"


def test_blocked_without_compatibility() -> None:
    outcome = run_case(
        CASES[0],
        compatibility=None,
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(),
    )
    assert outcome.status == "BLOCKED"


def test_incomplete_when_source_is_missing() -> None:
    item = replace(CASES[0], source=str(Path("/nonexistent/Historical.sol")))
    outcome = run_case(item, compatibility=self_test_record(), rpc_url="http://127.0.0.1:1")
    assert outcome.status == "INCOMPLETE"


# -- measurement ------------------------------------------------------------- #

def test_measure_aggregates() -> None:
    passed = []
    for item in CASES:
        passed += [f"test_{item.test_id}_vulnerable", f"test_{item.test_id}_control"]
    measurement = measure(
        CASES,
        compatibility=self_test_record(),
        rpc_url="http://127.0.0.1:1",
        runner=_fake_runner(*passed),
    )
    assert measurement.total == 3
    assert measurement.reproduced == 3
    assert measurement.percent_reproduced == 100.0
    assert measurement.median_seconds >= 0.0


# -- CLI --------------------------------------------------------------------- #

def _cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "blackheart", "fork-repro", *args],
        capture_output=True, text=True,
    )


def test_cli_lists_cases() -> None:
    result = _cli("--list")
    assert result.returncode == 0, result.stderr
    for item in CASES:
        assert item.case_id in result.stdout


def test_cli_unknown_case_exits_2() -> None:
    result = _cli("--case", "does-not-exist")
    assert result.returncode == 2
    assert "unknown case" in result.stderr


# -- live (slow): real forge + a real fork ---------------------------------- #

@pytest.mark.slow
@pytest.mark.live
def test_fork_repro_live() -> None:
    from blackheart.engines.solidity.base import resolve_tool

    if resolve_tool("forge") is None:
        pytest.skip("forge is not installed")
    from blackheart.rpc import resolve_rpc

    resolution = resolve_rpc("mainnet")
    if not resolution.url:
        pytest.skip(f"no RPC resolved: {resolution.error}")
    measurement = measure(
        CASES, compatibility=self_test_record(), rpc_url=resolution.url
    )
    assert measurement.reproduced == measurement.total, [
        (outcome.case_id, outcome.status, outcome.reason) for outcome in measurement.outcomes
    ]
