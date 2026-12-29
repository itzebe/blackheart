"""The solver escalation: a deep break the enumeration cannot reach is found.

The certifier enumerates ``branching ** depth``. A lifecycle that needs twelve
steps is therefore a bounded negative at depth six -- not a safe target -- and
the solver is asked at ``bmc_depth`` before the directed beam spends its budget.
These tests pin the decision and the end-to-end result.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.pipeline import (
    PipelineConfig,
    _bmc_should_escalate,
    run_source_pipeline,
)

DEEP = """
pragma solidity ^0.8.0;
contract DeepMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public epochs;
    function tick() external { epochs += 1; }
    function grant() external {
        require(epochs >= 12);
        balances[msg.sender] += 5;
    }
}
contract SafeMint {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    uint256 public epochs;
    function tick() external { epochs += 1; }
    function grant() external {
        require(epochs >= 6);
        balances[msg.sender] += 5;
        totalSupply += 5;
    }
}
"""


class _Cert:
    def __init__(self, *, broke=False, truncated_reason="", complete_to_depth=6,
                 complete_for_all_depths=False):
        self.broke = broke
        self.truncated_reason = truncated_reason
        self.complete_to_depth = complete_to_depth
        self.complete_for_all_depths = complete_for_all_depths


def test_a_truncated_search_asks_the_solver():
    config = PipelineConfig(max_depth=4, bmc_depth=14)
    assert _bmc_should_escalate(
        _Cert(truncated_reason="sequence budget exhausted"), config) is True


def test_a_complete_but_shallow_search_still_asks_the_solver():
    """Depth 6 proven is a bounded negative: the twelve-step break is outside it."""
    config = PipelineConfig(max_depth=6, bmc_depth=14)
    assert _bmc_should_escalate(_Cert(complete_to_depth=6), config) is True


def test_a_search_that_already_reaches_the_solver_depth_is_not_repeated():
    config = PipelineConfig(max_depth=6, bmc_depth=6)
    assert _bmc_should_escalate(_Cert(complete_to_depth=6), config) is False
    config = PipelineConfig(max_depth=6, bmc_depth=14)
    assert _bmc_should_escalate(_Cert(complete_to_depth=14), config) is False


def test_a_broken_certificate_needs_no_escalation():
    config = PipelineConfig(max_depth=6, bmc_depth=14)
    assert _bmc_should_escalate(_Cert(broke=True), config) is False


def test_a_disabled_depth_never_runs_the_solver():
    config = PipelineConfig(max_depth=6, bmc_depth=0)
    assert _bmc_should_escalate(
        _Cert(truncated_reason="budget"), config) is False


def test_the_complete_case_can_be_turned_off():
    config = PipelineConfig(max_depth=6, bmc_depth=14, bmc_complete=False)
    assert _bmc_should_escalate(_Cert(complete_to_depth=6), config) is False
    assert _bmc_should_escalate(
        _Cert(truncated_reason="budget"), config) is True


def test_the_pipeline_finds_a_break_beyond_its_enumeration_depth(tmp_path: Path):
    """A depth-6 enumeration cannot reach a 13-step break; the run must not read
    that as NO_VIOLATION. Measured: the solver returns SAT at depth 13 and the
    witness replays on the concrete target."""
    (tmp_path / "DeepMint.sol").write_text(DEEP, encoding="utf-8")
    config = PipelineConfig(
        source_path=str(tmp_path), contract_name="DeepMint",
        max_depth=6, bmc_depth=13, certify_max_sequences=200_000,
        write_finding=False, auto_control=False,
    )
    result = run_source_pipeline(config)
    assert result.status == "REPRODUCED", result.line()
    assert (result.bmc or {}).get("verdict") == "SAT", result.bmc
    assert "conservation:balances-totalSupply" in result.bmc["invariant_id"]
    steps = (result.certificate or {}).get("minimal_sequence") or []
    assert len(steps) == 13
    assert [s["action"] for s in steps].count("tick") == 12


def test_the_same_run_without_the_solver_is_a_bounded_negative(tmp_path: Path):
    """The counterfactual: with the escalation disabled the same target reads
    NO_VIOLATION, which is exactly the false clean the solver removes."""
    (tmp_path / "DeepMint.sol").write_text(DEEP, encoding="utf-8")
    config = PipelineConfig(
        source_path=str(tmp_path), contract_name="DeepMint",
        max_depth=6, bmc_depth=0, certify_max_sequences=200_000,
        write_finding=False, auto_control=False,
    )
    result = run_source_pipeline(config)
    assert result.status == "NO_VIOLATION", result.line()
    assert not result.bmc


def test_the_solver_is_bounded_by_a_wall_clock_and_says_so():
    """A clocked search is truncated by its own clock, never read as clean."""
    from blackheart.assurance.source_bmc import escalate
    from blackheart.ingest.solidity import scan_source
    from blackheart.ingest.synthesize import synthesize

    surface = scan_source(DEEP, "DeepMint.sol")[0]
    target, _report = synthesize(surface)
    # A budget already spent (a negative one) must truncate before any path runs.
    out = escalate(target, depth=13, time_budget=-1.0)
    assert out.verdict == "TRUNCATED", out.verdict
    assert "budget" in out.reason or "depth" in out.reason
