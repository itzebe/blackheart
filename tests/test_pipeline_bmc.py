"""A deep ordered lifecycle: the enumeration is bounded, the symbolic solve is not.

``tick`` twelve times and then ``grant`` credits a ledger without raising the
total -- a 13-step break. The bounded-exhaustive certifier is *complete* at depth
4 and sees nothing, which is exactly the class a shallow complete search cannot
reach. The pipeline escalates a bounded negative to ``assure bmc``, which solves
the same model deeper and accepts the witness only after it replays on the
concrete target. A guarded twin holds, and with the escalation disabled the run
is a bounded negative -- proving the escalation is what found it.
"""

from __future__ import annotations

from blackheart.pipeline import PipelineConfig, run_source_pipeline

SRC = """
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
        require(epochs >= 12);
        balances[msg.sender] += 5;
        totalSupply += 5;
    }
}
"""


def _tree(tmp_path):
    path = tmp_path / "DeepMint.sol"
    path.write_text(SRC, encoding="utf-8")
    return path


def _config(path, tmp_path, **overrides):
    fields = dict(
        source_path=str(path),
        contract_name="DeepMint",
        max_depth=4,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    )
    fields.update(overrides)
    return PipelineConfig(**fields)


def test_a_thirteen_step_break_is_found_by_the_symbolic_escalation(tmp_path):
    path = _tree(tmp_path)
    result = run_source_pipeline(_config(path, tmp_path))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id == "conservation:balances-totalSupply"
    assert result.bmc["verdict"] == "SAT"
    assert result.bmc["replayed"] is True
    assert result.bmc["depth"] > 4
    assert result.bmc["witness"]["steps"][-1]["action"] == "grant"
    assert any(stage.stage == "bmc" and stage.status == "WITNESS"
               for stage in result.stages), result.stages


def test_the_witness_carries_the_sequence_the_certifier_could_not_reach(tmp_path):
    path = _tree(tmp_path)
    result = run_source_pipeline(_config(path, tmp_path))
    steps = [step["action"] for step in result.certificate["minimal_sequence"]]
    assert steps.count("tick") >= 12
    assert steps[-1] == "grant"
    # The downstream stages priced and independently re-ran it like any other.
    assert result.verification["disposition"] == "REPRODUCED"


def test_without_the_escalation_the_same_run_is_a_bounded_negative(tmp_path):
    path = _tree(tmp_path)
    result = run_source_pipeline(_config(path, tmp_path, bmc=False))
    assert result.status == "NO_VIOLATION", result.to_dict()
    assert result.bmc == {}
    assert not any(stage.stage == "bmc" for stage in result.stages)


def test_the_guarded_twin_holds_under_the_same_escalation(tmp_path):
    path = _tree(tmp_path)
    result = run_source_pipeline(_config(path, tmp_path, contract_name="SafeMint"))
    assert result.status == "NO_VIOLATION", result.to_dict()
    assert result.bmc["verdict"] in {"UNSAT", "TRUNCATED", "UNKNOWN"}, result.bmc
    assert result.bmc["replayed"] is False


def test_a_symbolic_depth_at_or_below_the_bound_is_skipped_and_says_so(tmp_path):
    path = _tree(tmp_path)
    result = run_source_pipeline(_config(path, tmp_path, bmc_depth=4))
    assert result.status == "NO_VIOLATION", result.to_dict()
    assert result.bmc["verdict"] == "SKIPPED"
    assert "not greater than the certifier's" in result.bmc["reason"]
