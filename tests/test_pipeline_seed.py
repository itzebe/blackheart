"""A declared deployment seed and caller invariant reach the certifier."""

from __future__ import annotations

from blackheart.invariants.engine import InvariantSpec
from blackheart.pipeline import PipelineConfig, run_source_pipeline

SOURCE = """
pragma solidity 0.8.0;
contract Bank {
    mapping(address => uint) public ledger;
    uint public total;
    function donate(uint amount) external { ledger[msg.sender] -= amount; }
}
"""


def _conservation(state: dict) -> bool:
    return sum(state["ledger"].values()) == state["total"]


def _run(tmp_path, seed: dict):
    (tmp_path / "Bank.sol").write_text(SOURCE, encoding="utf-8")
    return run_source_pipeline(PipelineConfig(
        source_path=str(tmp_path), contract_name="Bank",
        seed=seed,
        extra_invariants=(InvariantSpec(
            "euler-conservation", "the ledger must equal the recorded total",
            _conservation),),
        max_depth=2, write_finding=False, write_report=False,
    ))


def test_a_seeded_ledger_lets_the_declared_invariant_fire(tmp_path):
    result = _run(tmp_path, {"ledger": {"attacker": 10}, "total": 10})
    assert result.invariant_id.endswith("euler-conservation")
    assert result.status in ("VERIFIED", "STRONGLY_SUPPORTED", "CERTIFIED_LEAD", "REPRODUCED")


def test_without_the_seed_the_same_model_is_not_accused(tmp_path):
    result = _run(tmp_path, {})
    assert result.invariant_id != "Bank:euler-conservation" or not result.witness
