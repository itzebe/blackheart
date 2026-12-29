"""An assembly payout is modelled; an actor-chosen delegatecall stays a gap.

``assembly { let ok := call(gas(), caller(), amount, ...) }`` moves ether with no
``transfer``/``call{value:}`` the statement parser used to see, so the operation
was unmodelled and the whole run ``INCOMPLETE``. It is modelled now as the call it
is, and the two shapes the model genuinely cannot bound -- a ``delegatecall`` to a
receiver the caller chooses, and a literal-slot ``sstore`` -- stay named gaps
rather than silent no-ops.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize
from blackheart.pipeline import PipelineConfig, run_source_pipeline

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "asm_payout" / "AsmBank.sol"


def _target(name: str):
    contract = next(c for c in scan_source(FIXTURE.read_text(), str(FIXTURE))
                    if c.name == name)
    target, report = synthesize(contract)
    return target, report


def test_an_assembly_payout_is_modelled_not_a_gap():
    target, report = _target("AsmBank")
    assert report.unmodelled_ops == (), report.unmodelled_ops
    claim = next(model for model in target.op_models() if model.name == "claim")
    assert [(c.receiver, c.op) for c in claim.calls] == [("msg.sender", "call")]
    assert claim.calls[0].value == ("id", "amount")


def test_the_pipeline_finds_the_assembly_payout_drain(tmp_path):
    result = run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE),
        contract_name="AsmBank",
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id.endswith("ether:solvency:balanceOf")


def test_the_guarded_twin_holds(tmp_path):
    result = run_source_pipeline(PipelineConfig(
        source_path=str(FIXTURE),
        contract_name="SafeAsmBank",
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))
    assert result.status == "NO_VIOLATION", result.to_dict()


GAPS = """
contract DelegateGap {
    mapping(address => uint256) public balances;

    function run(address target) external {
        assembly { let r := delegatecall(gas(), target, 0, 0, 0, 0) }
        balances[msg.sender] += 1;
    }

    function literal(uint256 v) external {
        assembly { sstore(0, v) }
    }
}
"""


def test_the_shapes_the_model_cannot_bound_stay_named_gaps():
    contract = next(c for c in scan_source(GAPS, "DelegateGap.sol")
                    if c.name == "DelegateGap")
    _target_obj, report = synthesize(contract)
    # An actor-chosen delegate runs arbitrary code; a literal slot names no
    # declared variable. Both refuse, so the run reports a gap instead of a
    # clean result over a write it did not model.
    assert set(report.unmodelled_ops) == {"run", "literal"}, report.unmodelled_ops
