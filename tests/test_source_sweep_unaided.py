"""A tree with no hint must reach a real verdict.

`pipeline --source` without `--contract` used to screen every production
contract and return the first *non*-clean child. A base contract (a modifier
holder with no externally callable function) is never clean and never
modellable, so its `UNMODELLED` outranked the screened result of the contract
that inherits it: a perfectly modellable tree came back `UNMODELLED`.

The rule now: a contract with no entry point is not a screenable target. Its
statements are still analysed, through the contract that inherits it. A tree
whose screenable contracts are all clean is `NO_VIOLATION` with the skipped
frames named, and a vulnerable sibling is still found.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.pipeline import PipelineConfig, run_source_pipeline

GUARDED_TREE = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Owned {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }
    constructor() { owner = msg.sender; }
}
contract SafeBank is Owned {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
    function sweep() external onlyOwner {
        balanceOf[owner] += 1;
        totalSupply += 1;
    }
}
"""

TWO_BANKS = GUARDED_TREE + """
contract LeakyBank {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }
    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        totalSupply -= amount;
    }
}
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "Tree.sol"
    path.write_text(text)
    return path


def test_a_base_contract_does_not_poison_a_modellable_tree(tmp_path):
    path = _write(tmp_path, GUARDED_TREE)
    result = run_source_pipeline(PipelineConfig(source_path=str(path)))
    assert result.status != "UNMODELLED", result.reasons
    assert result.status == "NO_VIOLATION", result.reasons
    assert result.model["contract"] == "SafeBank"
    joined = " ".join(result.reasons)
    assert "Owned" in joined and "no externally callable function" in joined


def test_the_guarded_function_is_not_a_false_positive(tmp_path):
    path = _write(tmp_path, GUARDED_TREE)
    result = run_source_pipeline(PipelineConfig(source_path=str(path)))
    assert result.status == "NO_VIOLATION"
    assert result.model["model_coverage"]["complete"] is True


def test_a_vulnerable_sibling_is_still_found(tmp_path):
    path = _write(tmp_path, TWO_BANKS)
    result = run_source_pipeline(PipelineConfig(source_path=str(path)))
    assert result.status in {"REPRODUCED", "VERIFIED", "CONFIRMED", "STRONGLY_SUPPORTED"}, result.reasons
    assert result.model["contract"] == "LeakyBank"
    assert "balanceOf-totalSupply" in " ".join(result.reasons) or any(
        "conservation" in str(stage) for stage in getattr(result, "stages", []))


def test_a_tree_with_no_entry_point_is_named_not_clean(tmp_path):
    path = _write(tmp_path, """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Library {
    function helper(uint256 a) internal pure returns (uint256) { return a + 1; }
}
""")
    result = run_source_pipeline(PipelineConfig(source_path=str(path)))
    assert result.status == "UNMODELLED"
    assert "externally callable function" in " ".join(result.reasons)
