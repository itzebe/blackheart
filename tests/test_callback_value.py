"""A payable callback receives the value the call carried.

A re-entered payable operation used to credit its ledger and receive no ether:
the callback frame carried the caller's parameters but not ``__value__``, so a
*guarded* bank (claim debits, then pays; deposit is payable) read as an unbacked
claim and the guarded twin was reported as vulnerable -- a false positive in the
one place it must not happen. The callback now binds ``__value__`` from the call
that reached it, so the actor sends back what it was just paid.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import _ETHER
from blackheart.pipeline import PipelineConfig, run_source_pipeline

BANK = """
contract CallbackBank {
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount) external payable {
        require(msg.value == amount);
        balanceOf[msg.sender] += amount;
    }

    function claim(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        balanceOf[msg.sender] -= amount;
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        require(ok);
    }
}

contract LeakyCallbackBank {
    mapping(address => uint256) public balanceOf;

    function deposit(uint256 amount) external payable {
        require(msg.value == amount);
        balanceOf[msg.sender] += amount;
    }

    function claim(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        require(ok);
    }
}
"""


def _tree(tmp_path: Path) -> Path:
    path = tmp_path / "CallbackBank.sol"
    path.write_text(BANK, encoding="utf-8")
    return path


def _run(path: Path, tmp_path: Path, contract: str):
    return run_source_pipeline(PipelineConfig(
        source_path=str(path),
        contract_name=contract,
        max_depth=3,
        write_finding=False,
        evidence_root=str(tmp_path / "evidence"),
    ))


def test_a_guarded_bank_whose_callback_deposits_is_not_accused(tmp_path):
    path = _tree(tmp_path)
    result = _run(path, tmp_path, "CallbackBank")
    assert result.status == "NO_VIOLATION", result.to_dict()


def test_the_same_shape_without_the_debit_is_still_found(tmp_path):
    path = _tree(tmp_path)
    result = _run(path, tmp_path, "LeakyCallbackBank")
    assert result.status == "REPRODUCED", result.to_dict()
    assert result.invariant_id.endswith("ether:solvency:balanceOf")


def test_the_reentered_deposit_credits_the_ether_it_was_paid():
    surfaces = {c.name: c for c in scan_source(BANK, "CallbackBank.sol")}
    protocol = build_protocol(surfaces)[0]
    state = protocol.reset()
    protocol.step(state, "CallbackBank.deposit", "attacker",
                  {"amount": 1, "__value__": 1})
    protocol.step(state, "CallbackBank.claim", "attacker",
                  {"amount": 1, "__reenter__": "CallbackBank.deposit"})
    bank = state["CallbackBank"]
    # The guarded claim debited, paid one ether, and the callback deposited the
    # value it received: the contract's ether still covers its ledger. Without
    # the callback value binding this read 0 ether against a claim of 1.
    assert bank[_ETHER] == 1, bank
    assert bank["balanceOf"] == {"attacker": 1}, bank["balanceOf"]
