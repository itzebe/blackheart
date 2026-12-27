"""Two shapes a guard is written in, and neither may be mangled.

* A **guard-only helper with several checks** (``_validateCreationParams`` in
  Ethos's ``ReverseAuction``). Inlining it as one ``require`` per statement is
  what puts the checks in the caller's guard list. The rewrite used a greedy
  pattern, so the whole multi-statement body matched as a single ``if`` and the
  eight checks became one unparsable ``require(!(...) revert ...;)`` -- the
  caller was unmodelled for a reason that had nothing to do with its code.
* An **assembly block of pure locals ending in ``revert``**
  (``let size := mload(data) revert(add(data, 32), size)``, the re-revert every
  low-level call wrapper writes). The block always aborts, so it is a guard,
  not a gap; a block that writes state or branches still is one.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

MULTI_GUARD = """
pragma solidity 0.8.20;

contract Vault {
    uint256 public total;
    address public admin;

    error BadAmount();
    error BadStart();

    modifier onlyAdmin() {
        _checkAdmin();
        _;
    }

    function _checkAdmin() internal view {
        require(msg.sender == admin, "not admin");
    }

    function _validate(uint256 amount, uint256 start) internal view {
        if (amount == 0) revert BadAmount();
        if (start < block.timestamp) revert BadStart();
        require(amount < 1e30, "too big");
    }

    function deposit(uint256 amount, uint256 start) external onlyAdmin {
        _validate(amount, start);
        total += amount;
    }
}
"""

ASSEMBLY_REVERT = """
pragma solidity 0.8.20;

contract Minter {
    uint256 public minted;
    address public token;

    error MintFailed();

    function mint(address to) external {
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSignature("mint(address)", to)
        );
        if (!ok) {
            if (data.length > 0) {
                assembly {
                    let size := mload(data)
                    revert(add(data, 32), size)
                }
            }
            revert MintFailed();
        }
        minted += 1;
    }

    function poke() external {
        assembly {
            sstore(0, 1)
        }
    }
}
"""


def _synthesize(source: str, name: str):
    surfaces = {c.name: c for c in scan_source(source, f"{name}.sol")}
    return synthesize(surfaces[name], registry=surfaces)


def test_every_guard_of_a_multi_statement_helper_is_stated_in_the_caller():
    target, report = _synthesize(MULTI_GUARD, "Vault")
    deposit = next(model for model in target.op_models() if model.name == "deposit")
    assert deposit.modelled
    text = " ".join(deposit.guard_text)
    assert "amount == 0" in text
    assert "start < block.timestamp" in text
    assert "amount < 1e30" in text
    assert "msg.sender == admin" in text


def test_a_multi_statement_helper_is_never_rewritten_into_one_mangled_require():
    target, report = _synthesize(MULTI_GUARD, "Vault")
    deposit = next(model for model in target.op_models() if model.name == "deposit")
    for guard in deposit.guard_text:
        # One statement, one check: the mangled form carried the next
        # statement's ``revert`` inside the condition.
        assert "revert" not in guard
        assert guard.count(";") <= 1


def test_an_assembly_block_of_pure_locals_ending_in_revert_is_a_guard():
    target, report = _synthesize(ASSEMBLY_REVERT, "Minter")
    mint = next(model for model in target.op_models() if model.name == "mint")
    assert mint.modelled
    # The write after the guard is modelled, which is what the abort was hiding.
    assert any(e.kind == "add" and e.target == "minted" for e in mint.effects)


def test_an_assembly_block_that_writes_state_stays_a_named_gap():
    target, report = _synthesize(ASSEMBLY_REVERT, "Minter")
    poke = next(model for model in target.op_models() if model.name == "poke")
    assert not poke.modelled
    assert poke.unmodelled
