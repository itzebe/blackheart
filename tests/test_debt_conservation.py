"""A lending market's debt total is the sum of its accounts' debts.

The claim is derived only when the model shows the two moving together: every
operation or helper that writes the total also writes the ledger field, and the
reverse. A market that accrues interest into the total alone, or reduces it
against a global ratio (Alchemix's earmarked redemption), does not make the
claim -- and deriving it there would report a violation the code never
promised. The three cases below are the pair and the two shapes that must not
be accused.
"""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def _synthesize(src: str, contract: str = ""):
    contracts = scan_source(src, "T.sol")
    chosen = [c for c in contracts if not contract or c.name == contract]
    assert len(chosen) == 1, [c.name for c in contracts]
    target, report = synthesize(chosen[0])
    return report, target


PAIRED = """
pragma solidity ^0.8.28;

contract Market {
    struct Account { uint debt; }
    mapping(address => Account) public accounts;
    uint public totalDebt;

    function borrow(uint amount) external {
        accounts[msg.sender].debt += amount;
        totalDebt += amount;
    }

    function repay(uint amount) external {
        accounts[msg.sender].debt -= amount;
        totalDebt -= amount;
    }
}
"""

MISMATCHED = """
pragma solidity ^0.8.28;

contract FeeMarket {
    struct Account { uint debt; }
    mapping(address => Account) public accounts;
    uint public totalDebt;

    function borrow(uint amount) external {
        accounts[msg.sender].debt += amount;
        totalDebt += amount;
    }

    function borrowWithFee(uint amount) external {
        accounts[msg.sender].debt += amount;
        totalDebt += amount + 1;
    }
}
"""

UNPAIRED = """
pragma solidity ^0.8.28;

contract Earmarked {
    struct Account { uint debt; }
    mapping(address => Account) public accounts;
    uint public totalDebt;
    uint public earmarked;

    function borrow(uint amount) external {
        accounts[msg.sender].debt += amount;
        totalDebt += amount;
    }

    function redeem(uint amount) external {
        earmarked += amount;
        totalDebt -= amount;
    }
}
"""


def _invariant_ids(target) -> set[str]:
    return {spec.inv_id for spec in target.invariants()}


def test_a_paired_market_holds_the_claim():
    report, target = _synthesize(PAIRED)
    assert "debt-conservation:totalDebt" in _invariant_ids(target)
    certificate = certify(target, CertifyConfig(max_depth=2, price_findings=False))
    assert certificate.broke is False


def test_a_mismatched_write_breaks_the_claim():
    report, target = _synthesize(MISMATCHED)
    assert "debt-conservation:totalDebt" in _invariant_ids(target)
    certificate = certify(target, CertifyConfig(max_depth=2, price_findings=False))
    assert certificate.broke is True
    assert any("debt-conservation:totalDebt" in v.get("invariant_id", "")
               for v in certificate.violations)


def test_an_unpaired_total_is_not_accused():
    report, target = _synthesize(UNPAIRED)
    assert "debt-conservation:totalDebt" not in _invariant_ids(target)
    assert any("does not claim" in note for note in report.notes)
    certificate = certify(target, CertifyConfig(max_depth=2, price_findings=False))
    assert certificate.broke is False


# --------------------------------------------------------------------------- #
# The shape Fraxlend is written in: a struct total and a bare share ledger
# --------------------------------------------------------------------------- #

STRUCT_TOTAL = """
pragma solidity ^0.8.28;

contract Market {
    struct VaultAccount { uint256 amount; uint256 shares; }
    VaultAccount public totalBorrow;
    mapping(address => uint256) public userBorrowShares;

    function borrow(uint256 amount) external {
        uint256 shares = amount;
        totalBorrow.amount += amount;
        totalBorrow.shares += shares;
        userBorrowShares[msg.sender] += shares;
    }

    function repay(uint256 shares) external {
        totalBorrow.shares -= shares;
        userBorrowShares[msg.sender] -= shares;
    }
}
"""

STRUCT_TOTAL_UNPAIRED = """
pragma solidity ^0.8.28;

contract Market {
    struct VaultAccount { uint256 amount; uint256 shares; }
    VaultAccount public totalBorrow;
    mapping(address => uint256) public userBorrowShares;

    function borrow(uint256 amount) external {
        totalBorrow.shares += amount;
        userBorrowShares[msg.sender] += amount;
    }

    function accrue(uint256 amount) external {
        totalBorrow.shares += amount;
    }
}
"""


def test_a_struct_total_pairs_with_a_bare_share_ledger():
    """``totalBorrow.shares`` is the sum of ``userBorrowShares``.

    Fraxlend stores its borrow total as one field of a ``VaultAccount`` struct
    and its per-account ledger as a bare ``mapping(address => uint256)``, so
    neither half of the earlier scalar-total/struct-ledger pair matched and the
    market derived no invariant at all.
    """
    report, target = _synthesize(STRUCT_TOTAL)
    ids = _invariant_ids(target)
    assert "debt-conservation:totalBorrow.shares" in ids
    # The amount total has no amount ledger, so it is not claimed.
    assert "debt-conservation:totalBorrow.amount" not in ids


def test_a_struct_total_written_without_its_ledger_is_not_claimed():
    report, target = _synthesize(STRUCT_TOTAL_UNPAIRED)
    assert "debt-conservation:totalBorrow.shares" not in _invariant_ids(target)


def test_a_bare_ledger_name_is_read_as_its_field():
    from blackheart.ingest.synthesize import _ledger_field_from_name

    assert _ledger_field_from_name("userBorrowShares") == "shares"
    assert _ledger_field_from_name("borrowShares") == "shares"
    assert _ledger_field_from_name("totalSupply") == ""
    assert _ledger_field_from_name("shares") == ""


# --------------------------------------------------------------------------- #
# Conservation claims are evidence-backed, not name coincidences
# --------------------------------------------------------------------------- #

SHARE_LEDGERS = """
pragma solidity ^0.8.28;

contract Pair {
    mapping(address => uint256) public balanceOf;
    mapping(address => uint256) public userBorrowShares;
    mapping(address => uint256) public userCollateralBalance;
    uint256 public totalSupply;

    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function borrow(uint256 amount) external {
        userBorrowShares[msg.sender] += amount;
    }

    function depositCollateral(uint256 amount) external {
        userCollateralBalance[msg.sender] += amount;
    }
}
"""


def test_a_borrow_ledger_is_not_claimed_to_sum_to_the_token_supply():
    """``userBorrowShares`` matching ``share`` does not make it the LP supply.

    Every borrow raised the borrow shares and left ``totalSupply`` untouched, so
    the claim ``sum(userBorrowShares) == totalSupply`` was false for legitimate
    behaviour and a borrow would have been reported as a conservation violation.
    ``balanceOf``/``totalSupply`` is the ERC20 shape and stays.
    """
    report, target = _synthesize(SHARE_LEDGERS)
    ids = _invariant_ids(target)
    assert "conservation:balanceOf-totalSupply" in ids
    assert "conservation:userBorrowShares-totalSupply" not in ids
    assert "conservation:userCollateralBalance-totalSupply" not in ids
