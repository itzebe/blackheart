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
