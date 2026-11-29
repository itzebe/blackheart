"""An oracle lead names the contract that consumes its price, or says it cannot.

This is the Resupply-A class: a manipulable oracle is only a finding when a
protocol contract reads it. The resolver links the two across contracts and
keeps ``UNRESOLVED`` honest when the consumer is not in the tree.
"""

from __future__ import annotations

from blackheart.ingest.solidity import scan_source
from blackheart.manipulation import match_contracts

ORACLE_ONLY = """
contract Oracle {
    function getPrices(address vault) external view returns (uint256) {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        return uint256(r0);
    }
}
"""

WITH_CONSUMER = """
contract Oracle {
    function getPrices(address vault) external view returns (uint256) {
        (uint112 r0, uint112 r1,) = pair.getReserves();
        return uint256(r0);
    }
}

contract Pair {
    Oracle public oracle;

    function borrow(address vault) external {
        uint256 p = oracle.getPrices(vault);
        require(p > 0, "price");
    }
}
"""


def _oracle_lead(source: str):
    contracts = scan_source(source, "Oracle.sol")
    reports = match_contracts(contracts)
    oracle = next(r for r in reports if r.target == "Oracle")
    return next(c for c in oracle.candidates if c.primitive.id == "oracle-manipulation")


def test_a_consumer_in_the_tree_is_resolved():
    lead = _oracle_lead(WITH_CONSUMER)
    assert lead.consumer_status == "RESOLVED"
    assert any("Pair.borrow" in consumer for consumer in lead.consumer)


def test_an_oracle_alone_is_unresolved_not_clean():
    lead = _oracle_lead(ORACLE_ONLY)
    assert lead.consumer_status == "UNRESOLVED"
    assert lead.consumer == ()
