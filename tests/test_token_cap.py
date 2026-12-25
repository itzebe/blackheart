"""The infinite-mint class becomes executable: a capped supply must not be minted past.

The taxonomy listed "Token mint without cap / infinite mint" as a lead only. The
synthesiser now derives ``cap:<supply>-<cap>`` from the shape -- one supply scalar
(``totalSupply``/``totalShares``/``supply``) and one cap scalar
(``cap``/``maxSupply``/...) the deployment seeded above zero -- and the certifier
searches it, so a mint that ignores its cap is a reproducing witness and a capped
mint is clean. Precision is pinned: an unseeded cap and a ``feeCap`` are not claims.
"""

from __future__ import annotations

from blackheart.assurance.certify import CertifyConfig, certify
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

SRC = """
pragma solidity ^0.8.0;
contract CappedToken {
    uint256 public totalSupply;
    uint256 public maxSupply = 10;
    mapping(address => uint256) public balanceOf;
    function mint() external { totalSupply += 100; balanceOf[msg.sender] += 100; }
}
contract SafeCappedToken {
    uint256 public totalSupply;
    uint256 public maxSupply = 10;
    mapping(address => uint256) public balanceOf;
    function mint() external {
        require(totalSupply + 100 <= maxSupply, "cap");
        totalSupply += 100;
        balanceOf[msg.sender] += 100;
    }
}
contract FeeCapped {
    uint256 public totalSupply;
    uint256 public feeCap = 10;
    mapping(address => uint256) public balanceOf;
    function mint() external { totalSupply += 100; balanceOf[msg.sender] += 100; }
}
contract UnseededCap {
    uint256 public totalSupply;
    uint256 public cap;
    mapping(address => uint256) public balanceOf;
    function mint(uint256 cap_) external { cap = cap_; totalSupply += 100; balanceOf[msg.sender] += 100; }
}
"""

CAP = "cap:totalSupply-maxSupply"


def _target(name: str):
    contract = next(c for c in scan_source(SRC, "Capped.sol") if c.name == name)
    target, _report = synthesize(contract)
    return target


def test_the_cap_invariant_is_derived():
    ids = [inv.inv_id for inv in _target("CappedToken").invariants()]
    assert CAP in ids
    cap = next(inv for inv in _target("CappedToken").invariants() if inv.inv_id == CAP)
    assert cap.severity_if_broken == "critical"


def test_the_unbounded_mint_breaks_the_cap():
    cert = certify(_target("CappedToken"), CertifyConfig(max_depth=2))
    assert CAP in [v["invariant_id"] for v in cert.violations]


def test_the_capped_mint_holds():
    cert = certify(_target("SafeCappedToken"), CertifyConfig(max_depth=2))
    assert CAP not in [v["invariant_id"] for v in cert.violations]


def test_a_fee_cap_is_not_a_supply_cap():
    ids = [inv.inv_id for inv in _target("FeeCapped").invariants()]
    assert not any(i.startswith("cap:") for i in ids)


def test_an_unseeded_cap_is_not_a_claim():
    ids = [inv.inv_id for inv in _target("UnseededCap").invariants()]
    assert not any(i.startswith("cap:") for i in ids)
