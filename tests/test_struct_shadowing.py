"""A contract's own struct is not made ambiguous by a same-named legacy copy.

`_struct_index` built the bare-name table from the contract first and then
*popped* any name a second contract declared differently -- including the
contract's own. On a tree that keeps a v1 and a v2 beside each other
(`src/legacy/EthosVouch.sol`, `src/EthosVouchV2.sol`) the v2 contract's
``vouches[id] = Vouch({...})`` became "ambiguous" and the operation that opens
every position was unmodelled. The contract's own scope wins; the qualified
``Contract.Struct`` spelling still resolves the other one.
"""

from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize

LEGACY = """
pragma solidity 0.8.26;
contract EthosVouchLegacy {
    struct Vouch { address author; uint256 balance; }
    mapping(uint256 => Vouch) public vouches;
    function make(uint256 id, uint256 amount) external { vouches[id] = Vouch({author: msg.sender, balance: amount}); }
}
"""

CURRENT = """
pragma solidity 0.8.26;
contract EthosVouchCurrent {
    struct Vouch { address author; bool archived; bool unhealthy; bytes32 targetHash; uint256 balance; }
    mapping(uint256 => Vouch) public vouches;
    uint256 public count;
    function make(address author, bytes32 h, uint256 amount) external {
        uint256 id = ++count;
        vouches[id] = Vouch({author: author, archived: false, unhealthy: false, targetHash: h, balance: amount});
    }
}
"""


def _tree():
    surfaces = {}
    for source in (LEGACY, CURRENT):
        surfaces.update({c.name: c for c in scan_source(source, "T.sol")})
    return surfaces


def test_the_contracts_own_struct_literal_is_modelled():
    surfaces = _tree()
    target, report = synthesize(surfaces["EthosVouchCurrent"], registry=surfaces)
    assert "make" in report.modelled_ops, report.unmodelled_ops
    state = target.reset()
    assert isinstance(state["vouches"], dict)


def test_the_legacy_copy_still_models_its_own_literal():
    surfaces = _tree()
    target, report = synthesize(surfaces["EthosVouchLegacy"], registry=surfaces)
    assert "make" in report.modelled_ops, report.unmodelled_ops
