"""A call on a cast of a call result keeps the type that says whose code runs.

``IRewardPool(IDistributor(d).rewardPool()).onlyExistedRewardPool(i)`` names the
type only in the cast: the argument is a call, so the value has no declared type
of its own. Stripping the cast left the executor holding ``d.rewardPool()`` as a
receiver, which resolves to nothing, so every function beginning with such a call
aborted as ``UNMODELLED`` -- the whole reward flow of a staking protocol. The
same rule applies to a local alias initialised from the cast.
"""

from blackheart.ingest.protocol import build_protocol
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import _unwrap_receiver, synthesize

SOURCE = """
pragma solidity ^0.8.20;

interface IRewardPool {
    function onlyExistedRewardPool(uint256 index_) external;
}

interface IDistributor {
    function rewardPool() external view returns (address);
    function distributeRewards(uint256 index_) external;
}

contract Distributor is IDistributor {
    address public pool;
    function rewardPool() external view returns (address) { return pool; }
    function distributeRewards(uint256) external {}
}

contract RewardPool is IRewardPool {
    function onlyExistedRewardPool(uint256) external {}
}

contract Staking {
    IDistributor public distributor;
    uint256 public staked;

    function setDistributor(address value_) external { distributor = IDistributor(value_); }

    function stake(uint256 index_, uint256 amount_) external {
        IRewardPool rewardPool_ = IRewardPool(IDistributor(distributor).rewardPool());
        rewardPool_.onlyExistedRewardPool(index_);
        IDistributor(distributor).distributeRewards(index_);
        staked += amount_;
    }
}
"""


def _surface():
    contracts = scan_source(SOURCE, "fixture.sol")
    return {contract.name: contract for contract in contracts}


def test_a_cast_of_a_call_result_keeps_its_type():
    assert (_unwrap_receiver("IRewardPool(IDistributor(d).rewardPool())")
            == "IRewardPool(IDistributor(d).rewardPool())")


def test_a_cast_of_a_name_is_still_identity():
    assert _unwrap_receiver("IERC20(token)") == "token"
    assert _unwrap_receiver("payable(msg.sender)") == "msg.sender"
    assert _unwrap_receiver("payable(address(this))") == "this"


def test_an_alias_of_a_call_result_keeps_the_cast():
    target, _ = synthesize(_surface()["Staking"], registry=_surface())
    model = target.op_model("stake")
    receivers = [call.receiver for call in model.calls]
    assert "IRewardPool(IDistributor(distributor).rewardPool())" in receivers


def test_the_typed_receiver_resolves_to_the_one_implementer():
    surfaces = _surface()
    target, report = build_protocol(surfaces, infer_links=True, roots=("Staking",))
    assert "RewardPool" in target.targets
    assert any(link.caller == "Staking" and link.callee == "RewardPool"
               for link in target.links), report.unmodelled
