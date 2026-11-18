// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import { Setup } from "test/integration/Setup.sol";
import { RedemptionOperator } from "src/dao/operators/RedemptionOperator.sol";
import { IResupplyPair } from "src/interfaces/IResupplyPair.sol";
import { IResupplyRegistry } from "src/interfaces/IResupplyRegistry.sol";
import { IRedemptionOperatorKeeper } from "src/interfaces/IRedemptionOperatorKeeper.sol";
import { IERC4626 } from "src/interfaces/IERC4626.sol";
import { ICurveExchange } from "src/interfaces/curve/ICurveExchange.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { IERC3156FlashLender } from "@openzeppelin/contracts/interfaces/IERC3156FlashLender.sol";
import { SafeERC20 } from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import { Upgrades } from "@openzeppelin/foundry-upgrades/Upgrades.sol";
import { Options } from "@openzeppelin/foundry-upgrades/Options.sol";
import { Protocol, Mainnet } from "src/Constants.sol";

contract GaugeVault { address public immutable pairAddr; constructor(address p){pairAddr=p;} function maxRedeem(address a) external view returns(uint256){ return a==pairAddr ? 0 : 1e30; } }
contract PairMock2 {
    address public immutable underlying; address public immutable collateral; uint256 private immutable _pid;
    constructor(address u,address c,uint256 p){underlying=u;collateral=c;_pid=p;}
    function minimumRedemption() external pure returns(uint256){return 100e18;}
    function convexPid() external view returns(uint256){return _pid;}
    function totalCollateral() external pure returns(uint256){return 1e30;}
}
contract HandlerMock2 {
    using SafeERC20 for IERC20; IERC20 public immutable reusd; IERC20 public immutable underlying;
    constructor(address r,address u){reusd=IERC20(r);underlying=IERC20(u);}
    function previewRedeem(address,uint256 a) external pure returns(uint256,uint256,uint256){return(a*110/100,a,1e16);}
    function redeemFromPair(address,uint256 a,uint256,address recv,bool) external returns(uint256){reusd.safeTransferFrom(msg.sender,address(this),a);underlying.safeTransfer(recv,a*110/100);return a*110/100;}
}
contract RemediationStakedKeeperTest is Setup {
    using SafeERC20 for IERC20;
    uint256 internal constant FORK_BLOCK=25_726_592;
    address internal constant BOOSTER=0xF403C135812408BFbE8713b5A23a04b3D48AAE31;
    RedemptionOperator internal op; IRedemptionOperatorKeeper internal keeper;
    function setUp() public override {
        super.setUp(); vm.createSelectFork(vm.envString("MAINNET_URL"),FORK_BLOCK);
        address[] memory ap=new address[](1); ap[0]=address(0xB0B);
        Options memory o; o.unsafeSkipAllChecks=true;
        address proxy=Upgrades.deployUUPSProxy("RedemptionOperator.sol:RedemptionOperator",abi.encodeCall(RedemptionOperator.initialize,(Protocol.DEPLOYER,ap)),o);
        op=RedemptionOperator(proxy); keeper=IRedemptionOperatorKeeper(proxy);
        vm.prank(address(core)); registry.setAddress("REDEMPTION_OPERATOR",proxy);
    }
    function _fund(uint256 a) internal {
        vm.mockCall(op.crvUsdFlashLender(),abi.encodeCall(IERC3156FlashLender.maxFlashLoan,(op.crvUsd())),abi.encode(type(uint256).max));
        vm.mockCall(op.crvUsdFlashLender(),abi.encodeCall(IERC3156FlashLender.flashFee,(op.crvUsd(),a)),abi.encode(0));
        vm.mockCall(op.sCrvUsd(),abi.encodeCall(IERC4626.previewDeposit,(a)),abi.encode(a));
        vm.mockCall(op.reusdScrvPool(),abi.encodeCall(ICurveExchange.get_dy,(op.scrvIndex(),op.reusdIndexScrv(),a)),abi.encode(a));
        vm.mockCall(op.crvUsdFrxUsdPool(),abi.encodeCall(ICurveExchange.get_dy,(op.crvUsdIndexFrxPool(),op.frxUsdIndexFrxPool(),a)),abi.encode(0));
        deal(op.usdc(),op.morpho(),0);
    }
    function test_Remediated_StakedPairNowSelected() public {
        address pair=address(new PairMock2(Mainnet.CRVUSD_ERC20, address(0xDEAD), 438));
        GaugeVault vault=new GaugeVault(pair); // collateral = vault
        // patch pair.collateral via new pair with vault
        pair=address(new PairMock2(Mainnet.CRVUSD_ERC20, address(vault), 438));
        // poolInfo(438) -> gauge = vault address (collateral maxRedeem(gauge)>0)
        vm.mockCall(BOOSTER, abi.encodeWithSignature("poolInfo(uint256)"), abi.encode(address(0), address(0), address(vault), address(vault), address(0), bool(false)));
        HandlerMock2 h=new HandlerMock2(address(stablecoin),Mainnet.CRVUSD_ERC20);
        address[] memory only=new address[](1); only[0]=pair;
        vm.mockCall(address(registry),abi.encodeWithSelector(IResupplyRegistry.redemptionHandler.selector),abi.encode(address(h)));
        vm.mockCall(address(registry),abi.encodeWithSelector(IResupplyRegistry.getAllPairAddresses.selector),abi.encode(only));
        _fund(10_000e18);
        (address bestPair,uint256 profit,,,,)=keeper.isProfitable(10_000e18);
        assertTrue(bestPair!=address(0),"remediated: staked pair is now selected");
        assertGt(profit,0,"remediated: staked pair now quoted profitable");
    }
}
