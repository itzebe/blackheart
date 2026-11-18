// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import { PairTestBase } from "./PairTestBase.t.sol";
import { MockOracle } from "test/mocks/MockOracle.sol";
import { IERC4626 } from "@openzeppelin/contracts/interfaces/IERC4626.sol";
import { console } from "lib/forge-std/src/console.sol";

contract RemediationLiqTest is PairTestBase {
    MockOracle mockOracle; uint256 constant BPS=10_000;
    function setUp() public override {
        super.setUp();
        mockOracle=new MockOracle("Mock Oracle",1e18);
        vm.prank(address(core)); pair.setOracle(address(mockOracle));
        collateral.approve(address(pair),type(uint256).max);
        underlying.approve(address(pair),type(uint256).max);
        stablecoin.approve(address(liquidationHandler),type(uint256).max);
        stablecoin.approve(address(insurancePool),type(uint256).max);
        deal(address(stablecoin),address(this),1_000_000e18);
        insurancePool.deposit(1_000_000e18,address(this));
        vm.prank(pair.owner()); pair.setBorrowLimit(5_000_000e18);
    }
    function _illiquid() internal {
        deal(address(collateral),user1,collateral.totalSupply()*10_000);
        IERC4626 c=IERC4626(address(collateral));
        uint256 r=c.maxRedeem(user1);
        vm.startPrank(user1); c.redeem(r,user1,user1); vm.stopPrank();
    }
    function _ratio(uint256 b,uint256 bps) internal {
        borrow(pair,b,calculateMinUnderlyingNeededForBorrow(b));
        uint256 d=pair.toBorrowAmount(pair.userBorrowShares(address(this)),true,true);
        uint256 uc=pair.userCollateralBalance(address(this));
        uint256 er=uc*BPS*EXCHANGE_PRECISION/(d*bps);
        mockOracle.setPrice(1e36/er); skip(1); pair.updateExchangeRate();
    }
    function _paid() internal returns(uint256 a){
        uint256 b=collateral.balanceOf(address(this));
        liquidationHandler.liquidate(address(pair),address(this));
        a=IERC4626(address(collateral)).convertToAssets(collateral.balanceOf(address(this))-b);
    }
    function test_Remediated_BadDebtPaysZero() public {
        _ratio(5_000e18,9_000); _illiquid();
        uint256 paid=_paid();
        console.log("remediated bad-debt incentive (assets)",paid);
        assertLt(paid,1e15,"bad-debt liquidation now pays (near) zero incentive");
    }
    function test_Remediated_HealthyStillPays() public {
        _ratio(5_000e18,10_500); _illiquid();
        uint256 paid=_paid();
        console.log("remediated healthy incentive (assets)",paid);
        assertGt(paid,20e18,"healthy liquidation still pays a substantial fee-based incentive");
    }
}
