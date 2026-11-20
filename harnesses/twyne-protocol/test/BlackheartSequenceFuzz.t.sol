// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AaveTestBase, console2} from "./AaveTestBase.t.sol";
import {IAaveV3ATokenWrapper} from "src/interfaces/IAaveV3ATokenWrapper.sol";
import {AaveV3CollateralVault} from "src/twyne/AaveV3CollateralVault.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IAToken} from "aave-v3/interfaces/IAToken.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";
import {IPool as IAaveV3Pool} from "aave-v3/interfaces/IPool.sol";

/// @notice Bounded-sequence fuzz over the real collateral-vault lifecycle on a
/// mainnet fork. Twyne's own suite has no stateful sequence coverage of the
/// rebalance / credit-reservation boundary (the earlier engagement's open
/// hypothesis). Each fuzz run applies an arbitrary ordered sequence of
/// borrower + rebalance actions and checks solvency invariants that must hold
/// for every sequence.
contract BlackheartSequenceFuzzTest is AaveTestBase {
    AaveV3CollateralVault internal cv;

    function setUp() public override {
        super.setUp();
        aave_createCollateralVault(address(aWETHWrapper), 9100);
        cv = alice_aave_vault;
        aave_collateralDeposit(100e18);
    }

    function _op(uint8 kind, uint256 amount) internal {
        if (kind == 0) {
            uint256 m = cv.maxBorrow();
            uint256 a = m == 0 ? 0 : amount % (m + 1);
            vm.prank(alice);
            try cv.borrow(a, alice) {} catch {}
        } else if (kind == 1) {
            uint256 m = cv.maxRepay();
            uint256 a = m == 0 ? 0 : amount % (m + 1);
            vm.prank(alice);
            try cv.repay(a) {} catch {}
        } else if (kind == 2) {
            uint256 a = 5000 + (amount % 4100); // 5000..9099 bps, within valid range
            vm.prank(alice);
            try cv.setTwyneLiqLTV(a) {} catch {}
        } else if (kind == 3) {
            uint256 a = 1e15 + (amount % 20e18);
            deal(WETH, alice, a);
            vm.startPrank(alice);
            IERC20(WETH).approve(address(aWETHWrapper), a);
            uint256 sh = aWETHWrapper.deposit(a, alice);
            aWETHWrapper.approve(address(cv), sh);
            try cv.deposit(sh) {} catch {}
            vm.stopPrank();
        } else if (kind == 4) {
            uint256 bal = cv.balanceOf(address(cv));
            if (bal > 0) {
                uint256 a = amount % (bal + 1);
                vm.prank(alice);
                try cv.withdraw(a, alice) {} catch {}
            }
        } else if (kind == 5) {
            // anyone may rebalance
            vm.prank(eve);
            try cv.rebalance() {} catch {}
        } else {
            vm.prank(alice);
            try cv.skim() {} catch {}
        }
    }

    function _checkInvariants() internal view {
        // 1. Wrapper solvency: wrapper shares held by everyone except the CV
        //    must be backed by the wrapper's own aTokens. (Wrapper shares and
        //    aToken scaled balances are 1:1 by construction: shares =
        //    assets*RAY/rate = scaled aToken balance.)
        uint256 supply = aWETHWrapper.totalSupply();
        uint256 cvShares = aWETHWrapper.balanceOf(address(cv));
        uint256 required = supply >= cvShares ? supply - cvShares : 0;
        uint256 heldScaled = IAToken(IAaveV3ATokenWrapper(address(aWETHWrapper)).aToken())
            .scaledBalanceOf(address(aWETHWrapper));
        assertGe(heldScaled + 1, required, "wrapper underbacked");

        // 2. CV self-consistency: the CV's reported user collateral (wrapper
        //    share units) must not exceed the wrapper-share-equivalent value it
        //    actually controls (wrapper shares + its aTokens converted to
        //    shares). This is the trust boundary the CV must not overstate.
        uint256 cvOwnedShares = aWETHWrapper.balanceOf(address(cv));
        uint256 cvATokens = IAToken(IAaveV3ATokenWrapper(address(aWETHWrapper)).aToken()).balanceOf(address(cv));
        uint256 cvValue = cvOwnedShares + aWETHWrapper.previewDeposit(cvATokens);
        assertLe(cv.balanceOf(address(cv)), cvValue + 2, "CV overstated its collateral");
    }

    function testFuzz_lifecycle_sequence_preserves_solvency(uint8[8] calldata kinds, uint256[8] calldata amounts) public {
        for (uint256 i = 0; i < 8; i++) {
            _op(kinds[i] % 7, amounts[i]);
            _checkInvariants();
        }
    }
}
