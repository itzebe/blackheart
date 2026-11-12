// SPDX-License-Identifier: MIT

pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {EulerCollateralVault} from "src/twyne/EulerCollateralVault.sol";
import {IEVault} from "euler-vault-kit/EVault/IEVault.sol";
import {IEVC} from "ethereum-vault-connector/interfaces/IEthereumVaultConnector.sol";
import {IERC20} from "openzeppelin-contracts/token/ERC20/IERC20.sol";

/// @notice Two-borrower adversarial handler with independently controlled actors.
/// @dev Per-actor accounting ghosts are the detector: if borrower A ever ends up
///   holding more eWETH/USDC than its own actions justify, a cross-borrower theft
///   has occurred. Every action is a real call from the owning EOA; reverts are
///   skipped and counted, never swallowed silently.
contract BlackheartTwoBorrowerHandler is Test {
    EulerCollateralVault public aliceVault;
    EulerCollateralVault public carolVault;
    IEVault public ivault;
    IEVC public evc;

    address public alice;
    address public carol;
    address public clp; // bob
    address public eve; // permissionless rebalancer

    address public eulerWETH;
    address public usdc;

    // ---- per-actor accounting ghosts (eWETH collateral) ----
    mapping(address => uint256) public gDeposit;
    mapping(address => uint256) public gWithdraw;
    mapping(address => uint256) public gBorrow;
    mapping(address => uint256) public gRepay;
    mapping(address => uint256) public initialWeth;
    mapping(address => uint256) public initialUsdc;
    uint256 public gClpDeposit;
    uint256 public gClpWithdraw;

    uint256 public reverted;

    constructor(
        EulerCollateralVault _aliceVault,
        EulerCollateralVault _carolVault,
        IEVault _ivault,
        IEVC _evc,
        address _alice,
        address _carol,
        address _clp,
        address _eve,
        address _eulerWETH,
        address _usdc
    ) {
        aliceVault = _aliceVault;
        carolVault = _carolVault;
        ivault = _ivault;
        evc = _evc;
        alice = _alice;
        carol = _carol;
        clp = _clp;
        eve = _eve;
        eulerWETH = _eulerWETH;
        usdc = _usdc;

        address[3] memory who = [_alice, _carol, _clp];
        for (uint256 i; i < who.length; i++) {
            initialWeth[who[i]] = IERC20(_eulerWETH).balanceOf(who[i]);
            initialUsdc[who[i]] = IERC20(_usdc).balanceOf(who[i]);
        }
    }

    // ------------------------------------------------------------------
    // internal plumbing
    // ------------------------------------------------------------------

    function _deposit(EulerCollateralVault v, address who, uint256 amt) internal {
        vm.startPrank(who);
        IERC20(eulerWETH).approve(address(v), type(uint256).max);
        try v.deposit(amt) {
            gDeposit[who] += amt;
        } catch {
            reverted++;
        }
        vm.stopPrank();
    }

    function _borrow(EulerCollateralVault v, address who, uint256 amt) internal {
        vm.prank(who);
        try v.borrow(amt, who) {
            gBorrow[who] += amt;
        } catch {
            reverted++;
        }
    }

    function _repay(EulerCollateralVault v, address who, uint256 amt) internal {
        vm.startPrank(who);
        IERC20(usdc).approve(address(v), type(uint256).max);
        try v.repay(amt) {
            gRepay[who] += amt;
        } catch {
            reverted++;
        }
        vm.stopPrank();
    }

    function _withdraw(EulerCollateralVault v, address who, uint256 amt) internal {
        vm.prank(who);
        try v.withdraw(amt, who) {
            gWithdraw[who] += amt;
        } catch {
            reverted++;
        }
    }

    // ------------------------------------------------------------------
    // alice actions
    // ------------------------------------------------------------------

    function aliceDeposit(uint256 amt) external {
        uint256 bal = IERC20(eulerWETH).balanceOf(alice);
        if (bal < 1e12) { reverted++; return; }
        amt = bound(amt, 1e12, bal);
        _deposit(aliceVault, alice, amt);
    }

    function aliceBorrow(uint256 amt) external {
        amt = bound(amt, 1, 5000 * 1e6);
        _borrow(aliceVault, alice, amt);
    }

    function aliceRepay(uint256 amt) external {
        uint256 bal = IERC20(usdc).balanceOf(alice);
        if (bal == 0) { reverted++; return; }
        amt = bound(amt, 1, bal);
        _repay(aliceVault, alice, amt);
    }

    function aliceWithdraw(uint256 amt) external {
        uint256 c = _c(aliceVault);
        if (c == 0) {
            reverted++;
            return;
        }
        amt = bound(amt, 1, c);
        _withdraw(aliceVault, alice, amt);
    }

    function aliceRebalance() external {
        vm.prank(eve);
        try aliceVault.rebalance() {} catch {
            reverted++;
        }
    }

    // ------------------------------------------------------------------
    // carol actions
    // ------------------------------------------------------------------

    function carolDeposit(uint256 amt) external {
        uint256 bal = IERC20(eulerWETH).balanceOf(carol);
        if (bal < 1e12) { reverted++; return; }
        amt = bound(amt, 1e12, bal);
        _deposit(carolVault, carol, amt);
    }

    function carolBorrow(uint256 amt) external {
        amt = bound(amt, 1, 5000 * 1e6);
        _borrow(carolVault, carol, amt);
    }

    function carolRepay(uint256 amt) external {
        uint256 bal = IERC20(usdc).balanceOf(carol);
        if (bal == 0) { reverted++; return; }
        amt = bound(amt, 1, bal);
        _repay(carolVault, carol, amt);
    }

    function carolWithdraw(uint256 amt) external {
        uint256 c = _c(carolVault);
        if (c == 0) {
            reverted++;
            return;
        }
        amt = bound(amt, 1, c);
        _withdraw(carolVault, carol, amt);
    }

    function carolRebalance() external {
        vm.prank(eve);
        try carolVault.rebalance() {} catch {
            reverted++;
        }
    }

    // ------------------------------------------------------------------
    // CLP actions on the shared intermediate vault
    // ------------------------------------------------------------------

    function clpDeposit(uint256 amt) external {
        uint256 bal = IERC20(eulerWETH).balanceOf(clp);
        if (bal < 1e12) { reverted++; return; }
        amt = bound(amt, 1e12, bal);
        vm.startPrank(clp);
        IERC20(eulerWETH).approve(address(ivault), type(uint256).max);
        try ivault.deposit(amt, clp) {
            gClpDeposit += amt;
        } catch {
            reverted++;
        }
        vm.stopPrank();
    }

    function clpWithdraw(uint256 shares) external {
        uint256 bal = ivault.balanceOf(clp);
        if (bal == 0) {
            reverted++;
            return;
        }
        shares = bound(shares, 1, bal);
        uint256 before = IERC20(eulerWETH).balanceOf(clp);
        vm.prank(clp);
        try ivault.withdraw(shares, clp, clp) {
            gClpWithdraw += IERC20(eulerWETH).balanceOf(clp) - before;
        } catch {
            reverted++;
        }
    }

    // ------------------------------------------------------------------
    // views
    // ------------------------------------------------------------------

    function _c(EulerCollateralVault v) internal view returns (uint256) {
        uint256 ta = v.totalAssetsDepositedOrReserved();
        uint256 mr = v.maxRelease();
        return ta > mr ? ta - mr : 0;
    }

    function cAlice() external view returns (uint256) {
        return _c(aliceVault);
    }

    function cCarol() external view returns (uint256) {
        return _c(carolVault);
    }

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }
}
