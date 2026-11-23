// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Burnable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import {ToriMinting} from "../../contracts/core/ToriMinting.sol";

contract MockUSDC is ERC20 {
    constructor() ERC20("USD Coin", "USDC") {}
    function decimals() public pure override returns (uint8) { return 6; }
    function mint(address to, uint256 a) external { _mint(to, a); }
}

contract MockTrUSD is ERC20, ERC20Burnable {
    constructor() ERC20("trUSD", "trUSD") {}
    function mint(address to, uint256 a) external { _mint(to, a); }
}

/// @notice Price-band PoC against the real ToriMinting, at the live stablesDeltaLimit = 0
///         and a 6-decimal collateral.
contract ToriMintingPriceBand is Test {
    ToriMinting minting;
    MockUSDC usdc;
    MockTrUSD trusd;

    address admin = address(0xA11CE);
    address op = address(0x0B);
    address alice;
    uint256 alicePk = 0xA11CE0;
    address custodian = address(0xC0570D);

    function setUp() public {
        alice = vm.addr(alicePk);
        usdc = new MockUSDC();
        trusd = new MockTrUSD();

        address[] memory tokens = new address[](1);
        tokens[0] = address(usdc);
        ToriMinting.TokenConfig[] memory cfgs = new ToriMinting.TokenConfig[](1);
        cfgs[0] = ToriMinting.TokenConfig({
            tokenType: ToriMinting.TokenType.STABLE,
            isActive: true,
            maxMintPerBlock: 5_000_000e18,
            maxRedeemPerBlock: 500_000e18
        });
        minting = new ToriMinting(address(trusd), tokens, cfgs, 5_000_000e18, 500_000e18, admin);

        vm.startPrank(admin);
        minting.grantRole(minting.MINTER_ROLE(), op);
        minting.grantRole(minting.REDEEMER_ROLE(), op);
        minting.grantRole(minting.WHITELISTER_ROLE(), admin);
        minting.initializeTimelockAdmin(admin);
        minting.addToWhitelist(alice);
        minting.addCustodianAddress(custodian);
        minting.setStablesDeltaLimit(0); // live value
        vm.stopPrank();

        usdc.mint(alice, 10_000_000e6);
        vm.prank(alice);
        usdc.approve(address(minting), type(uint256).max);
        vm.prank(alice);
        trusd.approve(address(minting), type(uint256).max);
    }

    /// @notice Tolerance at stablesDeltaLimit = 0 is floor(trusd/10_000), not zero.
    function test_boundary_scan() public view {
        uint128[3] memory colls = [uint128(1_000_000e6), 5_000_000e6, 100_000e6];
        for (uint256 i; i < colls.length; ++i) {
            uint128 c = colls[i];
            uint128 par = c * 1e12;
            uint128 eMint = _maxExcessMint(c, par);
            uint128 eRedeem = _maxExcessRedeem(c, par);
            console2.log("=== collateral (USDC 6dp):", c);
            console2.log("    par trUSD        :", par);
            console2.log("    MINT  max excess :", eMint);
            console2.log("    REDEEM max excess:", eRedeem, "(USDC units)");
            assertTrue(minting.verifyStablesLimit(c, par + eMint, address(usdc), ToriMinting.OrderType.MINT));
            assertFalse(minting.verifyStablesLimit(c, par + eMint + 1, address(usdc), ToriMinting.OrderType.MINT));
            assertTrue(minting.verifyStablesLimit(c + eRedeem, par, address(usdc), ToriMinting.OrderType.REDEEM));
            assertFalse(minting.verifyStablesLimit(c + eRedeem + 1, par, address(usdc), ToriMinting.OrderType.REDEEM));
        }
    }

    /// @notice A mint that pays NO fee is accepted on-chain; the 10 bps fee is only in the signed order.
    function test_mint_feeFree_accepted() public {
        uint128 c = 1_000_000e6;
        uint128 par = c * 1e12;
        _mint(c, par, 1);
        assertEq(trusd.balanceOf(alice), par);
        console2.log("fee-free mint accepted; trUSD:", trusd.balanceOf(alice));
    }

    /// @notice A mint 1 bp ABOVE par is accepted.
    function test_mint_oneBpAbovePar_accepted() public {
        uint128 c = 1_000_000e6;
        uint128 par = c * 1e12;
        uint128 e = _maxExcessMint(c, par);
        _mint(c, par + e, 2);
        assertEq(trusd.balanceOf(alice), par + e);
        console2.log("excess trUSD minted above par:", e);
    }

    /// @notice A redeem 1 bp above par pays out more collateral than burned.
    function test_redeem_oneBpAbovePar_accepted() public {
        uint128 c = 500_000e6;
        uint128 par = c * 1e12;
        _mint(c, par, 3);

        uint128 e = _maxExcessRedeem(c, par);
        usdc.mint(address(minting), uint256(c) + e + 1);
        uint256 before = usdc.balanceOf(alice);
        _redeem(c + e, par, 4);
        uint256 got = usdc.balanceOf(alice) - before;
        console2.log("collateral in :", uint256(c));
        console2.log("collateral out:", got);
        assertGt(got, uint256(c));
    }

    function _maxExcessMint(uint128 c, uint128 par) internal view returns (uint128) {
        uint128 lo; uint128 hi = par;
        while (lo < hi) {
            uint128 mid = lo + (hi - lo + 1) / 2;
            if (minting.verifyStablesLimit(c, par + mid, address(usdc), ToriMinting.OrderType.MINT)) lo = mid;
            else hi = mid - 1;
        }
        return lo;
    }

    function _maxExcessRedeem(uint128 c, uint128 par) internal view returns (uint128) {
        uint128 lo; uint128 hi = c;
        while (lo < hi) {
            uint128 mid = lo + (hi - lo + 1) / 2;
            if (minting.verifyStablesLimit(c + mid, par, address(usdc), ToriMinting.OrderType.REDEEM)) lo = mid;
            else hi = mid - 1;
        }
        return lo;
    }

    function _route() internal view returns (ToriMinting.Route memory r) {
        r.addresses = new address[](1);
        r.ratios = new uint128[](1);
        r.addresses[0] = custodian;
        r.ratios[0] = 10_000;
    }

    function _mint(uint128 c, uint128 t, uint256 nonce) internal {
        ToriMinting.Order memory o = ToriMinting.Order({
            order_type: ToriMinting.OrderType.MINT, sender: alice, recipient: alice,
            collateral_asset: address(usdc), collateral_amount: c, trusd_amount: t,
            expiry: uint128(block.timestamp + 1 hours), nonce: nonce, order_id: "poc"
        });
        ToriMinting.Signature memory s = _sign(o);
        ToriMinting.Route memory r = _route();
        vm.prank(op);
        minting.mint(o, s, r);
    }

    function _redeem(uint128 c, uint128 t, uint256 nonce) internal {
        ToriMinting.Order memory o = ToriMinting.Order({
            order_type: ToriMinting.OrderType.REDEEM, sender: alice, recipient: alice,
            collateral_asset: address(usdc), collateral_amount: c, trusd_amount: t,
            expiry: uint128(block.timestamp + 1 hours), nonce: nonce, order_id: "poc"
        });
        ToriMinting.Signature memory s = _sign(o);
        vm.prank(op);
        minting.redeem(o, s);
    }

    function _sign(ToriMinting.Order memory o) internal view returns (ToriMinting.Signature memory) {
        bytes32 h = minting.hashOrder(o);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(alicePk, h);
        return ToriMinting.Signature(ToriMinting.SignatureType.EIP712, abi.encodePacked(r, s, v));
    }
}
