// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.28;

import "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ToriMinting} from "../../contracts/core/ToriMinting.sol";

contract Tok is ERC20 {
    uint8 private immutable _d;
    constructor(uint8 d) ERC20("T", "T") { _d = d; }
    function decimals() public view override returns (uint8) { return _d; }
    function mint(address to, uint256 a) external { _mint(to, a); }
}

contract Tr is ERC20 {
    constructor() ERC20("trUSD", "trUSD") {}
    function mint(address to, uint256 a) external { _mint(to, a); }
}

/// @notice Exhaustive-ish grid over the price band across 6, 8 and 18 decimals.
///         Proves the tolerance is exactly one basis point and nothing more, and that
///         the user-favourable direction is uncapped (by design).
contract PriceBandGrid is Test {
    ToriMinting m;
    Tok usdc; Tok wbtc; Tok dai; Tr trusd;
    address admin = address(0xA11CE);

    function setUp() public {
        usdc = new Tok(6); wbtc = new Tok(8); dai = new Tok(18);
        trusd = new Tr();
        address[] memory t = new address[](3);
        t[0]=address(usdc); t[1]=address(wbtc); t[2]=address(dai);
        ToriMinting.TokenConfig[] memory c = new ToriMinting.TokenConfig[](3);
        for (uint256 i; i<3; ++i) c[i]=ToriMinting.TokenConfig(ToriMinting.TokenType.STABLE,true,5_000_000e18,500_000e18);
        m = new ToriMinting(address(trusd), t, c, 5_000_000e18, 500_000e18, admin);
        vm.startPrank(admin); m.initializeTimelockAdmin(admin); m.setStablesDeltaLimit(0); vm.stopPrank();
    }

    function _scan(Tok tok, uint128 par) internal view returns (uint128 eMint, uint128 eRedeem) {
        uint128 scale = uint128(10 ** (18 - tok.decimals()));
        uint128 coll = par / scale;            // par in token units
        eMint = _maxMint(coll, par, address(tok));
        eRedeem = _maxRedeem(coll, par, address(tok));
    }

    function _maxMint(uint128 c, uint128 par, address tok) internal view returns (uint128) {
        uint128 lo; uint128 hi = par;
        while (lo < hi) { uint128 mid = lo + (hi-lo+1)/2;
            if (m.verifyStablesLimit(c, par+mid, tok, ToriMinting.OrderType.MINT)) lo = mid; else hi = mid-1; }
        return lo;
    }
    function _maxRedeem(uint128 c, uint128 par, address tok) internal view returns (uint128) {
        uint128 lo; uint128 hi = c;
        while (lo < hi) { uint128 mid = lo + (hi-lo+1)/2;
            if (m.verifyStablesLimit(c+mid, par, tok, ToriMinting.OrderType.REDEEM)) lo = mid; else hi = mid-1; }
        return lo;
    }

    function test_grid_all_decimals() public view {
        uint128[5] memory pars = [uint128(1e18), 1e21, 1e24, 1e21+7, 5e24];
        _check(usdc, pars);
        _check(wbtc, pars);
        _check(dai, pars);
    }

    function _check(Tok tok, uint128[5] memory pars) internal view {
        uint128 scale = uint128(10 ** (18 - tok.decimals()));
        for (uint256 i; i<pars.length; ++i) {
            uint128 par = pars[i];
            uint128 coll = par / scale;
            (uint128 eM, uint128 eR) = _scan(tok, par);

            // ground truth: the maximum is where the predicate flips
            assertTrue(m.verifyStablesLimit(coll, par + eM, address(tok), ToriMinting.OrderType.MINT));
            assertFalse(m.verifyStablesLimit(coll, par + eM + 1, address(tok), ToriMinting.OrderType.MINT));
            assertTrue(m.verifyStablesLimit(coll + eR, par, address(tok), ToriMinting.OrderType.REDEEM));
            assertFalse(m.verifyStablesLimit(coll + eR + 1, par, address(tok), ToriMinting.OrderType.REDEEM));

            // and the tolerance is one basis point, within a 0.02% window
            assertLe(eM, par / 9_998, "mint excess above ~1bp");
            assertGe(eM, par / 10_001, "mint excess below ~1bp");
            assertLe(eR, coll / 9_998, "redeem excess above ~1bp");
            assertGe(eR, coll / 10_001, "redeem excess below ~1bp");

            console2.log("decimals", tok.decimals());
            console2.log("  par", par);
            console2.log("  eMint", eM);
            console2.log("  eRedeem", eR);
        }
    }

    /// @notice The user-favourable direction is uncapped: minting LESS trUSD than the
    ///         collateral (and redeeming LESS collateral than the trUSD) always passes.
    function test_favourableDirection_uncapped() public view {
        assertTrue(m.verifyStablesLimit(1e6, 1, address(usdc), ToriMinting.OrderType.MINT));
        assertTrue(m.verifyStablesLimit(1, 1e18, address(usdc), ToriMinting.OrderType.REDEEM));
    }
}
