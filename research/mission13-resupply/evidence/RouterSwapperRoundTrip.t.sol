// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import { Test } from "forge-std/Test.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { Protocol } from "src/Constants.sol";
import { RouterSwapper } from "src/protocol/swappers/RouterSwapper.sol";

// Decisive check: is encode()->decode() lossless for arbitrary payloads on main?
contract RouterSwapperRoundTrip is Test {
    RouterSwapper internal swapper;

    function setUp() public {
        vm.mockCall(Protocol.STABLECOIN, abi.encodeWithSelector(IERC20.approve.selector), abi.encode(true));
        swapper = new RouterSwapper(Protocol.CORE, address(0xBEEF), "Test swapper");
    }

    function _payload(uint256 length, uint8 seed) internal pure returns (bytes memory p) {
        p = new bytes(length);
        for (uint256 i; i < length; i++) p[i] = bytes1(uint8(i * 17 + seed));
    }

    function test_RoundTripAllLengths() public {
        for (uint256 len = 1; len <= 400; len++) {
            bytes memory p = _payload(len, uint8(len));
            address[] memory path = swapper.encode(p, address(1), address(2));
            bytes memory back = swapper.decode(path);
            if (keccak256(back) != keccak256(p)) {
                emit log_named_uint("FAIL length", len);
                emit log_named_bytes("expected", p);
                emit log_named_bytes("actual  ", back);
                revert("round-trip lossy");
            }
        }
    }

    function testFuzz_RoundTrip(uint16 length, uint8 seed) public view {
        length = uint16(bound(length, 1, 2048));
        bytes memory p = _payload(length, seed);
        address[] memory path = swapper.encode(p, address(1), address(2));
        assertEq(swapper.decode(path), p, "lossy round-trip");
    }
}
