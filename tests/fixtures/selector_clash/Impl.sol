// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/// @notice The implementation function that the proxy's `burn` shadows: a
/// different signature, the same 4-byte selector 0x42966c68.
contract ClashImpl {
    uint256 public collated;

    function collate_propagate_storage(bytes16 data) external {
        collated = uint256(data);
    }
}
