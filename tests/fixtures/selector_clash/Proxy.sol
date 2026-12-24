// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/// @notice A proxy whose own `burn` shares its selector with the implementation's
/// `collate_propagate_storage`. Both hash to 0x42966c68.
contract ClashProxy {
    address public implementation;
    address public admin;

    function burn(uint256 amount) external {
        require(msg.sender == admin, "not admin");
        amount;
    }

    fallback() external payable {
        address impl = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
