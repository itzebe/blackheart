// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SignedPayout {
    address public signer;
    uint256 public potted;

    /// @notice Funds move only through an authorised signature.
    function payout(uint256 amount, bytes calldata sig) external {
        require(_verify(sig, msg.sender, amount), "sig");
        payable(msg.sender).transfer(amount);
    }

    function _verify(bytes memory sig, address to, uint256 amount)
        internal view returns (bool)
    {
        bytes32 digest = keccak256(abi.encode(to, amount));
        (uint8 v, bytes32 r, bytes32 s) = abi.decode(sig, (uint8, bytes32, bytes32));
        return ecrecover(digest, v, r, s) == signer;
    }
}
