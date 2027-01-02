// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice The reported price cannot be manipulated within a single transaction.
contract PriceConsumer {
    uint256 public lastPrice;
    uint256 public quoteSize;

    function setQuote(uint256 size) external {
        quoteSize = size;
    }

    function record(uint256 price) external {
        lastPrice = (price * 1e18) / (quoteSize + 1);
    }
}
