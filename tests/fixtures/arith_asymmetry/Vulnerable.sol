// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Reserve {
    // The same class in Solidity: the `if` is the guard.
    function handleRepay(uint256 amount, uint256 interest, uint256 debt) internal pure returns (uint256) {
        uint256 debtAmount = debt >= amount ? amount : debt;
        uint256 interestToKeep = amount - debtAmount;
        uint256 debtToBurn = debtAmount - interest;
        uint256 totalInterest = interestToKeep + interest;
        if (debtToBurn == 0) return totalInterest;
        return debt - debtToBurn;
    }

    function handleLiquidation(uint256 amount, uint256 interest, uint256 debt) internal pure returns (uint256) {
        uint256 debtAmount = debt >= amount ? amount : debt;
        uint256 interestToKeep = amount - debtAmount;
        uint256 debtToBurn;
        if (debtAmount > interest) { debtToBurn = debtAmount - interest; } else { debtToBurn = 0; }
        uint256 totalInterest = interestToKeep + interest;
        if (debtToBurn == 0) return totalInterest;
        return debt - debtToBurn;
    }
}
