// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IOracle {
  function root() external view returns (bytes32);
}

contract BlobVault {
  IOracle public oracle;
  uint256 public total;

  function sync() external {
    bytes32 r = oracle.root();
    if (r == bytes32(0)) {
      total += 1;
    }
  }
}
