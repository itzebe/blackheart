// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import {ObolValidatorManager} from "src/ovm/ObolValidatorManager.sol";
import {ObolValidatorManagerFactory} from "src/ovm/ObolValidatorManagerFactory.sol";
import {DepositContractMock} from "./mocks/DepositContractMock.sol";
import {IENSReverseRegistrar} from "../../interfaces/IENSReverseRegistrar.sol";

/// Constant-fee mock: real EIP-7002/7251 fee is constant within a block.
contract ConstantFeeMock {
  uint256 public fee;
  function setFee(uint256 f) external { fee = f; }
  fallback(bytes calldata) external payable returns (bytes memory) {
    if (msg.data.length == 0) return abi.encodePacked(bytes32(fee));
    if (msg.value < fee) revert("insufficient fee");
    return new bytes(0);
  }
}

contract OVMFeeFuzzTest is Test {
  ConstantFeeMock withMock;
  ObolValidatorManager ovm;
  address refundRecipient = makeAddr("refund");

  function setUp() public {
    address ens = 0x084b1c3C81545d370f3634392De611CaaBFf8148;
    vm.mockCall(ens, abi.encodeWithSelector(IENSReverseRegistrar.setName.selector), bytes.concat(bytes32(0)));
    vm.mockCall(ens, abi.encodeWithSelector(IENSReverseRegistrar.claim.selector), bytes.concat(bytes32(0)));
    withMock = new ConstantFeeMock();
    ObolValidatorManagerFactory f = new ObolValidatorManagerFactory(
      address(new ConstantFeeMock()), address(withMock), address(new DepositContractMock()), "x.eth", ens, address(this)
    );
    ovm = f.createObolValidatorManager(address(this), makeAddr("b"), makeAddr("r"), 16 ether / 1 gwei);
  }

  function testFuzz_withdraw_leavesBalanceUnchangedAndRefunds(uint96 msgValueIn, uint8 nIn, uint96 feeIn) public {
    uint8 n = uint8(bound(nIn, 1, 20));
    uint256 fee = bound(uint256(feeIn), 0, 1 ether);
    withMock.setFee(fee);
    // ensure msg.value >= maxFee*n; choose maxFee = fee (so the check is msg.value >= fee*n)
    uint256 minValue = fee * n;
    uint256 msgValue = bound(uint256(msgValueIn), minValue, minValue + 100 ether);

    bytes[] memory pks = new bytes[](n);
    uint64[] memory amts = new uint64[](n);
    for (uint256 i; i < n; i++) { pks[i] = new bytes(48); amts[i] = 1; }

    uint256 ovmBefore = address(ovm).balance;
    uint256 refundBefore = refundRecipient.balance;

    vm.deal(address(this), msgValue);
    ovm.withdraw{value: msgValue}(pks, amts, fee, refundRecipient);

    assertEq(address(ovm).balance, ovmBefore, "OVM balance changed");
    assertEq(refundRecipient.balance - refundBefore, msgValue - fee * n, "wrong refund");
  }
}
