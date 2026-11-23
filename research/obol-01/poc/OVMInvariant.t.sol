// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import {ObolValidatorManager} from "src/ovm/ObolValidatorManager.sol";
import {ObolValidatorManagerFactory} from "src/ovm/ObolValidatorManagerFactory.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {SystemContractMock} from "./mocks/SystemContractMock.sol";
import {DepositContractMock} from "./mocks/DepositContractMock.sol";
import {IENSReverseRegistrar} from "../../interfaces/IENSReverseRegistrar.sol";

contract OVMHandler is Test {
  using SafeTransferLib for address;

  ObolValidatorManager public ovm;
  address public beneficiary;
  address public reward;

  constructor(ObolValidatorManagerFactory f, address _b, address _r) {
    beneficiary = _b;
    reward = _r;
    ovm = f.createObolValidatorManager(address(this), _b, _r, 16 ether / 1 gwei);
  }

  function sendETH(uint96 amount) public {
    vm.deal(address(this), uint256(amount));
    address(ovm).safeTransferETH(uint256(amount));
  }

  function deposit() public {
    vm.deal(address(this), 32 ether);
    ovm.deposit{value: 32 ether}(new bytes(48), new bytes(32), new bytes(96), bytes32(0));
  }

  function distribute() public {
    ovm.distributeFunds();
  }

  function distributePull() public {
    ovm.distributeFundsPull();
  }

  function sweepAll() public {
    ovm.sweep(address(0), 0);
  }

  function sweepPartial(uint96 amount) public {
    uint256 bal = ovm.getPullBalance(beneficiary);
    ovm.sweep(address(0), bound(uint256(amount), 0, bal));
  }

  function withdrawPrincipal() public {
    ovm.withdrawPullBalance(beneficiary);
  }

  function withdrawReward() public {
    ovm.withdrawPullBalance(reward);
  }
}

/// forge-config: default.invariant.fail-on-revert = false
contract OVMInvariantTest is Test {
  ObolValidatorManagerFactory factory;
  ObolValidatorManager ovm;
  OVMHandler handler;
  address beneficiary = makeAddr("b");
  address reward = makeAddr("r");

  function setUp() public {
    address ens = 0x084b1c3C81545d370f3634392De611CaaBFf8148;
    vm.mockCall(ens, abi.encodeWithSelector(IENSReverseRegistrar.setName.selector), bytes.concat(bytes32(0)));
    vm.mockCall(ens, abi.encodeWithSelector(IENSReverseRegistrar.claim.selector), bytes.concat(bytes32(0)));
    factory = new ObolValidatorManagerFactory(
      address(new SystemContractMock(96)),
      address(new SystemContractMock(56)),
      address(new DepositContractMock()),
      "x.eth",
      ens,
      address(this)
    );
    handler = new OVMHandler(factory, beneficiary, reward);
    ovm = handler.ovm();
    targetContract(address(handler));
  }

  function invariant_pullBalancesMatchPending() public view {
    uint256 sum = ovm.getPullBalance(beneficiary) + ovm.getPullBalance(reward);
    assertEq(sum, ovm.fundsPendingWithdrawal(), "pullBalances != fundsPendingWithdrawal");
  }

  function invariant_solvent() public view {
    assertGe(address(ovm).balance, ovm.fundsPendingWithdrawal(), "insolvent");
  }
}
