// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity 0.8.16;

import "forge-std/Test.sol";
import "../../src/optimistic-oracle-v3/implementation/OptimisticOracleV3.sol";
import "../../src/optimistic-oracle-v3/implementation/escalation-manager/SuperbondEscalationManager.sol";
import "../../src/data-verification-mechanism/implementation/Constants.sol";
import "./Mocks.sol";

// Differential control for the SuperbondEscalationManager missing-getPrice() defect.
//
// `FixedSuperbondEscalationManager` is byte-for-byte the upstream contract plus the one thing upstream omits: an
// owner-set resolution returned by getPrice(), exactly as OwnerSelectOracleEscalationManager and
// FullPolicyEscalationManager do. Running the identical dispute sequence against both managers must differ:
//   - upstream SuperbondEscalationManager: truthful assertion settles false, disputer profits (the defect)
//   - FixedSuperbondEscalationManager:    truthful assertion settles true,  asserter keeps the bond (the fix)
// If the control also resolved false, the test would be measuring something other than the missing override.
contract FixedSuperbondEscalationManager is SuperbondEscalationManager {
    mapping(bytes32 => bool) public resolutionSet;
    mapping(bytes32 => int256) public resolution;

    constructor(address _optimisticOracleV3) SuperbondEscalationManager(_optimisticOracleV3) {}

    function setResolution(bytes32 identifier, uint256 time, bytes memory ancillaryData, bool value) public onlyOwner {
        resolution[keccak256(abi.encode(identifier, time, ancillaryData))] = value ? int256(1e18) : int256(0);
        resolutionSet[keccak256(abi.encode(identifier, time, ancillaryData))] = true;
    }

    function getPrice(
        bytes32 identifier,
        uint256 time,
        bytes memory ancillaryData
    ) public view override returns (int256) {
        bytes32 requestId = keccak256(abi.encode(identifier, time, ancillaryData));
        require(resolutionSet[requestId], "Arbitration resolution not set");
        return resolution[requestId];
    }
}

contract SuperbondControl is Test {
    OptimisticOracleV3 oo;
    MockFinder finder;
    MockStore store;
    MockIdentifierWhitelist idWhitelist;
    AddressWhitelist collateralWhitelist;
    MockOracle oracle;
    TestERC20 currency;

    SuperbondEscalationManager upstream;
    FixedSuperbondEscalationManager fixedEm;

    address asserter = address(0xA11CE);
    address disputer = address(0xB0B);

    bytes32 constant IDENT = "ASSERT_TRUTH";
    uint64 constant LIVENESS = 7200;
    uint256 constant FINAL_FEE = 1000e6;

    function setUp() public {
        vm.warp(1_700_000_000);
        currency = new TestERC20("Test USD", "TUSD");
        finder = new MockFinder();
        store = new MockStore();
        idWhitelist = new MockIdentifierWhitelist();
        collateralWhitelist = new AddressWhitelist();
        oracle = new MockOracle();

        collateralWhitelist.addToWhitelist(address(currency));
        idWhitelist.setSupported(IDENT, true);
        store.setFinalFee(address(currency), FINAL_FEE);

        finder.changeImplementationAddress(OracleInterfaces.Oracle, address(oracle));
        finder.changeImplementationAddress(OracleInterfaces.Store, address(store));
        finder.changeImplementationAddress(OracleInterfaces.IdentifierWhitelist, address(idWhitelist));
        finder.changeImplementationAddress(OracleInterfaces.CollateralWhitelist, address(collateralWhitelist));

        oo = new OptimisticOracleV3(finder, IERC20(address(currency)), LIVENESS);
        upstream = new SuperbondEscalationManager(address(oo));
        fixedEm = new FixedSuperbondEscalationManager(address(oo));

        currency.mint(asserter, 1_000_000e6);
        currency.mint(disputer, 1_000_000e6);
        vm.prank(asserter);
        currency.approve(address(oo), type(uint256).max);
        vm.prank(disputer);
        currency.approve(address(oo), type(uint256).max);
    }

    function _run(address em, bool withResolution) internal returns (bool result, int256 asserterDelta, int256 disputerDelta) {
        SuperbondEscalationManager(em).setSuperbond(1e6);
        SuperbondEscalationManager(em).setSuperbondCurrency(address(currency));

        uint256 bond = oo.getMinimumBond(address(currency));
        uint256 a0 = currency.balanceOf(asserter);
        uint256 d0 = currency.balanceOf(disputer);
        vm.prank(asserter);
        bytes32 id = oo.assertTruth(
            "true claim", asserter, address(0), em, LIVENESS, IERC20(address(currency)), bond, IDENT, bytes32(0)
        );
        assertTrue(oo.getAssertion(id).escalationManagerSettings.arbitrateViaEscalationManager);

        if (withResolution) {
            // The manager must have stored a resolution before settle; key it on the exact stamped request.
            FixedSuperbondEscalationManager(em).setResolution(IDENT, block.timestamp, oo.stampAssertion(id), true);
        }

        vm.prank(disputer);
        oo.disputeAssertion(id, disputer);

        oo.settleAssertion(id);
        result = oo.getAssertionResult(id);
        asserterDelta = int256(currency.balanceOf(asserter)) - int256(a0);
        disputerDelta = int256(currency.balanceOf(disputer)) - int256(d0);
    }

    // DEFECT: the upstream manager has no getPrice(), so a truthful superbond assertion settles false.
    function test_upstream_resolvesTruthfulSuperbondAssertionFalse() public {
        (bool result, int256 aDelta, int256 dDelta) = _run(address(upstream), false);
        assertFalse(result, "upstream: truthful assertion must resolve false (the defect)");
        assertLt(aDelta, 0, "upstream: honest asserter loses bond");
        assertGt(dDelta, 0, "upstream: disputer profits");
        emit log_named_int("upstream asserter delta", aDelta);
        emit log_named_int("upstream disputer delta", dDelta);
    }

    // CONTROL: the same manager with getPrice() implemented resolves the identical truthful assertion true.
    function test_control_resolvesTruthfulSuperbondAssertionTrue() public {
        (bool result, int256 aDelta, int256 dDelta) = _run(address(fixedEm), true);
        assertTrue(result, "control: truthful assertion must resolve true once getPrice() exists");
        assertGt(aDelta, 0, "control: honest asserter keeps the bond");
        assertLt(dDelta, 0, "control: disputer loses its bond");
        emit log_named_int("control asserter delta", aDelta);
        emit log_named_int("control disputer delta", dDelta);
    }
}
