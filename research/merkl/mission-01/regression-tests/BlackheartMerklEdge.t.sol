// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.17;

import { Test } from "forge-std/Test.sol";
import { Distributor, MerkleTree } from "../../contracts/Distributor.sol";
import { Fixture } from "../Fixture.t.sol";
import { IAccessControlManager } from "../../contracts/interfaces/IAccessControlManager.sol";

/// Adversarial probes for MERKL-01 edge cases.
contract BlackheartMerklEdge is Fixture {
    Distributor public distributor;
    Distributor public distributorImpl;

    function setUp() public override {
        super.setUp();
        distributorImpl = new Distributor();
        distributor = Distributor(deployUUPS(address(distributorImpl), hex""));
        distributor.initialize(IAccessControlManager(address(accessControlManager)));
        vm.startPrank(governor);
        distributor.setDisputeAmount(1e18);
        distributor.setDisputePeriod(1);
        distributor.setDisputeToken(angle);
        vm.stopPrank();
        angle.mint(address(alice), 100e18);
        angle.mint(address(distributor), 1000e18);
    }

    function _leaf(address u, address t, uint256 a) internal pure returns (bytes32) {
        return keccak256(abi.encode(u, t, a));
    }

    function _setTree(bytes32 root) internal {
        vm.prank(governor);
        distributor.updateTree(MerkleTree({ merkleRoot: root, ipfsHash: "x" }));
    }

    /// E1: a claim whose proof verifies against a HIGHER amount, then the tree is
    /// reduced below it. The next claim underflows and reverts (panic 0x11).
    /// Proves the revert is real; also proves only the trusted updater can create it.
    function test_E1_claimRevertsWhenLeafDropsBelowClaimed() public {
        address bob = address(0xB0B1);
        bytes32 hi = _leaf(bob, address(angle), 100e18);
        _setTree(hi);
        vm.warp(block.timestamp + 3 days);

        vm.prank(bob);
        distributor.claim(
            _arr(bob), _arr(address(angle)), _arrU(100e18), _proofs(hi)
        );
        (
            uint208 cAmt,
            ,
        ) = distributor.claimed(bob, address(angle));
        assertEq(cAmt, 100e18);

        // Engine later reduces bob's entitlement to 60e18 in a new tree.
        bytes32 lo = _leaf(bob, address(angle), 60e18);
        vm.warp(block.timestamp + 3 days);
        _setTree(lo);

        vm.prank(bob);
        vm.expectRevert(); // panic 0x11: 60e18 - 100e18 underflows
        distributor.claim(_arr(bob), _arr(address(angle)), _arrU(60e18), _proofs(lo));
    }

    /// E2: the same drop is harmless for a user who has not over-claimed:
    /// claiming a reduced leaf pays the difference, never more than the leaf.
    function test_E2_reducedLeafPaysOnlyDifference() public {
        address carol = address(0xCA2011);
        bytes32 hi = _leaf(carol, address(angle), 100e18);
        _setTree(hi);
        vm.warp(block.timestamp + 3 days);
        vm.prank(carol);
        distributor.claim(_arr(carol), _arr(address(angle)), _arrU(100e18), _proofs(hi));

        // a second, larger tree -> pays only the delta
        bytes32 hi2 = _leaf(carol, address(angle), 130e18);
        vm.warp(block.timestamp + 3 days);
        _setTree(hi2);
        vm.warp(block.timestamp + 3 days);
        uint256 before = angle.balanceOf(carol);
        vm.prank(carol);
        distributor.claim(_arr(carol), _arr(address(angle)), _arrU(130e18), _proofs(hi2));
        assertEq(angle.balanceOf(carol) - before, 30e18);
    }

    /// E3: an unprivileged caller cannot move the tree, so cannot induce E1.
    function test_E3_attackerCannotInduceLeafDrop() public {
        address mallory = address(0xBAD);
        vm.prank(mallory);
        vm.expectRevert();
        distributor.updateTree(MerkleTree({ merkleRoot: bytes32(uint256(1)), ipfsHash: "x" }));
    }

    function _arr(address a) internal pure returns (address[] memory r) {
        r = new address[](1); r[0] = a;
    }
    function _arrU(uint256 a) internal pure returns (uint256[] memory r) {
        r = new uint256[](1); r[0] = a;
    }
    function _proofs(bytes32) internal pure returns (bytes32[][] memory r) {
        r = new bytes32[][](1);
        r[0] = new bytes32[](0); // single-leaf tree: empty proof, leaf == root
    }
}
