// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ITransactionApprovalRegistry} from "../src/interfaces/ITransactionApprovalRegistry.sol";
import {TransactionApprovalRegistry} from "../src/approvals/TransactionApprovalRegistry.sol";

contract TransactionApprovalRegistryTest is Test {
    address private constant MANAGER = address(0xA1);
    bytes32 private constant EXACT = keccak256("exact-sender digest");
    bytes32 private constant OPEN = keccak256("open-sender digest");

    ITransactionApprovalRegistry private registry;

    function setUp() public {
        vm.warp(1_000);
        registry = new TransactionApprovalRegistry(MANAGER, 60);
    }

    function test_interfaceExposesDeploymentConfiguration() public view {
        assertEq(registry.manager(), MANAGER);
        assertEq(registry.approvalDuration(), 60);
    }

    function test_RevertIf_zeroManager() public {
        vm.expectRevert(ITransactionApprovalRegistry.InvalidConfiguration.selector);
        new TransactionApprovalRegistry(address(0), 60);
    }

    function testFuzz_approvalMatchesOnlyTheSuppliedDigest(bytes32 digest, uint256 ceiling) public {
        vm.prank(MANAGER);
        registry.approve(digest, ceiling);

        _assertApproval(digest, true, ceiling);
        _assertApproval(digest ^ bytes32(uint256(1)), false, 0);
        _assertApproval(digest, true, ceiling);
    }

    function test_reapprovalRestartsDurationForOnlyThatDigest() public {
        vm.startPrank(MANAGER);
        registry.approve(EXACT, 3e6);
        registry.approve(OPEN, type(uint256).max);
        vm.warp(1_059);
        _assertApproval(OPEN, true, type(uint256).max);
        vm.expectEmit(address(registry));
        emit ITransactionApprovalRegistry.Approved(EXACT, MANAGER, 0);
        registry.approve(EXACT, 0);
        vm.stopPrank();

        vm.warp(1_060);
        _assertApproval(OPEN, false, 0);
        _assertApproval(EXACT, true, 0);
        vm.warp(1_118);
        _assertApproval(EXACT, true, 0);
        vm.warp(1_119);
        _assertApproval(EXACT, false, 0);
    }

    function test_zeroDurationDisablesExpiryButNotRevocation() public {
        registry = new TransactionApprovalRegistry(MANAGER, 0);
        vm.prank(MANAGER);
        registry.approve(OPEN, 5e6);
        vm.warp(type(uint64).max);
        _assertApproval(EXACT, false, 0);
        _assertApproval(OPEN, true, 5e6);
        vm.prank(MANAGER);
        registry.revoke(OPEN);
        _assertApproval(OPEN, false, 0);
    }

    function test_revokeOnlyRemovesTheNamedDigest() public {
        vm.startPrank(MANAGER);
        vm.expectEmit(address(registry));
        emit ITransactionApprovalRegistry.Approved(EXACT, MANAGER, 2e6);
        registry.approve(EXACT, 2e6);
        registry.approve(OPEN, 3e6);

        vm.expectEmit(address(registry));
        emit ITransactionApprovalRegistry.Revoked(EXACT);
        registry.revoke(EXACT);
        _assertApproval(EXACT, false, 0);
        _assertApproval(OPEN, true, 3e6);

        // Indexers see the manager's revocation even when the digest is already absent.
        vm.expectEmit(address(registry));
        emit ITransactionApprovalRegistry.Revoked(EXACT);
        registry.revoke(EXACT);
        vm.stopPrank();
    }

    function test_projectRegistriesIsolateTheSameDigest() public {
        ITransactionApprovalRegistry otherProject = new TransactionApprovalRegistry(address(this), 0);
        vm.prank(MANAGER);
        registry.approve(EXACT, 7e6);
        (bool matched, uint256 ceiling) = otherProject.getApproval(EXACT);
        assertFalse(matched);
        assertEq(ceiling, 0);

        otherProject.approve(EXACT, 2e6);
        (matched, ceiling) = otherProject.getApproval(EXACT);
        assertTrue(matched);
        assertEq(ceiling, 2e6);
        otherProject.revoke(EXACT);
        _assertApproval(EXACT, true, 7e6);
    }

    function test_onlyConstructorManagerCanApproveAndRevoke() public {
        // The deployer picked a different manager and has no authority itself.
        vm.expectRevert(ITransactionApprovalRegistry.NotManager.selector);
        registry.approve(EXACT, 1);
        vm.prank(MANAGER);
        registry.approve(EXACT, 7e6);
        vm.expectRevert(ITransactionApprovalRegistry.NotManager.selector);
        registry.revoke(EXACT);
        _assertApproval(EXACT, true, 7e6);
        vm.prank(MANAGER);
        registry.revoke(EXACT);
        _assertApproval(EXACT, false, 0);
    }

    function _assertApproval(bytes32 digest, bool expectedMatch, uint256 expectedCeiling) private view {
        (bool matched, uint256 ceiling) = registry.getApproval(digest);
        assertEq(matched, expectedMatch);
        assertEq(ceiling, expectedCeiling);
    }
}
