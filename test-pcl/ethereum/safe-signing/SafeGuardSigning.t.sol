// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.20;

import {
    SafeSignedMessagesTest,
    ISigningSafe
} from "../../../lib/credible-std/test/protection/safe/SafeSignedMessages.t.sol";
import {SafeConfigLockAssertion} from "credible-std/protection/safe/SafeConfigLockAssertion.sol";
import {CredibleSafeGuard} from "../../../src/ethereum/integrations/CredibleSafeGuard.sol";
import {ICredibleRegistry} from "../../../src/ethereum/interfaces/ICredibleRegistry.sol";
import {CredibleRegistryMock} from "../../../test/ethereum/integrations/safe/mocks/CredibleRegistryMock.sol";

// Reuse the assertion regressions, installing the canonical registry guard for owner-signing
// acceptance tests. Module attack controls stay unguarded to isolate assertion enforcement.
abstract contract SafeGuardSigningTest is SafeSignedMessagesTest {
    CredibleSafeGuard internal guard;
    CredibleRegistryMock internal registry;

    function testRealProxyOwnerSignaturesAndStoredApprovals() public override {
        _installGuard();
        super.testRealProxyOwnerSignaturesAndStoredApprovals();
    }

    function testOwnerStoredApprovalPassesEveryShapePolicy() public override {
        _installGuard();
        super.testOwnerStoredApprovalPassesEveryShapePolicy();
    }

    function testOwnerStoredApprovalPassesEveryShapePolicyDuringOutage() public {
        _installGuard();
        vm.roll(block.number + 101);
        assertTrue(guard.failOpenActive());
        _assertOwnerSigningPasses();
    }

    function testRealProxySigningWaitsForCredibilityOrFailOpen() public {
        _installGuard();
        registry.setCredibleBlock(block.number, false);
        vm.expectRevert(CredibleSafeGuard.NonCredibleBlock.selector);
        _ownerCall(signingLibrary, _signingData(MESSAGE), 1);
        vm.expectRevert(bytes("Hash not approved"));
        safe.isValidSignature(MESSAGE, "");

        vm.roll(block.number + 101);
        _armConfig();
        assertTrue(_ownerCall(signingLibrary, _signingData(MESSAGE), 1));
        assertEq(safe.isValidSignature(MESSAGE, ""), MAGIC);

        vm.expectRevert(bytes("GS104"));
        vm.prank(MODULE);
        safe.execTransactionFromModule(signingLibrary, 0, _signingData(MESSAGE), 1);
    }

    function _installGuard() internal {
        // Owner-only onboarding starts from clean Safe storage with no modules.
        assertTrue(_ownerCall(address(safe), abi.encodeCall(ISigningSafe.disableModule, (address(1), MODULE)), 0));
        registry = new CredibleRegistryMock();
        registry.markCurrentBlockCredible();
        guard = new CredibleSafeGuard(ICredibleRegistry(address(registry)), 100, owner);
        assertTrue(_ownerCall(address(safe), abi.encodeCall(ISigningSafe.setGuard, (address(guard))), 0));
    }

    function _armConfig() internal override {
        if (address(guard) == address(0)) {
            super._armConfig();
            return;
        }
        bytes32[] memory owners = new bytes32[](1);
        owners[0] = keccak256(abi.encode(_one(owner)));
        cl.assertion(
            address(safe),
            abi.encodePacked(
                type(SafeConfigLockAssertion).creationCode,
                abi.encode(1, 1, owners, new bytes32[](1), address(guard), address(0), handler)
            ),
            SafeConfigLockAssertion.assertSafeConfiguration.selector
        );
    }
}

contract SafeGuardSigning130Test is SafeGuardSigningTest {
    function _root() internal pure override returns (string memory) {
        return "lib/safe-smart-account-1.3.0/contracts/";
    }

    function _version() internal pure override returns (string memory) {
        return "1.3.0";
    }
}

contract SafeGuardSigning140Test is SafeGuardSigningTest {
    function _root() internal pure override returns (string memory) {
        return "lib/safe-smart-account-1.4.0/contracts/";
    }

    function _version() internal pure override returns (string memory) {
        return "1.4.0";
    }
}

contract SafeGuardSigning141Test is SafeGuardSigningTest {
    function _root() internal pure override returns (string memory) {
        return "lib/safe-smart-account/contracts/";
    }

    function _version() internal pure override returns (string memory) {
        return "1.4.1";
    }
}

contract SafeGuardSigning150Test is SafeGuardSigningTest {
    function _root() internal pure override returns (string memory) {
        return "lib/safe-smart-account-1.5.0/contracts/";
    }

    function _version() internal pure override returns (string memory) {
        return "1.5.0";
    }
}
