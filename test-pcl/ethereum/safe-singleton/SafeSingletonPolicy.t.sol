// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {Test} from "forge-std/Test.sol";
import {CredibleTest} from "credible-std/CredibleTest.sol";
import {SafeConfigLockAssertion} from "credible-std/protection/safe/SafeConfigLockAssertion.sol";
import {CredibleSafeGuard} from "../../../src/ethereum/integrations/CredibleSafeGuard.sol";
import {CredibleRegistry} from "../../../src/ethereum/CredibleRegistry.sol";

interface ISingletonSafe {
    function setup(address[] calldata, uint256, address, bytes calldata, address, address, uint256, address payable)
        external;
    function execTransaction(
        address,
        uint256,
        bytes calldata,
        uint8,
        uint256,
        uint256,
        uint256,
        address,
        address payable,
        bytes calldata
    ) external returns (bool);
    function setGuard(address) external;
    function VERSION() external view returns (string memory);
    function nonce() external view returns (uint256);
}

/// @dev Test-only writer. It is deliberately NOT an authorized production migration route.
contract SingletonWriter {
    function install(address implementation) external {
        assembly { sstore(0, implementation) }
    }

    function replaceAndRestore(address implementation) external {
        bytes32 original;
        assembly {
            original := sload(0)
            sstore(0, implementation)
        }
        require(keccak256(bytes(ISingletonSafe(address(this)).VERSION())) == keccak256("1.5.0"));
        assembly { sstore(0, original) }
    }
}

contract SafeSingletonPolicyTest is Test, CredibleTest {
    ISingletonSafe internal safe;
    CredibleSafeGuard internal guard;
    address internal owner = address(0xA11CE);
    address internal oldSingleton;
    address internal newSingleton;
    SingletonWriter internal writer;

    function setUp() public {
        oldSingleton = deployCode("lib/safe-smart-account/contracts/Safe.sol:Safe");
        newSingleton = deployCode("lib/safe-smart-account-1.5.0/contracts/Safe.sol:Safe");
        safe = ISingletonSafe(
            deployCode("lib/safe-smart-account/contracts/proxies/SafeProxy.sol:SafeProxy", abi.encode(oldSingleton))
        );
        address[] memory owners = new address[](1);
        owners[0] = owner;
        safe.setup(owners, 1, address(0), "", address(0), address(0), 0, payable(address(0)));
        address[] memory builders = new address[](1);
        builders[0] = address(this);
        CredibleRegistry registry = new CredibleRegistry(address(this), address(this), builders);
        guard = new CredibleSafeGuard(registry, 75, owner);
        vm.roll(100);
        vm.deal(owner, 1 ether);
        vm.txGasPrice(1 gwei);
        registry.markCurrentBlockCredible(block.timestamp);
        assertTrue(_exec(address(safe), abi.encodeCall(ISingletonSafe.setGuard, (address(guard))), 0));
        writer = new SingletonWriter();
    }

    /// @dev Omitting cl.assertion models a disabled assertion for the next transaction;
    /// this is not a test of the external assertion-management API. The transaction-shape
    /// assertions are not installed. The real guard stays installed throughout maintenance.
    function testUpgradeAndRollbackRequireMaintenanceAndReuseSameAssertion() public {
        uint256 nonce = safe.nonce();
        assertTrue(oldSingleton.codehash != newSingleton.codehash);
        _arm(address(guard));
        vm.expectRevert(bytes("SafeConfigLock: singleton changed"));
        _exec(address(writer), abi.encodeCall(SingletonWriter.install, (newSingleton)), 1);
        assertEq(safe.nonce(), nonce);

        _arm(address(guard));
        vm.expectRevert(bytes("SafeConfigLock: guard mismatch"));
        _exec(address(safe), abi.encodeCall(ISingletonSafe.setGuard, (address(0))), 0);
        assertEq(safe.nonce(), nonce);

        // Maintenance: deactivate the assertion; the guard still checks credibility.
        assertTrue(_exec(address(writer), abi.encodeCall(SingletonWriter.install, (newSingleton)), 1));
        assertEq(safe.VERSION(), "1.5.0");
        assertEq(vm.load(address(safe), bytes32(0)), bytes32(uint256(uint160(newSingleton))));
        assertEq(safe.nonce(), nonce + 1);
        // Reactivate exactly the same assertion configuration.
        _arm(address(guard));
        assertTrue(_exec(owner, "", 0));
        _arm(address(guard));
        vm.expectRevert(bytes("SafeConfigLock: singleton changed"));
        _exec(address(writer), abi.encodeCall(SingletonWriter.install, (oldSingleton)), 1);
        assertEq(safe.nonce(), nonce + 2);

        // Rollback requires the same assertion deactivation.
        _arm(address(guard));
        vm.expectRevert(bytes("SafeConfigLock: guard mismatch"));
        _exec(address(safe), abi.encodeCall(ISingletonSafe.setGuard, (address(0))), 0);
        assertTrue(_exec(address(writer), abi.encodeCall(SingletonWriter.install, (oldSingleton)), 1));
        assertEq(safe.VERSION(), "1.4.1");
        assertEq(vm.load(address(safe), bytes32(0)), bytes32(uint256(uint160(oldSingleton))));
        _arm(address(guard));
        assertTrue(_exec(owner, "", 0));
        assertEq(safe.nonce(), nonce + 4);
    }

    function testReplacementRejectedWithoutConsumingNonce() public {
        uint256 nonce = safe.nonce();
        _arm(address(guard));
        vm.expectRevert(bytes("SafeConfigLock: singleton changed"));
        _exec(address(writer), abi.encodeCall(SingletonWriter.install, (newSingleton)), 1);
        assertEq(safe.nonce(), nonce);
        assertEq(vm.load(address(safe), bytes32(0)), bytes32(uint256(uint160(oldSingleton))));
        assertEq(safe.VERSION(), "1.4.1");
        _arm(address(guard));
        assertTrue(_exec(owner, "", 0));
    }

    function testTransientReplacementRejected() public {
        uint256 nonce = safe.nonce();
        _arm(address(guard));
        vm.expectRevert(bytes("SafeConfigLock: singleton changed"));
        _exec(address(writer), abi.encodeCall(SingletonWriter.replaceAndRestore, (newSingleton)), 1);
        assertEq(safe.nonce(), nonce);
        assertEq(vm.load(address(safe), bytes32(0)), bytes32(uint256(uint160(oldSingleton))));
    }

    function _arm(address expectedGuard) internal {
        address[] memory owners = new address[](1);
        owners[0] = owner;
        bytes32[] memory ownerHashes = new bytes32[](1);
        ownerHashes[0] = keccak256(abi.encode(owners));
        cl.assertion(
            address(safe),
            abi.encodePacked(
                type(SafeConfigLockAssertion).creationCode,
                abi.encode(1, 1, ownerHashes, new bytes32[](1), expectedGuard, address(0), address(0))
            ),
            SafeConfigLockAssertion.assertSafeConfiguration.selector
        );
    }

    function _exec(address target, bytes memory data, uint8 operation) internal returns (bool) {
        bytes memory signature = abi.encodePacked(bytes32(uint256(uint160(owner))), bytes32(0), uint8(1));
        vm.prank(owner);
        return safe.execTransaction(target, 0, data, operation, 0, 0, 0, address(0), payable(address(0)), signature);
    }
}
