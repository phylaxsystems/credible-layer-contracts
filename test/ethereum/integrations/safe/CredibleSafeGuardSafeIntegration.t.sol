// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";

import {GnosisSafe as GnosisSafe130} from "../../../../lib/safe-smart-account-1.3.0/contracts/GnosisSafe.sol";
import {
    GnosisSafeProxyFactory as GnosisSafeProxyFactory130
} from "../../../../lib/safe-smart-account-1.3.0/contracts/proxies/GnosisSafeProxyFactory.sol";
import {Safe as Safe140} from "../../../../lib/safe-smart-account-1.4.0/contracts/Safe.sol";
import {
    SafeProxyFactory as SafeProxyFactory140
} from "../../../../lib/safe-smart-account-1.4.0/contracts/proxies/SafeProxyFactory.sol";
import {Safe as Safe141} from "../../../../lib/safe-smart-account/contracts/Safe.sol";
import {
    SafeProxyFactory as SafeProxyFactory141
} from "../../../../lib/safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {Safe as Safe150} from "../../../../lib/safe-smart-account-1.5.0/contracts/Safe.sol";
import {
    SafeProxyFactory as SafeProxyFactory150
} from "../../../../lib/safe-smart-account-1.5.0/contracts/proxies/SafeProxyFactory.sol";

import {CredibleSafeGuard} from "../../../../src/ethereum/integrations/CredibleSafeGuard.sol";
import {ICredibleRegistry} from "../../../../src/ethereum/interfaces/ICredibleRegistry.sol";
import {CredibleRegistryMock} from "./mocks/CredibleRegistryMock.sol";
import {MultiSend} from "../../../../lib/safe-smart-account/contracts/libraries/MultiSend.sol";
import {MultiSendCallOnly} from "../../../../lib/safe-smart-account/contracts/libraries/MultiSendCallOnly.sol";
import {GenerateSafeGuardBatch} from "../../../../script/ethereum/GenerateSafeGuardBatch.s.sol";
import {
    SignMessageLib as Signing130
} from "../../../../lib/safe-smart-account-1.3.0/contracts/examples/libraries/SignMessage.sol";
import {
    SignMessageLib as Signing140
} from "../../../../lib/safe-smart-account-1.4.0/contracts/libraries/SignMessageLib.sol";
import {SignMessageLib as Signing141} from "../../../../lib/safe-smart-account/contracts/libraries/SignMessageLib.sol";
import {
    SignMessageLib as Signing150
} from "../../../../lib/safe-smart-account-1.5.0/contracts/libraries/SignMessageLib.sol";
import {
    CompatibilityFallbackHandler as Handler140
} from "../../../../lib/safe-smart-account-1.4.0/contracts/handler/CompatibilityFallbackHandler.sol";
import {
    CompatibilityFallbackHandler as Handler141
} from "../../../../lib/safe-smart-account/contracts/handler/CompatibilityFallbackHandler.sol";
import {
    CompatibilityFallbackHandler as Handler150
} from "../../../../lib/safe-smart-account-1.5.0/contracts/handler/CompatibilityFallbackHandler.sol";

/// @dev Stable owner-transaction ABI shared by every guard-capable Safe release in the matrix.
///      Enum.Operation is represented by its ABI type (`uint8`) so the harness does not depend on
///      any one release's Enum library.
interface ISafe {
    function VERSION() external view returns (string memory);
    function domainSeparator() external view returns (bytes32);
    function signedMessages(bytes32 hash) external view returns (uint256);
    function isValidSignature(bytes calldata message, bytes calldata signature) external view returns (bytes4);
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);

    function isModuleEnabled(address module) external view returns (bool);
    function getModulesPaginated(address start, uint256 pageSize) external view returns (address[] memory, address);
    function execTransactionFromModule(address to, uint256 value, bytes calldata data, uint8 operation)
        external
        returns (bool);
    function execTransactionFromModuleReturnData(address to, uint256 value, bytes calldata data, uint8 operation)
        external
        returns (bool, bytes memory);

    function setup(
        address[] calldata owners,
        uint256 threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;

    function nonce() external view returns (uint256);

    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes calldata signatures
    ) external payable returns (bool success);

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 nonce
    ) external view returns (bytes32);
}

/// @dev The slot is computed by the caller, not by the delegatecalled writer: mapping preimage
///      discovery cannot be relied on to identify this as module authorization.
contract PrecomputedSlotWriter {
    function write(bytes32 slot, bytes32 value) external {
        assembly { sstore(slot, value) }
    }
}

/// @dev A matching selector on a different target must remain an ordinary owner CALL.
contract ModuleSelectorTarget {
    address public lastModule;

    function enableModule(address module) external {
        lastModule = module;
    }
}

/// @notice Shared lifecycle suite for every guard-capable Safe release from 1.3.0 through 1.5.0.
/// @dev Concrete adapters below deploy each release's real singleton and proxy factory. All setup,
///      hashing, signing, execution, and guard-slot inspection use the stable Safe ABI above.
abstract contract CredibleSafeGuardSafeIntegrationTest is Test {
    /// @dev Safe stores the transaction guard at keccak256("guard_manager.guard.address").
    bytes32 internal constant GUARD_STORAGE_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;

    uint8 internal constant CALL = 0;
    uint256 internal constant FAIL_OPEN_BLOCK_THRESHOLD = 75;
    uint256 internal constant BASE_BLOCK = 1_000_000;
    address internal constant PROTOCOL_MANAGER = address(0xA11CE);

    uint256 internal ownerPk = uint256(keccak256("safe.owner"));
    address internal owner;

    CredibleRegistryMock internal registry;
    CredibleSafeGuard internal guard;
    ISafe internal safe;
    bytes4 internal constant credibilitySelector = ICredibleRegistry.isCredibleBlock.selector;
    address internal signingLibrary;
    address internal signingHandler;

    function setUp() public {
        owner = vm.addr(ownerPk);

        registry = new CredibleRegistryMock();
        (signingLibrary, signingHandler) = _deploySigningSupport();
        guard = new CredibleSafeGuard(ICredibleRegistry(address(registry)), FAIL_OPEN_BLOCK_THRESHOLD, PROTOCOL_MANAGER);

        address[] memory owners = new address[](1);
        owners[0] = owner;
        bytes memory initializer =
            abi.encodeCall(ISafe.setup, (owners, 1, address(0), "", address(0), address(0), 0, payable(address(0))));
        safe = ISafe(payable(_deploySafe(initializer)));

        assertEq(safe.VERSION(), _expectedVersion(), "unexpected Safe version");

        vm.roll(BASE_BLOCK);

        // `setGuard` is self-authorized, so install it through an owner-signed Safe transaction.
        // Safe 1.4.0+ also run their real GS300 ERC-165 interface check during this call.
        assertTrue(_setGuard(address(guard)), "guard installation failed");
        assertEq(_installedGuard(), address(guard), "guard not installed");
    }

    function _deploySafe(bytes memory initializer) internal virtual returns (address);

    function _expectedVersion() internal pure virtual returns (string memory);
    function _deploySigningSupport() internal virtual returns (address, address);

    function test_guardInstalledThroughOwnerSignedSelfTransaction() public {
        assertEq(safe.nonce(), 1);
        assertEq(_installedGuard(), address(guard));
        string memory batch =
            new GenerateSafeGuardBatch().buildInstallBatch(address(safe), address(guard), block.chainid, 0);
        assertEq(vm.parseJsonAddress(batch, ".transactions[0].contractInputsValues.guard"), address(guard));
    }

    function test_executesInCredibleBlock() public {
        registry.markCurrentBlockCredible();

        uint256 nonceBefore = safe.nonce();
        assertTrue(_execSafeTx(owner, 0, ""));

        assertEq(safe.nonce(), nonceBefore + 1);
        assertEq(_installedGuard(), address(guard));
    }

    function test_revertsInNonCredibleBlockWithinWindow() public {
        registry.setLastCredibleBlock(block.number - 1);

        uint256 nonceBefore = safe.nonce();
        bytes memory sig = _signTx(owner, 0, "");

        vm.expectRevert(CredibleSafeGuard.NonCredibleBlock.selector);
        safe.execTransaction(owner, 0, "", CALL, 0, 0, 0, address(0), payable(address(0)), sig);

        assertEq(safe.nonce(), nonceBefore, "blocked transaction consumed nonce");
        assertEq(_installedGuard(), address(guard));
    }

    function test_regularTransactionBlockedAtFailOpenThresholdBoundary() public {
        registry.setLastCredibleBlock(block.number - FAIL_OPEN_BLOCK_THRESHOLD);

        uint256 nonceBefore = safe.nonce();
        bytes memory sig = _signTx(owner, 0, "");

        vm.expectRevert(CredibleSafeGuard.NonCredibleBlock.selector);
        safe.execTransaction(owner, 0, "", CALL, 0, 0, 0, address(0), payable(address(0)), sig);

        assertEq(safe.nonce(), nonceBefore, "boundary transaction consumed nonce");
        assertEq(_installedGuard(), address(guard));
    }

    function test_guardRemovalBlockedInNonCredibleBlockWithinWindow() public {
        registry.setLastCredibleBlock(block.number - 1);

        uint256 nonceBefore = safe.nonce();
        bytes memory data = _setGuardData(address(0));
        bytes memory sig = _signTx(address(safe), 0, data);

        vm.expectRevert(CredibleSafeGuard.NonCredibleBlock.selector);
        safe.execTransaction(address(safe), 0, data, CALL, 0, 0, 0, address(0), payable(address(0)), sig);

        assertEq(safe.nonce(), nonceBefore, "blocked removal consumed nonce");
        assertEq(_installedGuard(), address(guard), "blocked removal changed guard");
    }

    function test_guardRemovalBlockedAtFailOpenThresholdBoundary() public {
        registry.setLastCredibleBlock(block.number - FAIL_OPEN_BLOCK_THRESHOLD);

        uint256 nonceBefore = safe.nonce();
        bytes memory data = _setGuardData(address(0));
        bytes memory sig = _signTx(address(safe), 0, data);

        vm.expectRevert(CredibleSafeGuard.NonCredibleBlock.selector);
        safe.execTransaction(address(safe), 0, data, CALL, 0, 0, 0, address(0), payable(address(0)), sig);

        assertEq(safe.nonce(), nonceBefore, "boundary removal consumed nonce");
        assertEq(_installedGuard(), address(guard), "boundary removal changed guard");
    }

    function test_ownerSignedGuardRemovalSucceedsAfterFailOpenThreshold() public {
        registry.setLastCredibleBlock(block.number - (FAIL_OPEN_BLOCK_THRESHOLD + 1));

        uint256 nonceBefore = safe.nonce();
        assertTrue(_setGuard(address(0)), "expired guard removal failed");

        assertEq(safe.nonce(), nonceBefore + 1);
        assertEq(_installedGuard(), address(0));
    }

    function test_ownerSignedGuardRemovalBeforeExpirySucceedsInCredibleBlock() public {
        registry.markCurrentBlockCredible();

        uint256 nonceBefore = safe.nonce();
        assertTrue(_setGuard(address(0)), "credible guard removal failed");

        assertEq(safe.nonce(), nonceBefore + 1);
        assertEq(_installedGuard(), address(0));
    }

    function test_regularTransactionSucceedsAfterFailOpenThreshold() public {
        registry.setLastCredibleBlock(block.number - (FAIL_OPEN_BLOCK_THRESHOLD + 1));

        uint256 nonceBefore = safe.nonce();
        assertTrue(_execSafeTx(owner, 0, ""));

        assertEq(safe.nonce(), nonceBefore + 1);
        assertEq(_installedGuard(), address(guard));
    }

    function test_failsOpenWhenCredibilityReadReverts() public {
        vm.mockCallRevert(address(registry), abi.encodePacked(credibilitySelector), "registry unavailable");

        uint256 nonceBefore = safe.nonce();
        assertTrue(_execSafeTx(owner, 0, ""));
        assertEq(safe.nonce(), nonceBefore + 1);
    }

    function test_canRemoveGuardWhenRegistryReadReverts() public {
        vm.mockCallRevert(address(registry), abi.encodePacked(credibilitySelector), "registry unavailable");

        uint256 nonceBefore = safe.nonce();
        assertTrue(_setGuard(address(0)), "recovery removal failed");

        assertEq(safe.nonce(), nonceBefore + 1);
        assertEq(_installedGuard(), address(0));
    }

    function test_failsOpenWhenCredibilityReadIsMalformed() public {
        _mockMalformedCredibilityRead();

        uint256 nonceBefore = safe.nonce();
        assertTrue(_execSafeTx(owner, 0, ""));
        assertEq(safe.nonce(), nonceBefore + 1);
    }

    function test_canRemoveGuardWhenCredibilityReadIsMalformed() public {
        _mockMalformedCredibilityRead();

        uint256 nonceBefore = safe.nonce();
        assertTrue(_setGuard(address(0)), "malformed-response recovery removal failed");

        assertEq(safe.nonce(), nonceBefore + 1);
        assertEq(_installedGuard(), address(0));
    }

    function test_failsOpenWhenLastBlockReadReverts() public {
        vm.mockCallRevert(address(registry), abi.encodeWithSignature("lastCredibleBlock()"), "registry unavailable");

        uint256 nonceBefore = safe.nonce();
        assertTrue(_execSafeTx(owner, 0, ""));
        assertEq(safe.nonce(), nonceBefore + 1);
    }

    function test_failsOpenWhenLastBlockReportedInFuture() public {
        registry.setLastCredibleBlock(type(uint256).max);

        uint256 nonceBefore = safe.nonce();
        assertTrue(_execSafeTx(owner, 0, ""));
        assertEq(safe.nonce(), nonceBefore + 1);
    }

    function test_endToEndStallThenRecover() public {
        registry.markCurrentBlockCredible();
        assertTrue(_execSafeTx(owner, 0, ""));

        vm.roll(block.number + 10);
        bytes memory sig = _signTx(owner, 0, "");
        vm.expectRevert(CredibleSafeGuard.NonCredibleBlock.selector);
        safe.execTransaction(owner, 0, "", CALL, 0, 0, 0, address(0), payable(address(0)), sig);

        vm.roll(block.number + FAIL_OPEN_BLOCK_THRESHOLD);
        assertTrue(_execSafeTx(owner, 0, ""));

        registry.markCurrentBlockCredible();
        assertTrue(_execSafeTx(owner, 0, ""));
    }

    function test_batchesFollowCredibilityAndFailOpen() public {
        address[2] memory executors = [address(new MultiSend()), address(new MultiSendCallOnly())];
        address first = address(0xBEEF);
        address second = address(0xCAFE);
        bytes memory data = abi.encodeWithSignature(
            "multiSend(bytes)",
            abi.encodePacked(CALL, first, uint256(1 ether), uint256(0), CALL, second, uint256(2 ether), uint256(0))
        );
        vm.deal(address(safe), 18 ether);
        for (uint256 state; state < 4; ++state) {
            vm.clearMockedCalls();
            registry.setCredibleBlock(block.number, state == 0);
            registry.setLastCredibleBlock(state == 2 ? block.number - FAIL_OPEN_BLOCK_THRESHOLD - 1 : block.number);
            if (state == 3) _mockMalformedCredibilityRead();
            for (uint256 i; i < executors.length; ++i) {
                uint256 firstBefore = first.balance;
                uint256 secondBefore = second.balance;
                uint256 nonceBefore = safe.nonce();
                if (state == 1) {
                    _assertBlocked(executors[i], data, 1, CredibleSafeGuard.NonCredibleBlock.selector);
                    assertEq(first.balance, firstBefore);
                    assertEq(second.balance, secondBefore);
                } else {
                    bytes memory sig = _signTx(executors[i], 0, data, 1);
                    assertTrue(
                        safe.execTransaction(executors[i], 0, data, 1, 0, 0, 0, address(0), payable(address(0)), sig)
                    );
                    assertEq(safe.nonce(), nonceBefore + 1, "one signature set executes the whole batch");
                    assertEq(first.balance, firstBefore + 1 ether);
                    assertEq(second.balance, secondBefore + 2 ether);
                }
                assertEq(_installedGuard(), address(guard));
            }
        }
        assertEq(address(safe).balance, 0);
    }

    function test_ownerSigningStoresMessageAndHandlerAccepts() public {
        registry.markCurrentBlockCredible();
        assertTrue(
            _execSafeTx(address(safe), 0, abi.encodeWithSignature("setFallbackHandler(address)", signingHandler))
        );
        for (uint256 state; state < 4; ++state) {
            vm.clearMockedCalls();
            registry.setCredibleBlock(block.number, state == 0);
            registry.setLastCredibleBlock(state == 2 ? block.number - FAIL_OPEN_BLOCK_THRESHOLD - 1 : block.number);
            if (state == 3) _mockMalformedCredibilityRead();
            bytes32 digest = keccak256(abi.encode(state));
            // Empty, aligned, and unaligned bytes exercise the ABI padding boundary.
            bytes memory message =
                state == 3 ? bytes("") : state == 2 ? abi.encodePacked(digest, bytes1(0x42)) : abi.encode(digest);
            bytes32 messageHash = keccak256(
                abi.encodePacked(
                    hex"1901",
                    safe.domainSeparator(),
                    keccak256(abi.encode(keccak256("SafeMessage(bytes message)"), keccak256(message)))
                )
            );
            bytes memory data = abi.encodeWithSignature("signMessage(bytes)", message);
            assertEq(safe.signedMessages(messageHash), 0);
            if (state == 1) {
                _assertBlocked(signingLibrary, data, 1, CredibleSafeGuard.NonCredibleBlock.selector);
                assertEq(safe.signedMessages(messageHash), 0);
                continue;
            }
            bytes memory sig = _signTx(signingLibrary, 0, data, 1);
            assertTrue(safe.execTransaction(signingLibrary, 0, data, 1, 0, 0, 0, address(0), payable(address(0)), sig));
            assertEq(safe.signedMessages(messageHash), 1);
            // Safe 1.5 removed the legacy bytes overload; all versions expose ERC-1271 bytes32.
            if (keccak256(bytes(_expectedVersion())) != keccak256("1.5.0")) {
                assertEq(safe.isValidSignature(message, ""), bytes4(0x20c13b0b));
            }
            if (message.length == 32) assertEq(safe.isValidSignature(digest, ""), bytes4(0x1626ba7e));

            address module = address(0xBAD);
            vm.expectRevert(bytes("GS104"));
            vm.prank(module);
            safe.execTransactionFromModule(signingLibrary, 0, data, 1);
            vm.expectRevert(bytes("GS104"));
            vm.prank(module);
            safe.execTransactionFromModuleReturnData(signingLibrary, 0, data, 1);
        }
        vm.expectRevert();
        safe.isValidSignature(keccak256("not approved"), "");
    }

    function test_directSelfCallRestrictionsSurviveCredibilityAndFailOpenStates() public {
        address module = address(0xBAD);
        PrecomputedSlotWriter writer = new PrecomputedSlotWriter();
        bytes32 slot = keccak256(abi.encode(module, uint256(1)));
        bytes memory write = abi.encodeCall(writer.write, (slot, bytes32(uint256(1))));
        bytes memory enable = abi.encodeWithSignature("enableModule(address)", module);
        bytes memory selfFallback = abi.encodeWithSignature("setFallbackHandler(address)", address(safe));
        ModuleSelectorTarget target = new ModuleSelectorTarget();

        for (uint256 state; state < 4; ++state) {
            vm.clearMockedCalls();
            registry.setCredibleBlock(block.number, state == 0);
            registry.setLastCredibleBlock(state == 2 ? block.number - FAIL_OPEN_BLOCK_THRESHOLD - 1 : block.number);
            if (state == 3) _mockMalformedCredibilityRead();

            _assertBlocked(address(safe), enable, CALL, CredibleSafeGuard.ModuleEnableBlocked.selector);
            _assertBlocked(address(safe), selfFallback, CALL, CredibleSafeGuard.SelfFallbackHandlerBlocked.selector);
            // Older ABI decoders may mask dirty upper address bits rather than reject them.
            _assertBlocked(
                address(safe),
                abi.encodeWithSignature(
                    "setFallbackHandler(address)", (uint256(1) << 160) | uint256(uint160(address(safe)))
                ),
                CALL,
                CredibleSafeGuard.SelfFallbackHandlerBlocked.selector
            );
            assertFalse(safe.isModuleEnabled(module));
            assertEq(vm.load(address(safe), slot), bytes32(0));
            (address[] memory modules, address next) = safe.getModulesPaginated(address(1), 1);
            assertEq(modules.length, 0);
            assertEq(next, address(1));

            // Neither entrypoint can remove the guard or delegatecall around it.
            for (uint8 operation; operation < 2; ++operation) {
                vm.expectRevert(bytes("GS104"));
                vm.prank(module);
                safe.execTransactionFromModule(address(safe), 0, _setGuardData(address(0)), operation);
                vm.expectRevert(bytes("GS104"));
                vm.prank(module);
                safe.execTransactionFromModuleReturnData(address(writer), 0, write, operation);
            }
            assertEq(_installedGuard(), address(guard));
            if (state != 1) {
                assertTrue(_execSafeTx(address(target), 0, enable));
                assertEq(target.lastModule(), module);
            }
        }
    }

    function test_externalFallbackHandlerAndRemovalRemainOwnerCalls() public {
        registry.markCurrentBlockCredible();
        bytes32 slot = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;
        address handler = address(new ModuleSelectorTarget());
        assertTrue(_execSafeTx(address(safe), 0, abi.encodeWithSignature("setFallbackHandler(address)", handler)));
        assertEq(address(uint160(uint256(vm.load(address(safe), slot)))), handler);
        assertTrue(_execSafeTx(address(safe), 0, abi.encodeWithSignature("setFallbackHandler(address)", address(0))));
        assertEq(vm.load(address(safe), slot), bytes32(0));
    }

    function test_existingOrphanCannotBeMadeSafeByInstallingTransactionGuard() public {
        _assertUnsupportedExistingModule(true);
    }

    function test_existingListedModuleCannotBeMadeSafeByInstallingTransactionGuard() public {
        _assertUnsupportedExistingModule(false);
    }

    /// @dev Negative onboarding controls: the guard does not repair pre-existing authorization.
    ///      All corruption uses real signed Safe transactions.
    function _assertUnsupportedExistingModule(bool orphan) internal {
        registry.markCurrentBlockCredible();
        assertTrue(_setGuard(address(0)));
        address module = address(0xBAD);
        if (orphan) {
            PrecomputedSlotWriter writer = new PrecomputedSlotWriter();
            bytes memory data =
                abi.encodeCall(writer.write, (keccak256(abi.encode(module, uint256(1))), bytes32(uint256(1))));
            bytes memory sig = _signTx(address(writer), 0, data, 1);
            assertTrue(safe.execTransaction(address(writer), 0, data, 1, 0, 0, 0, address(0), payable(address(0)), sig));
        } else {
            assertTrue(_execSafeTx(address(safe), 0, abi.encodeWithSignature("enableModule(address)", module)));
        }
        assertTrue(safe.isModuleEnabled(module));
        (address[] memory modules,) = safe.getModulesPaginated(address(1), 1);
        assertEq(modules.length, orphan ? 0 : 1);
        assertTrue(_setGuard(address(guard)));
        registry.setCredibleBlock(block.number, false);
        assertFalse(guard.isCurrentBlockAllowed());

        vm.deal(address(safe), 3 ether);
        address recipient = address(0xBEEF);
        uint256 beforeBalance = recipient.balance;
        vm.prank(module);
        assertTrue(safe.execTransactionFromModule(recipient, 1 ether, "", CALL));
        vm.prank(module);
        (bool success,) = safe.execTransactionFromModuleReturnData(recipient, 2 ether, "", CALL);
        assertTrue(success);
        assertEq(recipient.balance - beforeBalance, 3 ether);
        vm.prank(module);
        assertTrue(safe.execTransactionFromModule(address(safe), 0, _setGuardData(address(0)), CALL));
        assertEq(_installedGuard(), address(0));
    }

    function _assertBlocked(address to, bytes memory data, uint8 operation, bytes4 errorSelector) internal {
        uint256 nonceBefore = safe.nonce();
        bytes memory sig = _signTx(to, 0, data, operation);
        vm.expectRevert(errorSelector);
        safe.execTransaction(to, 0, data, operation, 0, 0, 0, address(0), payable(address(0)), sig);
        assertEq(safe.nonce(), nonceBefore);
    }

    /// @dev Signs a single-owner Safe transaction (CALL, no gas refund) over the current nonce.
    function _signTx(address to, uint256 value, bytes memory data) internal view returns (bytes memory) {
        return _signTx(to, value, data, CALL);
    }

    function _signTx(address to, uint256 value, bytes memory data, uint8 operation)
        internal
        view
        returns (bytes memory)
    {
        bytes32 txHash = safe.getTransactionHash(
            to, value, data, operation, 0, 0, 0, address(0), address(0), safe.nonce()
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerPk, txHash);
        return abi.encodePacked(r, s, v);
    }

    /// @dev Signs and submits a Safe transaction; reverts bubble up to the caller.
    function _execSafeTx(address to, uint256 value, bytes memory data) internal returns (bool) {
        bytes memory sig = _signTx(to, value, data);
        return safe.execTransaction(to, value, data, CALL, 0, 0, 0, address(0), payable(address(0)), sig);
    }

    function _setGuard(address newGuard) internal returns (bool) {
        return _execSafeTx(address(safe), 0, _setGuardData(newGuard));
    }

    function _setGuardData(address newGuard) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("setGuard(address)", newGuard);
    }

    function _mockMalformedCredibilityRead() internal {
        vm.mockCall(address(registry), abi.encodePacked(credibilitySelector), abi.encode(uint256(2)));
    }

    function _installedGuard() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(safe), GUARD_STORAGE_SLOT))));
    }
}

contract CredibleSafeGuardSafe130IntegrationTest is CredibleSafeGuardSafeIntegrationTest {
    function _deploySigningSupport() internal override returns (address, address) {
        return (
            address(new Signing130()),
            deployCode(
                "lib/safe-smart-account-1.3.0/contracts/handler/CompatibilityFallbackHandler.sol:CompatibilityFallbackHandler"
            )
        );
    }

    function _deploySafe(bytes memory initializer) internal override returns (address) {
        GnosisSafe130 singleton = new GnosisSafe130();
        GnosisSafeProxyFactory130 factory = new GnosisSafeProxyFactory130();
        return address(factory.createProxyWithNonce(address(singleton), initializer, 0));
    }

    function _expectedVersion() internal pure override returns (string memory) {
        return "1.3.0";
    }
}

contract CredibleSafeGuardSafe140IntegrationTest is CredibleSafeGuardSafeIntegrationTest {
    function _deploySigningSupport() internal override returns (address, address) {
        return (address(new Signing140()), address(new Handler140()));
    }

    function _deploySafe(bytes memory initializer) internal override returns (address) {
        Safe140 singleton = new Safe140();
        SafeProxyFactory140 factory = new SafeProxyFactory140();
        return address(factory.createProxyWithNonce(address(singleton), initializer, 0));
    }

    function _expectedVersion() internal pure override returns (string memory) {
        return "1.4.0";
    }
}

contract CredibleSafeGuardSafe141IntegrationTest is CredibleSafeGuardSafeIntegrationTest {
    function _deploySigningSupport() internal override returns (address, address) {
        return (address(new Signing141()), address(new Handler141()));
    }

    function _deploySafe(bytes memory initializer) internal override returns (address) {
        Safe141 singleton = new Safe141();
        SafeProxyFactory141 factory = new SafeProxyFactory141();
        return address(factory.createProxyWithNonce(address(singleton), initializer, 0));
    }

    function _expectedVersion() internal pure override returns (string memory) {
        return "1.4.1";
    }
}

contract CredibleSafeGuardSafe150IntegrationTest is CredibleSafeGuardSafeIntegrationTest {
    function _deploySigningSupport() internal override returns (address, address) {
        return (address(new Signing150()), address(new Handler150()));
    }

    function _deploySafe(bytes memory initializer) internal override returns (address) {
        Safe150 singleton = new Safe150();
        SafeProxyFactory150 factory = new SafeProxyFactory150();
        return address(factory.createProxyWithNonce(address(singleton), initializer, 0));
    }

    function _expectedVersion() internal pure override returns (string memory) {
        return "1.5.0";
    }
}
