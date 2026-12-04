// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {Test} from "forge-std/Test.sol";

import {CredibleBlockGuard} from "../../../src/ethereum/integrations/CredibleBlockGuard.sol";
import {CredibleRegistry} from "../../../src/ethereum/CredibleRegistry.sol";
import {ICredibleRegistry} from "../../../src/ethereum/interfaces/ICredibleRegistry.sol";

contract CredibleBlockGuardHarness is CredibleBlockGuard {
    uint256 private _guardedCalls;

    constructor(ICredibleRegistry credibleRegistry_) CredibleBlockGuard(credibleRegistry_) {}

    function guardedCall() external onlyCredibleBlock {
        _guardedCalls++;
    }

    function guardedCalls() external view returns (uint256) {
        return _guardedCalls;
    }

    function setCredibleBlockBypass(address account, bool bypassed) external {
        _setCredibleBlockBypass(account, bypassed);
    }
}

contract CredibleBlockGuardCustomThresholdHarness is CredibleBlockGuardHarness {
    uint256 private immutable FAIL_OPEN_BLOCK_THRESHOLD;

    constructor(ICredibleRegistry credibleRegistry_, uint256 failOpenBlockThreshold_)
        CredibleBlockGuardHarness(credibleRegistry_)
    {
        FAIL_OPEN_BLOCK_THRESHOLD = failOpenBlockThreshold_;
    }

    function failOpenBlockThreshold() public view override returns (uint256) {
        return FAIL_OPEN_BLOCK_THRESHOLD;
    }
}

contract CredibleBlockGuardTest is Test {
    CredibleRegistry private registry;
    CredibleBlockGuardHarness private guard;

    address private admin = address(0xA11CE);
    address private builder = address(0xB01D);
    address private bypasser = address(0xBABA);
    address private other = address(0xB0B);

    event CredibleBlockMarked(uint256 indexed blockNumber, address indexed builder);
    event BuilderWhitelisted(address indexed builder);
    event BuilderDewhitelisted(address indexed builder);
    event CredibleBlockBypassSet(address indexed account, bool bypassed);

    function setUp() public {
        vm.txGasPrice(1 gwei);
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = builder;
        registry = new CredibleRegistry(admin, admin, initialBuilders);

        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        guard = new CredibleBlockGuardHarness(registry);
    }

    function testConstructorStoresRegistry() public view {
        assertEq(address(guard.credibleRegistry()), address(registry));
    }

    function testDefaultFailOpenBlockThresholdIsTen() public view {
        assertEq(guard.failOpenBlockThreshold(), 10);
    }

    function testCredibleBlockBypassDefaultsToFalse() public view {
        assertFalse(guard.isCredibleBlockBypass(bypasser));
    }

    function testStorageSlotUsesERC7201Namespace() public view {
        bytes32 expectedSlot = bytes32(
            uint256(keccak256(abi.encode(uint256(keccak256("phylax.storage.CredibleBlockGuard")) - 1))) & ~uint256(0xff)
        );

        assertEq(guard.CREDIBLE_BLOCK_GUARD_STORAGE_SLOT(), expectedSlot);
    }

    function testGuardDoesNotOccupySequentialStorage() public {
        guard.guardedCall();

        // The inheriting contract's first state variable stays at slot 0.
        assertEq(uint256(vm.load(address(guard), bytes32(0))), 1);
    }

    function testCredibleBlockBypassIsStoredInNamespacedMapping() public {
        guard.setCredibleBlockBypass(bypasser, true);

        bytes32 bypassSlot = keccak256(abi.encode(bypasser, guard.CREDIBLE_BLOCK_GUARD_STORAGE_SLOT()));
        assertEq(uint256(vm.load(address(guard), bypassSlot)), 1);
        assertEq(vm.load(address(guard), bytes32(0)), bytes32(0));
    }

    function testRegistryAndGuardEmitStateChangeEvents() public {
        address newlyWhitelistedBuilder = address(0xE117);
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = builder;

        vm.expectEmit(true, false, false, true);
        emit BuilderWhitelisted(builder);
        CredibleRegistry eventRegistry = new CredibleRegistry(admin, admin, initialBuilders);

        uint256 credibleBlock = 12_345;
        vm.roll(credibleBlock);
        vm.warp(1_000_000);
        vm.expectEmit(true, true, false, true, address(eventRegistry));
        emit CredibleBlockMarked(credibleBlock, builder);
        vm.prank(builder);
        eventRegistry.markCurrentBlockCredible(block.timestamp);

        CredibleBlockGuardHarness eventGuard = new CredibleBlockGuardHarness(eventRegistry);

        vm.prank(admin);
        eventRegistry.scheduleWhitelistBuilder(newlyWhitelistedBuilder);
        vm.warp(block.timestamp + 7 days);
        vm.expectEmit(true, false, false, true, address(eventRegistry));
        emit BuilderWhitelisted(newlyWhitelistedBuilder);
        eventRegistry.executeWhitelistBuilder(newlyWhitelistedBuilder);

        vm.prank(admin);
        eventRegistry.scheduleDewhitelistBuilder(newlyWhitelistedBuilder);
        vm.warp(block.timestamp + 7 days);
        vm.expectEmit(true, false, false, true, address(eventRegistry));
        emit BuilderDewhitelisted(newlyWhitelistedBuilder);
        eventRegistry.executeDewhitelistBuilder(newlyWhitelistedBuilder);

        vm.expectEmit(true, false, false, true, address(eventGuard));
        emit CredibleBlockBypassSet(bypasser, true);
        eventGuard.setCredibleBlockBypass(bypasser, true);

        vm.expectEmit(true, false, false, true, address(eventGuard));
        emit CredibleBlockBypassSet(bypasser, false);
        eventGuard.setCredibleBlockBypass(bypasser, false);
    }

    function testIsCurrentBlockAllowedMirrorsLiveNonBypassedDecision() public {
        vm.roll(10);
        assertFalse(guard.isCurrentBlockAllowed());
        assertFalse(guard.failOpenActive());

        vm.roll(12);
        assertTrue(guard.isCurrentBlockAllowed());
        assertTrue(guard.failOpenActive());
    }

    function testIsCurrentBlockAllowedIncludesCallersBypass() public {
        guard.setCredibleBlockBypass(bypasser, true);
        vm.roll(10);

        vm.prank(bypasser);
        assertTrue(guard.isCurrentBlockAllowed());
    }

    function testCannotConstructWithZeroRegistryAddress() public {
        vm.expectRevert(CredibleBlockGuard.ZeroCredibleRegistryAddress.selector);
        new CredibleBlockGuardHarness(ICredibleRegistry(address(0)));
    }

    function testCannotConstructBeforeRegistryMarksFirstCredibleBlock() public {
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = builder;
        CredibleRegistry unreadyRegistry = new CredibleRegistry(admin, admin, initialBuilders);

        vm.expectRevert(CredibleBlockGuard.CredibleRegistryNotReady.selector);
        new CredibleBlockGuardHarness(unreadyRegistry);
    }

    function testCannotBypassZeroAddress() public {
        vm.expectRevert(CredibleBlockGuard.ZeroBypassAddress.selector);
        guard.setCredibleBlockBypass(address(0), true);
    }

    function testGuardedFunctionRunsWhenCurrentBlockIsCredible() public {
        uint256 credibleBlock = 12_345;
        vm.roll(credibleBlock);

        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        guard.guardedCall();

        assertEq(guard.guardedCalls(), 1);
    }

    function testGuardedFunctionRevertsWhenCurrentBlockIsNotCredibleWithinThreshold() public {
        vm.roll(10);

        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        guard.guardedCall();
    }

    function testZeroGasPriceSimulatesGuardedCallWithoutCurrentMarker() public {
        vm.txGasPrice(0);
        uint256 markedBlock = registry.lastCredibleBlock();
        vm.roll(markedBlock + 1);

        assertFalse(guard.failOpenActive());
        assertFalse(guard.isCredibleBlockBypass(address(this)));
        assertTrue(guard.isCurrentBlockAllowed());

        vm.expectCall(address(registry), abi.encodeCall(ICredibleRegistry.isCredibleBlock, ()));
        guard.guardedCall();

        assertEq(guard.guardedCalls(), 1);
        assertEq(registry.lastCredibleBlock(), markedBlock);
    }

    function testNonzeroGasPriceGuardedCallRequiresCurrentMarker() public {
        vm.txGasPrice(1 gwei);
        vm.roll(registry.lastCredibleBlock() + 1);

        assertFalse(guard.isCurrentBlockAllowed());
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        guard.guardedCall();

        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);
        guard.guardedCall();

        assertEq(guard.guardedCalls(), 1);
    }

    function testZeroGasPriceDoesNotBypassRegistryReadiness() public {
        vm.txGasPrice(0);
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = builder;
        CredibleRegistry unreadyRegistry = new CredibleRegistry(admin, admin, initialBuilders);

        vm.expectRevert(CredibleBlockGuard.CredibleRegistryNotReady.selector);
        new CredibleBlockGuardHarness(unreadyRegistry);
    }

    function testBypassedCallerCanPassWhenCurrentBlockIsNotCredible() public {
        guard.setCredibleBlockBypass(bypasser, true);
        vm.roll(10);

        vm.prank(bypasser);
        guard.guardedCall();

        assertEq(guard.guardedCalls(), 1);
    }

    function testBypassAppliesToMsgSenderOnly() public {
        guard.setCredibleBlockBypass(bypasser, true);
        vm.roll(10);

        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        vm.prank(other);
        guard.guardedCall();
    }

    function testRemovedBypasserCannotPassWhenCurrentBlockIsNotCredible() public {
        guard.setCredibleBlockBypass(bypasser, true);
        guard.setCredibleBlockBypass(bypasser, false);
        vm.roll(10);

        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        vm.prank(bypasser);
        guard.guardedCall();
    }

    function testGuardedFunctionPassesWhenNoCredibleBlockExceedsDefaultThreshold() public {
        vm.roll(12);

        guard.guardedCall();

        assertEq(guard.guardedCalls(), 1);
    }

    function testGuardedFunctionChecksCurrentBlockOnly() public {
        vm.roll(100);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        vm.roll(101);
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        guard.guardedCall();
    }

    function testGuardedFunctionPassesWhenLastCredibleBlockExceedsDefaultThreshold() public {
        vm.roll(100);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        vm.roll(111);
        guard.guardedCall();

        assertEq(guard.guardedCalls(), 1);
    }

    function testGuardedFunctionRevertsAtDefaultFailOpenThresholdBoundary() public {
        vm.roll(100);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        vm.roll(110);
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        guard.guardedCall();
    }

    function testGuardedFunctionPassesWithCustomFailOpenThreshold() public {
        CredibleBlockGuardCustomThresholdHarness customGuard = new CredibleBlockGuardCustomThresholdHarness(registry, 2);

        vm.roll(100);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        vm.roll(103);
        customGuard.guardedCall();

        assertEq(customGuard.guardedCalls(), 1);
    }

    function testGuardedFunctionRevertsAtCustomFailOpenThresholdBoundary() public {
        CredibleBlockGuardCustomThresholdHarness customGuard = new CredibleBlockGuardCustomThresholdHarness(registry, 2);

        vm.roll(100);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        vm.roll(102);
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        customGuard.guardedCall();
    }

    function testFuzzCustomPositiveThresholdIsStrict(uint256 rawMarkedBlock, uint256 rawThreshold) public {
        uint256 threshold = bound(rawThreshold, 1, type(uint32).max);
        uint256 markedBlock = bound(rawMarkedBlock, 2, type(uint64).max - threshold - 1);

        vm.roll(markedBlock);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        CredibleBlockGuardCustomThresholdHarness customGuard =
            new CredibleBlockGuardCustomThresholdHarness(registry, threshold);

        vm.roll(markedBlock + threshold);
        assertFalse(customGuard.failOpenActive());
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        customGuard.guardedCall();

        vm.roll(markedBlock + threshold + 1);
        assertTrue(customGuard.failOpenActive());
        customGuard.guardedCall();

        assertEq(customGuard.guardedCalls(), 1);
    }

    function testFuzzForwardRollIntoUnmarkedBlockRemainsClosed(uint256 rawMarkedBlock, uint256 rawGap) public {
        uint256 markedBlock = bound(rawMarkedBlock, 2, type(uint64).max - guard.failOpenBlockThreshold());
        uint256 gap = bound(rawGap, 1, guard.failOpenBlockThreshold());

        vm.roll(markedBlock);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        uint256 unmarkedBlock = markedBlock + gap;
        vm.roll(unmarkedBlock);

        assertFalse(registry.isCredibleBlock());
        assertFalse(guard.failOpenActive());
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        guard.guardedCall();
    }
}
