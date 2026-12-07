// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {StdInvariant} from "forge-std/StdInvariant.sol";
import {Test} from "forge-std/Test.sol";

import {CredibleBlockGuard} from "../../../src/ethereum/integrations/CredibleBlockGuard.sol";
import {CredibleRegistry} from "../../../src/ethereum/CredibleRegistry.sol";
import {ICredibleRegistry} from "../../../src/ethereum/interfaces/ICredibleRegistry.sol";

contract CredibleBlockGuardInvariantHarness is CredibleBlockGuard {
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

contract CredibleBlockGuardHandler is Test {
    CredibleRegistry public registry;
    CredibleBlockGuardInvariantHarness public guard;

    address public builder;

    uint256 public expectedGuardedCalls;
    uint256 public unexpectedProtectedCallOutcomes;
    uint256 public highestMarkedBlock;
    uint256 public lastObservedCredibleBlock;
    bool public lastCredibleBlockNeverDecreased = true;

    constructor(CredibleRegistry registry_, CredibleBlockGuardInvariantHarness guard_, address builder_) {
        registry = registry_;
        guard = guard_;
        builder = builder_;

        highestMarkedBlock = registry_.lastCredibleBlock();
        lastObservedCredibleBlock = highestMarkedBlock;
    }

    function advanceBlocks(uint256 rawBlockDelta) external {
        vm.roll(block.number + bound(rawBlockDelta, 1, 25));
        _observeLastCredibleBlock();
    }

    function markCurrentBlock(uint256 rawTimestampDelta) external {
        vm.warp(block.timestamp + bound(rawTimestampDelta, 0, 1 days));
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        if (block.number > highestMarkedBlock) {
            highestMarkedBlock = block.number;
        }
        _observeLastCredibleBlock();
    }

    function toggleBypass(bool bypassed) external {
        guard.setCredibleBlockBypass(address(this), bypassed);
        _observeLastCredibleBlock();
    }

    function attemptProtectedCall() external {
        // Use a paid-transaction context to exercise marker enforcement.
        vm.txGasPrice(1 gwei);
        bool shouldSucceed =
            registry.isCredibleBlock() || guard.isCredibleBlockBypass(address(this)) || guard.failOpenActive();
        uint256 guardedCallsBefore = guard.guardedCalls();

        (bool succeeded,) = address(guard).call(abi.encodeCall(CredibleBlockGuardInvariantHarness.guardedCall, ()));

        if (shouldSucceed) {
            expectedGuardedCalls++;
        }

        uint256 expectedGuardedCallsAfter = guardedCallsBefore + (shouldSucceed ? 1 : 0);
        if (succeeded != shouldSucceed || guard.guardedCalls() != expectedGuardedCallsAfter) {
            unexpectedProtectedCallOutcomes++;
        }

        _observeLastCredibleBlock();
    }

    function _observeLastCredibleBlock() private {
        uint256 currentLastCredibleBlock = registry.lastCredibleBlock();
        if (currentLastCredibleBlock < lastObservedCredibleBlock) {
            lastCredibleBlockNeverDecreased = false;
        }
        lastObservedCredibleBlock = currentLastCredibleBlock;
    }
}

contract CredibleBlockGuardInvariantTest is StdInvariant, Test {
    CredibleRegistry private registry;
    CredibleBlockGuardInvariantHarness private guard;
    CredibleBlockGuardHandler private handler;

    address private builder = address(0xB01D);

    function setUp() public {
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = builder;
        registry = new CredibleRegistry(address(0xA11CE), address(0x6A7D1A), initialBuilders);

        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        guard = new CredibleBlockGuardInvariantHarness(registry);
        handler = new CredibleBlockGuardHandler(registry, guard, builder);

        bytes4[] memory selectors = new bytes4[](4);
        selectors[0] = CredibleBlockGuardHandler.advanceBlocks.selector;
        selectors[1] = CredibleBlockGuardHandler.markCurrentBlock.selector;
        selectors[2] = CredibleBlockGuardHandler.toggleBypass.selector;
        selectors[3] = CredibleBlockGuardHandler.attemptProtectedCall.selector;
        targetContract(address(handler));
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    function invariantProtectedStateChangesRequireAnAllowedCondition() public view {
        assertEq(handler.unexpectedProtectedCallOutcomes(), 0);
        assertEq(guard.guardedCalls(), handler.expectedGuardedCalls());
    }

    function invariantLastCredibleBlockIsMonotonicAndTracksHighestMark() public view {
        assertTrue(handler.lastCredibleBlockNeverDecreased());
        assertEq(registry.lastCredibleBlock(), handler.highestMarkedBlock());
    }
}
