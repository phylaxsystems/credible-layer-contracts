// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {Test} from "forge-std/Test.sol";

import {CredibleBlockGuard} from "../../../src/ethereum/integrations/CredibleBlockGuard.sol";
import {CredibleProxy} from "../../../src/ethereum/integrations/CredibleProxy.sol";
import {CredibleRegistry} from "../../../src/ethereum/CredibleRegistry.sol";
import {ICredibleRegistry} from "../../../src/ethereum/interfaces/ICredibleRegistry.sol";
import {CredibleBlockGuardHarness} from "./CredibleBlockGuard.t.sol";

/// @dev Already-deployed implementation that the CredibleProxy is installed in front of.
contract ProxiedCounter {
    uint256 public count;
    mapping(address => uint256) public callsBy;

    error Boom();

    function increment() external returns (uint256) {
        callsBy[msg.sender]++;
        return ++count;
    }

    function add(uint256 amount) external returns (uint256) {
        count += amount;
        return count;
    }

    function pay() external payable returns (uint256) {
        return msg.value;
    }

    function fail() external pure {
        revert Boom();
    }

    function decrement() external {
        count--;
    }

    receive() external payable {}
}

/// @dev Next version of the implementation, with the same storage layout.
contract ProxiedCounterV2 is ProxiedCounter {
    function version() external pure returns (uint256) {
        return 2;
    }
}

/// @dev Observable implementation state, written only when the empty/short call actually executes.
abstract contract EmptyCallRecorder {
    uint256 public calls;
    address public lastCaller;
    uint256 public lastValue;
    bytes public lastData;

    function _record(bytes memory data) internal {
        calls++;
        lastCaller = msg.sender;
        lastValue = msg.value;
        lastData = data;
    }
}

contract StatefulReceiver is EmptyCallRecorder {
    receive() external payable {
        _record("");
    }
}

contract FallbackOnlyReceiver is EmptyCallRecorder {
    fallback(bytes calldata data) external payable returns (bytes memory) {
        _record(data);
        return abi.encode(msg.value);
    }
}

/// @dev Minimal transparent-style proxy whose upgrade logic lives in the proxy itself.
contract HostProxy {
    bytes32 private constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    address private immutable ADMIN;

    constructor(address implementation, address admin) {
        ADMIN = admin;
        _setImplementation(implementation);
    }

    function _setImplementation(address implementation) private {
        assembly {
            sstore(IMPLEMENTATION_SLOT, implementation)
        }
    }

    fallback() external payable {
        if (msg.sender == ADMIN) {
            _setImplementation(abi.decode(msg.data, (address)));
            return;
        }

        assembly {
            let implementation := sload(IMPLEMENTATION_SLOT)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

contract CredibleProxyTest is Test {
    CredibleRegistry private registry;
    ProxiedCounter private implementation;
    address private hostAddress;
    ProxiedCounter private host;
    CredibleProxy private credibleProxy;
    CredibleBlockGuardHarness private guard;

    address private admin = address(0xA11CE);
    address private builder = address(0xB01D);
    address private hostAdmin = address(0xAD);
    address private proxyAdmin = address(0xC0FFEE);
    address private bypasser = address(0xBABA);
    address private user = address(0xB0B);
    address private resubmitter = address(0xE8E);

    event CredibleCallQueued(address indexed caller, bytes data);
    event CredibleBlockBypassSet(address indexed account, bool bypassed);
    event CredibleProxyImplementationSet(address indexed implementation);
    event GuardedSelectorSet(bytes4 indexed selector, bool guarded);
    event CredibleProxyAdminSet(address indexed admin);
    event QueueNonCredibleCallsSet(bool queueNonCredibleCalls);

    function setUp() public {
        // The registry treats zero-gas-price calls as credible, and Forge defaults to a zero gas price.
        vm.txGasPrice(1 gwei);

        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = builder;
        registry = new CredibleRegistry(admin, admin, initialBuilders);

        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        implementation = new ProxiedCounter();
        hostAddress = address(new HostProxy(address(implementation), hostAdmin));
        host = ProxiedCounter(payable(hostAddress));
        guard = new CredibleBlockGuardHarness(registry);

        credibleProxy = _deploy(false);
        _install(address(credibleProxy));
    }

    // ----- Configuration -----

    function testConstructorStoresConfiguration() public view {
        CredibleProxy proxied = CredibleProxy(payable(hostAddress));
        assertEq(address(proxied.credibleRegistry()), address(registry));
        assertEq(proxied.credibleProxyImplementation(), address(implementation));
        assertEq(proxied.credibleProxyAdmin(), proxyAdmin);
        assertFalse(proxied.queuesNonCredibleCalls());

        bytes4[] memory selectors = proxied.guardedSelectors();
        bytes4[] memory expected = _guardedSelectors();
        assertEq(selectors.length, expected.length);
        for (uint256 i; i < expected.length; ++i) {
            assertEq(selectors[i], expected[i]);
        }
    }

    function testCanGuardManySelectors() public {
        bytes4[] memory selectors = new bytes4[](40);
        for (uint256 i; i < selectors.length; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            selectors[i] = bytes4(uint32(i + 1));
        }
        CredibleProxy proxy = new CredibleProxy(registry, address(implementation), selectors, proxyAdmin, false);

        bytes4[] memory stored = proxy.guardedSelectors();
        assertEq(stored.length, 40);
        for (uint256 i; i < stored.length; ++i) {
            assertEq(stored[i], selectors[i]);
            assertTrue(proxy.isGuardedSelector(selectors[i]));
        }
        assertFalse(proxy.isGuardedSelector(bytes4(uint32(41))));
    }

    function testCannotConstructWithoutGuardedSelectors() public {
        vm.expectRevert(CredibleProxy.NoGuardedSelectors.selector);
        new CredibleProxy(registry, address(implementation), new bytes4[](0), proxyAdmin, false);
    }

    function testConfigurationLivesInProxyStorageNotHost() public {
        vm.prank(proxyAdmin);
        credibleProxy.setCredibleBlockBypass(bypasser, true);
        _markNewCredibleBlock();
        host.increment();

        // The hop's state variables: `_implementation` and `_queueNonCredibleCalls` share slot 0,
        // then `_admin`, then `_guardedIndex`. Bypasses reuse the guard's namespace.
        bytes32 incrementSlot = keccak256(abi.encode(ProxiedCounter.increment.selector, uint256(2)));
        bytes32 bypassSlot = keccak256(abi.encode(bypasser, credibleProxy.CREDIBLE_BLOCK_GUARD_STORAGE_SLOT()));
        assertEq(address(uint160(uint256(vm.load(address(credibleProxy), bytes32(0))))), address(implementation));
        assertEq(address(uint160(uint256(vm.load(address(credibleProxy), bytes32(uint256(1)))))), proxyAdmin);
        assertEq(uint256(vm.load(address(credibleProxy), incrementSlot)), 1);
        assertEq(uint256(vm.load(address(credibleProxy), bypassSlot)), 1);

        // The same slots in the host hold the host's own state, untouched by the hop.
        assertEq(uint256(vm.load(hostAddress, bytes32(0))), 1);
        assertEq(uint256(vm.load(hostAddress, incrementSlot)), 0);
        assertEq(uint256(vm.load(hostAddress, bypassSlot)), 0);

        CredibleProxy proxied = CredibleProxy(payable(hostAddress));
        assertEq(proxied.credibleProxyImplementation(), address(implementation));
        assertTrue(proxied.isGuardedSelector(ProxiedCounter.increment.selector));
        assertFalse(proxied.isGuardedSelector(ProxiedCounter.decrement.selector));
        assertTrue(proxied.isCredibleBlockBypass(bypasser));
    }

    function testCannotConstructWithImplementationWithoutCode() public {
        vm.expectRevert(CredibleProxy.ImplementationHasNoCode.selector);
        new CredibleProxy(registry, address(0x1234), _guardedSelectors(), proxyAdmin, false);
    }

    function testCannotConstructOverGuardedImplementation() public {
        vm.expectRevert(CredibleProxy.ImplementationAlreadyGuarded.selector);
        new CredibleProxy(registry, address(guard), _guardedSelectors(), proxyAdmin, false);
    }

    function testCannotGuardDuplicateSelector() public {
        bytes4[] memory selectors = new bytes4[](3);
        selectors[0] = ProxiedCounter.increment.selector;
        selectors[1] = ProxiedCounter.add.selector;
        selectors[2] = ProxiedCounter.increment.selector;

        vm.expectRevert(
            abi.encodeWithSelector(CredibleProxy.DuplicateGuardedSelector.selector, ProxiedCounter.increment.selector)
        );
        new CredibleProxy(registry, address(implementation), selectors, proxyAdmin, false);
    }

    function testCannotCallProxyDirectly() public {
        vm.expectRevert(CredibleProxy.NotDelegateCall.selector);
        ProxiedCounter(payable(address(credibleProxy))).decrement();
    }

    // ----- Configuration, on the proxy itself -----

    function testAdminSetsImplementationWithoutReinstalling() public {
        _markNewCredibleBlock();
        host.add(3);
        ProxiedCounterV2 implementationV2 = new ProxiedCounterV2();

        vm.expectEmit(true, false, false, false, address(credibleProxy));
        emit CredibleProxyImplementationSet(address(implementationV2));
        vm.prank(proxyAdmin);
        credibleProxy.setCredibleProxyImplementation(address(implementationV2));

        assertEq(_implementationSlot(), address(credibleProxy));
        assertEq(CredibleProxy(payable(hostAddress)).credibleProxyImplementation(), address(implementationV2));
        assertEq(ProxiedCounterV2(payable(hostAddress)).version(), 2);
        assertEq(host.count(), 3);

        vm.roll(block.number + 1);
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        host.increment();
    }

    function testResubmittedQueuedCallUsesCurrentImplementation() public {
        CredibleProxy queueing = _deploy(true);
        _install(address(queueing));
        bytes memory data = abi.encodeCall(ProxiedCounter.add, (3));
        vm.roll(block.number + 1);
        (bool queued,) = hostAddress.call(data);
        assertTrue(queued);

        ProxiedCounterV2 implementationV2 = new ProxiedCounterV2();
        vm.prank(proxyAdmin);
        queueing.setCredibleProxyImplementation(address(implementationV2));
        _markNewCredibleBlock();
        (bool ok,) = hostAddress.call(data);
        assertTrue(ok);

        assertEq(host.count(), 3);
        assertEq(ProxiedCounterV2(payable(hostAddress)).version(), 2);
    }

    function testAdminTogglesQueueMode() public {
        vm.expectEmit(false, false, false, true, address(credibleProxy));
        emit QueueNonCredibleCallsSet(true);
        vm.prank(proxyAdmin);
        credibleProxy.setQueueNonCredibleCalls(true);
        assertTrue(CredibleProxy(payable(hostAddress)).queuesNonCredibleCalls());
        vm.roll(block.number + 1);

        vm.prank(user);
        (bool ok,) = hostAddress.call(abi.encodeCall(ProxiedCounter.add, (3)));
        assertTrue(ok);
        assertEq(host.count(), 0);

        vm.prank(proxyAdmin);
        credibleProxy.setQueueNonCredibleCalls(false);
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        host.add(3);
    }

    function testAdminHandsOverAdmin() public {
        vm.expectEmit(true, false, false, false, address(credibleProxy));
        emit CredibleProxyAdminSet(user);
        vm.prank(proxyAdmin);
        credibleProxy.setCredibleProxyAdmin(user);
        assertEq(CredibleProxy(payable(hostAddress)).credibleProxyAdmin(), user);

        vm.prank(proxyAdmin);
        vm.expectRevert(CredibleProxy.NotCredibleProxyAdmin.selector);
        credibleProxy.setQueueNonCredibleCalls(true);

        // Zero fixes the configuration.
        vm.prank(user);
        credibleProxy.setCredibleProxyAdmin(address(0));
        vm.prank(address(0));
        vm.expectRevert(CredibleProxy.NotCredibleProxyAdmin.selector);
        credibleProxy.setQueueNonCredibleCalls(true);
    }

    function testOnlyAdminCanConfigure() public {
        ProxiedCounterV2 implementationV2 = new ProxiedCounterV2();
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = ProxiedCounter.decrement.selector;

        vm.startPrank(user);
        vm.expectRevert(CredibleProxy.NotCredibleProxyAdmin.selector);
        credibleProxy.setCredibleProxyImplementation(address(implementationV2));
        vm.expectRevert(CredibleProxy.NotCredibleProxyAdmin.selector);
        credibleProxy.setGuardedSelectors(selectors, true);
        vm.expectRevert(CredibleProxy.NotCredibleProxyAdmin.selector);
        credibleProxy.setCredibleBlockBypass(user, true);
        vm.expectRevert(CredibleProxy.NotCredibleProxyAdmin.selector);
        credibleProxy.setQueueNonCredibleCalls(true);
        vm.expectRevert(CredibleProxy.NotCredibleProxyAdmin.selector);
        credibleProxy.setCredibleProxyAdmin(user);
        vm.stopPrank();
    }

    /// @dev Through the host the call would run in the host's storage, so it is rejected even for the
    /// admin.
    function testCannotConfigureThroughHost() public {
        ProxiedCounterV2 implementationV2 = new ProxiedCounterV2();
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = ProxiedCounter.decrement.selector;
        CredibleProxy proxied = CredibleProxy(payable(hostAddress));

        vm.startPrank(proxyAdmin);
        vm.expectRevert(CredibleProxy.UnexpectedDelegateCall.selector);
        proxied.setCredibleProxyImplementation(address(implementationV2));
        vm.expectRevert(CredibleProxy.UnexpectedDelegateCall.selector);
        proxied.setGuardedSelectors(selectors, true);
        vm.expectRevert(CredibleProxy.UnexpectedDelegateCall.selector);
        proxied.setCredibleBlockBypass(user, true);
        vm.expectRevert(CredibleProxy.UnexpectedDelegateCall.selector);
        proxied.setQueueNonCredibleCalls(true);
        vm.expectRevert(CredibleProxy.UnexpectedDelegateCall.selector);
        proxied.setCredibleProxyAdmin(user);
        vm.stopPrank();
    }

    function testZeroAdminFixesConfiguration() public {
        CredibleProxy fixedProxy =
            new CredibleProxy(registry, address(implementation), _guardedSelectors(), address(0), false);

        vm.prank(address(0));
        vm.expectRevert(CredibleProxy.NotCredibleProxyAdmin.selector);
        fixedProxy.setCredibleBlockBypass(user, true);
    }

    function testSetImplementationValidatesTarget() public {
        vm.startPrank(proxyAdmin);
        vm.expectRevert(CredibleProxy.ImplementationHasNoCode.selector);
        credibleProxy.setCredibleProxyImplementation(address(0x1234));
        vm.expectRevert(CredibleProxy.ImplementationAlreadyGuarded.selector);
        credibleProxy.setCredibleProxyImplementation(address(guard));
        vm.expectRevert(CredibleProxy.ImplementationAlreadyGuarded.selector);
        credibleProxy.setCredibleProxyImplementation(address(credibleProxy));
        vm.stopPrank();

        assertEq(credibleProxy.credibleProxyImplementation(), address(implementation));
    }

    function testAdminAddsAndRemovesGuardedSelectors() public {
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = ProxiedCounter.decrement.selector;
        vm.expectEmit(true, false, false, true, address(credibleProxy));
        emit GuardedSelectorSet(ProxiedCounter.decrement.selector, true);
        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, true);

        selectors[0] = ProxiedCounter.increment.selector;
        vm.expectEmit(true, false, false, true, address(credibleProxy));
        emit GuardedSelectorSet(ProxiedCounter.increment.selector, false);
        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, false);

        // Removing the first selector moves the last one into its place.
        bytes4[] memory stored = CredibleProxy(payable(hostAddress)).guardedSelectors();
        assertEq(stored.length, 4);
        assertEq(stored[0], ProxiedCounter.decrement.selector);
        assertEq(stored[1], ProxiedCounter.add.selector);
        assertEq(stored[2], ProxiedCounter.pay.selector);
        assertEq(stored[3], ProxiedCounter.fail.selector);

        vm.roll(block.number + 1);
        assertEq(host.increment(), 1);
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        host.decrement();
    }

    function testCanRemoveLastGuardedSelectorAndReAdd() public {
        bytes4[] memory selectors = new bytes4[](2);
        selectors[0] = ProxiedCounter.fail.selector;
        selectors[1] = ProxiedCounter.add.selector;
        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, false);

        bytes4[] memory stored = credibleProxy.guardedSelectors();
        assertEq(stored.length, 2);
        assertEq(stored[0], ProxiedCounter.increment.selector);
        assertEq(stored[1], ProxiedCounter.pay.selector);
        assertFalse(credibleProxy.isGuardedSelector(ProxiedCounter.add.selector));

        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, true);
        assertTrue(credibleProxy.isGuardedSelector(ProxiedCounter.add.selector));
        assertEq(credibleProxy.guardedSelectors().length, 4);
    }

    function testSetGuardedSelectorsValidatesSelectors() public {
        bytes4[] memory selectors = new bytes4[](1);
        vm.startPrank(proxyAdmin);

        selectors[0] = ProxiedCounter.increment.selector;
        vm.expectRevert(
            abi.encodeWithSelector(CredibleProxy.DuplicateGuardedSelector.selector, ProxiedCounter.increment.selector)
        );
        credibleProxy.setGuardedSelectors(selectors, true);

        selectors[0] = ProxiedCounter.decrement.selector;
        vm.expectRevert(CredibleProxy.NotGuardedSelector.selector);
        credibleProxy.setGuardedSelectors(selectors, false);
        vm.stopPrank();
    }

    // ----- Forwarding -----

    function testGuardedCallForwardsReturnDataInCredibleBlock() public {
        _markNewCredibleBlock();

        vm.prank(user);
        assertEq(host.increment(), 1);
        assertEq(host.add(4), 5);
        assertEq(host.callsBy(user), 1);
    }

    function testGuardedCallBubblesImplementationRevert() public {
        _markNewCredibleBlock();

        vm.expectRevert(ProxiedCounter.Boom.selector);
        host.fail();
    }

    function testGuardedPayableCallForwardsValue() public {
        _markNewCredibleBlock();

        assertEq(host.pay{value: 1 ether}(), 1 ether);
        assertEq(hostAddress.balance, 1 ether);
    }

    function testUnguardedCallsForwardOutsideCredibleBlock() public {
        _markNewCredibleBlock();
        host.add(2);
        vm.roll(block.number + 1);

        host.decrement();
        assertEq(host.count(), 1);
        assertFalse(registry.isCredibleBlock());
    }

    function testPlainEtherTransferForwardsToImplementationReceive() public {
        vm.roll(block.number + 1);

        (bool ok,) = hostAddress.call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(hostAddress.balance, 1 ether);
    }

    // Fuzz receive/fallback-only implementations, selector zero on/off, queue mode on/off, and
    // zero/nonzero value in each state, through real host proxies and the real registry.
    enum EmptyCallBlockState {
        Credible,
        LiveUnmarked,
        Threshold,
        Stale,
        Bypassed
    }

    function testFuzzEmptyCalldataPolicyInCredibleBlock(uint8 flags) public {
        _checkEmptyCalldataPolicy(EmptyCallBlockState.Credible, flags);
    }

    function testFuzzEmptyCalldataPolicyInLiveUnmarkedBlock(uint8 flags) public {
        _checkEmptyCalldataPolicy(EmptyCallBlockState.LiveUnmarked, flags);
    }

    function testFuzzEmptyCalldataPolicyAtFailOpenThreshold(uint8 flags) public {
        _checkEmptyCalldataPolicy(EmptyCallBlockState.Threshold, flags);
    }

    function testFuzzEmptyCalldataPolicyWithStaleBuilders(uint8 flags) public {
        _checkEmptyCalldataPolicy(EmptyCallBlockState.Stale, flags);
    }

    function testFuzzEmptyCalldataPolicyWithBypassedCaller(uint8 flags) public {
        _checkEmptyCalldataPolicy(EmptyCallBlockState.Bypassed, flags);
    }

    function testFuzzEmptyCalldataPolicyCanBeEnabledAndRemoved(bool fallbackOnly, bool queue) public {
        EmptyCallRecorder recorder = _setEmptyCallImplementation(fallbackOnly);
        vm.prank(proxyAdmin);
        credibleProxy.setQueueNonCredibleCalls(queue);
        vm.roll(block.number + 1);

        (bool ok,) = hostAddress.call("");
        assertTrue(ok);
        assertEq(recorder.calls(), 1);

        bytes4[] memory selectors = new bytes4[](1);
        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, true);
        assertTrue(CredibleProxy(payable(hostAddress)).isGuardedSelector(bytes4(0)));

        if (queue) {
            vm.expectEmit(true, false, false, true, hostAddress);
            emit CredibleCallQueued(address(this), "");
        }
        bytes memory result;
        (ok, result) = hostAddress.call("");
        assertEq(ok, queue);
        assertEq(result, queue ? bytes("") : abi.encodeWithSelector(CredibleBlockGuard.NonCredibleBlock.selector));
        assertEq(recorder.calls(), 1);

        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, false);
        assertFalse(CredibleProxy(payable(hostAddress)).isGuardedSelector(bytes4(0)));
        (ok,) = hostAddress.call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(recorder.calls(), 2);
        assertEq(recorder.lastValue(), 1 ether);
        assertEq(hostAddress.balance, 1 ether);
    }

    function testZeroSelectorSharesPolicyWithZeroPaddedShortCalldata() public {
        EmptyCallRecorder recorder = _setEmptyCallImplementation(true);
        bytes4[] memory selectors = new bytes4[](1);
        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, true);
        vm.roll(block.number + 1);

        // Empty calldata, one to three zero bytes, and the full zero selector share a route.
        for (uint256 length; length <= 4; ++length) {
            bytes memory data = new bytes(length);
            (bool ok, bytes memory result) = hostAddress.call(data);
            assertFalse(ok);
            assertEq(result, abi.encodeWithSelector(CredibleBlockGuard.NonCredibleBlock.selector));
        }
        assertEq(recorder.calls(), 0);

        // A short nonzero selector is not in that bucket, and still reaches the fallback unchanged.
        (bool forwarded,) = hostAddress.call(hex"01");
        assertTrue(forwarded);
        assertEq(recorder.lastData(), hex"01");

        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, false);
        for (uint256 length; length <= 4; ++length) {
            bytes memory data = new bytes(length);
            (bool ok,) = hostAddress.call(data);
            assertTrue(ok);
            assertEq(recorder.lastData(), data);
        }
        assertEq(recorder.calls(), 6);
    }

    function testEmptyCalldataCannotCallHopDirectly() public {
        (bool ok, bytes memory result) = address(credibleProxy).call("");
        assertFalse(ok);
        assertEq(result, abi.encodeWithSelector(CredibleProxy.NotDelegateCall.selector));
    }

    function testShortCalldataIsForwardedUnguarded() public {
        vm.roll(block.number + 1);

        // Fewer than four bytes never selects a function, so the implementation's dispatcher decides
        // and reverts without data rather than the proxy reverting with NonCredibleBlock.
        (bool ok, bytes memory result) = hostAddress.call(hex"d0");
        assertFalse(ok);
        assertEq(result.length, 0);
    }

    function testProxyKeepsNoSequentialStorageInHost() public {
        _markNewCredibleBlock();
        host.increment();

        assertEq(uint256(vm.load(hostAddress, bytes32(0))), 1);
    }

    function testUninstallRestoresOriginalBehaviour() public {
        vm.roll(block.number + 1);
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        host.increment();

        _install(address(implementation));
        assertEq(host.increment(), 1);
    }

    // ----- Parity with CredibleBlockGuard -----

    function testCannotConstructWithZeroRegistryAddress() public {
        vm.expectRevert(CredibleBlockGuard.ZeroCredibleRegistryAddress.selector);
        new CredibleProxy(
            ICredibleRegistry(address(0)), address(implementation), _guardedSelectors(), proxyAdmin, false
        );
    }

    function testCannotConstructBeforeRegistryMarksFirstCredibleBlock() public {
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = builder;
        CredibleRegistry unreadyRegistry = new CredibleRegistry(admin, admin, initialBuilders);

        vm.expectRevert(CredibleBlockGuard.CredibleRegistryNotReady.selector);
        new CredibleProxy(unreadyRegistry, address(implementation), _guardedSelectors(), proxyAdmin, false);
    }

    function testDefaultFailOpenBlockThresholdIsTen() public view {
        assertEq(CredibleProxy(payable(hostAddress)).failOpenBlockThreshold(), guard.failOpenBlockThreshold());
    }

    function testGuardedCallRevertsOutsideCredibleBlockWithinThreshold() public {
        vm.roll(block.number + 1);

        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        host.increment();
    }

    function testGuardedCallRevertsAtFailOpenThresholdBoundary() public {
        vm.roll(block.number + 10);

        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        host.increment();
    }

    function testGuardedCallFailsOpenAfterThreshold() public {
        vm.roll(block.number + 11);

        assertEq(host.increment(), 1);
        assertTrue(CredibleProxy(payable(hostAddress)).failOpenActive());
    }

    function testBypassedCallerPassesOutsideCredibleBlock() public {
        vm.expectEmit(true, false, false, true, address(credibleProxy));
        emit CredibleBlockBypassSet(bypasser, true);
        vm.prank(proxyAdmin);
        credibleProxy.setCredibleBlockBypass(bypasser, true);
        vm.roll(block.number + 1);

        vm.prank(bypasser);
        assertEq(host.increment(), 1);

        vm.prank(user);
        vm.expectRevert(CredibleBlockGuard.NonCredibleBlock.selector);
        host.increment();
    }

    function testIsCurrentBlockAllowedReportsDecisionThroughHost() public {
        CredibleProxy proxied = CredibleProxy(payable(hostAddress));
        vm.prank(proxyAdmin);
        credibleProxy.setCredibleBlockBypass(bypasser, true);
        vm.roll(block.number + 1);

        assertFalse(proxied.isCurrentBlockAllowed());
        vm.prank(bypasser);
        assertTrue(proxied.isCurrentBlockAllowed());
    }

    function testCannotBypassZeroAddress() public {
        vm.prank(proxyAdmin);
        vm.expectRevert(CredibleBlockGuard.ZeroBypassAddress.selector);
        credibleProxy.setCredibleBlockBypass(address(0), true);
    }

    /// @dev Drives the guard and the proxied host through the same state and expects the same result.
    function testFuzzGuardedCallMatchesGuard(uint256 rawGap, bool markCurrent, bool bypassed) public {
        uint256 gap = bound(rawGap, 0, 30);
        if (bypassed) {
            guard.setCredibleBlockBypass(user, true);
            vm.prank(proxyAdmin);
            credibleProxy.setCredibleBlockBypass(user, true);
        }

        vm.roll(block.number + gap);
        if (markCurrent && gap != 0) {
            _markCurrentBlock();
        }

        vm.prank(user);
        (bool guardOk, bytes memory guardResult) =
            address(guard).call(abi.encodeCall(CredibleBlockGuardHarness.guardedCall, ()));
        vm.prank(user);
        (bool proxyOk, bytes memory proxyResult) = hostAddress.call(abi.encodeCall(ProxiedCounter.increment, ()));

        assertEq(proxyOk, guardOk);
        if (!guardOk) {
            assertEq(proxyResult, guardResult);
        }
    }

    // ----- Queue mode -----

    function testQueueModeEmitsCalldataInsteadOfReverting() public {
        _install(address(_deploy(true)));
        vm.roll(block.number + 1);

        bytes memory data = abi.encodeCall(ProxiedCounter.add, (3));
        vm.expectEmit(true, false, false, true, hostAddress);
        emit CredibleCallQueued(user, data);
        vm.prank(user);
        (bool ok, bytes memory result) = hostAddress.call(data);

        assertTrue(ok);
        assertEq(result.length, 0);
        assertEq(host.count(), 0);
    }

    function testQueueModeRunsGuardedCallsDirectlyInCredibleBlock() public {
        _install(address(_deploy(true)));
        _markNewCredibleBlock();

        vm.recordLogs();
        assertEq(host.add(3), 3);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function testQueueModeRejectsValue() public {
        _install(address(_deploy(true)));
        vm.roll(block.number + 1);

        vm.expectRevert(CredibleProxy.QueuedCallWithValue.selector);
        host.pay{value: 1}();
    }

    function testResubmittedQueuedCallRunsInCredibleBlock() public {
        _install(address(_deploy(true)));
        bytes memory data = abi.encodeCall(ProxiedCounter.add, (3));
        vm.roll(block.number + 1);
        (bool queued,) = hostAddress.call(data);
        assertTrue(queued);
        assertEq(host.count(), 0);

        _markNewCredibleBlock();
        vm.recordLogs();
        (bool ok, bytes memory result) = hostAddress.call(data);

        assertTrue(ok);
        assertEq(abi.decode(result, (uint256)), 3);
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(host.count(), 3);
    }

    /// @dev The documented footgun: a queued call runs with the resubmitter as msg.sender.
    function testResubmittedQueuedCallRunsAsResubmitter() public {
        _install(address(_deploy(true)));
        bytes memory data = abi.encodeCall(ProxiedCounter.increment, ());
        vm.roll(block.number + 1);
        vm.prank(user);
        (bool queued,) = hostAddress.call(data);
        assertTrue(queued);

        _markNewCredibleBlock();
        vm.prank(resubmitter);
        (bool ok,) = hostAddress.call(data);
        assertTrue(ok);

        assertEq(host.callsBy(user), 0);
        assertEq(host.callsBy(resubmitter), 1);
    }

    /// @dev Regression: guarding one of the hop's own selectors must not open a path from the host to
    /// an implementation function with that selector. The hop answers the call in every mode.
    function testGuardingHopSelectorHasNoEffect() public {
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = CredibleProxy.setQueueNonCredibleCalls.selector;
        vm.prank(proxyAdmin);
        credibleProxy.setGuardedSelectors(selectors, true);
        vm.prank(proxyAdmin);
        credibleProxy.setQueueNonCredibleCalls(true);

        vm.roll(block.number + 1);
        vm.expectRevert(CredibleProxy.UnexpectedDelegateCall.selector);
        CredibleProxy(payable(hostAddress)).setQueueNonCredibleCalls(false);

        _markNewCredibleBlock();
        vm.expectRevert(CredibleProxy.UnexpectedDelegateCall.selector);
        CredibleProxy(payable(hostAddress)).setQueueNonCredibleCalls(false);
    }

    // ----- Helpers -----

    function _setEmptyCallImplementation(bool fallbackOnly) private returns (EmptyCallRecorder) {
        address target = fallbackOnly ? address(new FallbackOnlyReceiver()) : address(new StatefulReceiver());
        vm.prank(proxyAdmin);
        credibleProxy.setCredibleProxyImplementation(target);
        return EmptyCallRecorder(hostAddress);
    }

    function _checkEmptyCalldataPolicy(EmptyCallBlockState state, uint8 flags) private {
        // The low four bits select the 16 combinations independently.
        bool fallbackOnly = flags & 1 != 0;
        bool guarded = flags & 2 != 0;
        bool queue = flags & 4 != 0;
        uint256 value = flags & 8 != 0 ? 1 ether : 0;
        address target = fallbackOnly ? address(new FallbackOnlyReceiver()) : address(new StatefulReceiver());
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = guarded ? bytes4(0) : ProxiedCounter.increment.selector;
        CredibleProxy hop = new CredibleProxy(registry, target, selectors, proxyAdmin, queue);
        address endpoint = address(new HostProxy(address(hop), hostAdmin));
        EmptyCallRecorder recorder = EmptyCallRecorder(endpoint);

        uint256 gap = state == EmptyCallBlockState.Credible ? 0 : 1;
        if (state == EmptyCallBlockState.Threshold) gap = 10;
        if (state == EmptyCallBlockState.Stale) gap = 11;
        vm.roll(registry.lastCredibleBlock() + gap);
        if (state == EmptyCallBlockState.Bypassed) {
            vm.prank(proxyAdmin);
            hop.setCredibleBlockBypass(user, true);
        }

        bool blocked = guarded && (state == EmptyCallBlockState.LiveUnmarked || state == EmptyCallBlockState.Threshold);
        bool queued = blocked && queue && value == 0;
        if (queued) {
            vm.expectEmit(true, false, false, true, endpoint);
            emit CredibleCallQueued(user, "");
        }
        vm.deal(user, value);
        vm.recordLogs();
        vm.prank(user);
        (bool ok, bytes memory result) = endpoint.call{value: value}("");
        assertEq(vm.getRecordedLogs().length, queued ? 1 : 0);
        assertEq(ok, !blocked || queued);
        if (blocked) {
            assertEq(recorder.calls(), 0);
            assertEq(endpoint.balance, 0);
            assertEq(user.balance, value);
            if (queued) {
                assertEq(result.length, 0);
            } else {
                assertEq(
                    result,
                    abi.encodeWithSelector(
                        queue
                            ? CredibleProxy.QueuedCallWithValue.selector
                            : CredibleBlockGuard.NonCredibleBlock.selector
                    )
                );
            }
        } else {
            assertEq(recorder.calls(), 1);
            assertEq(recorder.lastCaller(), user);
            assertEq(recorder.lastValue(), value);
            assertEq(recorder.lastData(), bytes(""));
            assertEq(endpoint.balance, value);
            assertEq(user.balance, 0);
            assertEq(result, fallbackOnly ? abi.encode(value) : bytes(""));
        }
        assertEq(EmptyCallRecorder(target).calls(), 0);
        assertEq(address(hop).balance, 0);
    }

    function _guardedSelectors() private pure returns (bytes4[] memory selectors) {
        selectors = new bytes4[](4);
        selectors[0] = ProxiedCounter.increment.selector;
        selectors[1] = ProxiedCounter.add.selector;
        selectors[2] = ProxiedCounter.pay.selector;
        selectors[3] = ProxiedCounter.fail.selector;
    }

    function _deploy(bool queueNonCredibleCalls) private returns (CredibleProxy) {
        return
            new CredibleProxy(registry, address(implementation), _guardedSelectors(), proxyAdmin, queueNonCredibleCalls);
    }

    function _install(address target) private {
        vm.prank(hostAdmin);
        (bool ok,) = hostAddress.call(abi.encode(target));
        assertTrue(ok);
    }

    function _implementationSlot() private view returns (address) {
        return address(
            uint160(uint256(vm.load(hostAddress, 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc)))
        );
    }

    function _markNewCredibleBlock() private {
        vm.roll(block.number + 1);
        _markCurrentBlock();
    }

    function _markCurrentBlock() private {
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);
    }
}
