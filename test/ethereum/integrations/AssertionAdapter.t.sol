// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {Test} from "forge-std/Test.sol";

import {AssertionAdapter} from "../../../src/ethereum/integrations/AssertionAdapter.sol";
import {CredibleRegistry} from "../../../src/ethereum/CredibleRegistry.sol";
import {IAssertionAdapter} from "../../../src/ethereum/integrations/interfaces/IAssertionAdapter.sol";
import {ICredibleRegistry} from "../../../src/ethereum/interfaces/ICredibleRegistry.sol";
import {IInitialProtocolManager} from "../../../src/interfaces/IInitialProtocolManager.sol";

contract AssertionAdapterRegistryMock {
    enum ResponseMode {
        Normal,
        Revert
    }

    mapping(uint256 blockNumber => bool credible) internal _credible;
    uint256 internal _lastCredibleBlock;
    ResponseMode internal _lastBlockMode;
    ResponseMode internal _credibleBlockMode;

    function setCredibleBlock(uint256 blockNumber, bool credible) external {
        _credible[blockNumber] = credible;
    }

    function setLastCredibleBlock(uint256 blockNumber) external {
        _lastCredibleBlock = blockNumber;
    }

    function setLastBlockMode(ResponseMode mode) external {
        _lastBlockMode = mode;
    }

    function setCredibleBlockMode(ResponseMode mode) external {
        _credibleBlockMode = mode;
    }

    function isCredibleBlock() external view returns (bool) {
        ResponseMode mode = _credibleBlockMode;
        if (mode == ResponseMode.Revert) revert("registry isCredibleBlock failed");
        return _credible[block.number];
    }

    function lastCredibleBlock() external view returns (uint256) {
        ResponseMode mode = _lastBlockMode;
        if (mode == ResponseMode.Revert) revert("registry lastCredibleBlock failed");
        return _lastCredibleBlock;
    }
}

contract AssertionAdapterTest is Test {
    uint256 internal constant THRESHOLD = 75;
    uint256 internal constant BASE_BLOCK = 1_000_000;
    address internal constant AUTHORIZED_CALLER = address(0xA11CE);
    address internal constant PROTOCOL_MANAGER = address(0xB0B);
    address internal constant UNAUTHORIZED_CALLER = address(0xBAD);

    AssertionAdapterRegistryMock internal registry;
    AssertionAdapter internal adapter;

    function setUp() public {
        vm.roll(BASE_BLOCK);
        registry = new AssertionAdapterRegistryMock();
        registry.setLastCredibleBlock(BASE_BLOCK - 1);
        adapter =
            new AssertionAdapter(ICredibleRegistry(address(registry)), THRESHOLD, AUTHORIZED_CALLER, PROTOCOL_MANAGER);
    }

    function _check(bool requireCredibleBlock) internal {
        vm.prank(AUTHORIZED_CALLER);
        adapter.check(requireCredibleBlock);
    }

    // ---------------------------------------------------------------------
    // Construction and immutable API
    // ---------------------------------------------------------------------

    function test_constructorStoresImmutableConfiguration() public view {
        IAssertionAdapter asInterface = IAssertionAdapter(address(adapter));

        assertEq(address(asInterface.credibleRegistry()), address(registry));
        assertEq(asInterface.failOpenBlockThreshold(), THRESHOLD);
        assertEq(asInterface.authorizedCaller(), AUTHORIZED_CALLER);
        assertEq(asInterface.initialProtocolManager(), PROTOCOL_MANAGER);
    }

    function test_constructorRejectsZeroRegistry() public {
        vm.expectRevert(AssertionAdapter.ZeroCredibleRegistryAddress.selector);
        new AssertionAdapter(ICredibleRegistry(address(0)), THRESHOLD, AUTHORIZED_CALLER, PROTOCOL_MANAGER);
    }

    function test_constructorRejectsZeroThreshold() public {
        vm.expectRevert(AssertionAdapter.ZeroFailOpenBlockThreshold.selector);
        new AssertionAdapter(ICredibleRegistry(address(registry)), 0, AUTHORIZED_CALLER, PROTOCOL_MANAGER);
    }

    function test_constructorRejectsZeroAuthorizedCaller() public {
        vm.expectRevert(AssertionAdapter.ZeroAuthorizedCaller.selector);
        new AssertionAdapter(ICredibleRegistry(address(registry)), THRESHOLD, address(0), PROTOCOL_MANAGER);
    }

    function test_constructorRejectsZeroInitialProtocolManager() public {
        vm.expectRevert(AssertionAdapter.ZeroInitialProtocolManager.selector);
        new AssertionAdapter(ICredibleRegistry(address(registry)), THRESHOLD, AUTHORIZED_CALLER, address(0));
    }

    function test_constructorRequiresAtLeastOneCredibleBlock() public {
        registry.setLastCredibleBlock(0);

        vm.expectRevert(AssertionAdapter.CredibleRegistryNotReady.selector);
        new AssertionAdapter(ICredibleRegistry(address(registry)), THRESHOLD, AUTHORIZED_CALLER, PROTOCOL_MANAGER);
    }

    function test_constructorBubblesRegistryReadFailure() public {
        registry.setLastBlockMode(AssertionAdapterRegistryMock.ResponseMode.Revert);

        vm.expectRevert("registry lastCredibleBlock failed");
        new AssertionAdapter(ICredibleRegistry(address(registry)), THRESHOLD, AUTHORIZED_CALLER, PROTOCOL_MANAGER);
    }

    function test_initialProtocolManagerConformsToInterface() public view {
        IInitialProtocolManager asInterface = IInitialProtocolManager(address(adapter));
        assertEq(asInterface.initialProtocolManager(), PROTOCOL_MANAGER);
    }

    // ---------------------------------------------------------------------
    // Caller authentication and disabled block gate
    // ---------------------------------------------------------------------

    function test_authorizedCallerCanCheck() public {
        _check(false);
    }

    function test_unauthorizedCallerCannotCheck() public {
        vm.expectRevert(AssertionAdapter.UnauthorizedCaller.selector);
        vm.prank(UNAUTHORIZED_CALLER);
        adapter.check(false);
    }

    function test_checkFalseReturnsEmptyDataAndPerformsNoRegistryReads() public {
        registry.setLastBlockMode(AssertionAdapterRegistryMock.ResponseMode.Revert);
        registry.setCredibleBlockMode(AssertionAdapterRegistryMock.ResponseMode.Revert);

        vm.prank(AUTHORIZED_CALLER);
        (bool success, bytes memory returnData) =
            address(adapter).staticcall(abi.encodeCall(IAssertionAdapter.check, (false)));

        assertTrue(success);
        assertEq(returnData.length, 0);
    }

    // ---------------------------------------------------------------------
    // Enabled block gate
    // ---------------------------------------------------------------------

    function test_simulationWithRealRegistryStillEnforcesPaidExecutionAndCaller() public {
        address[] memory builders = new address[](1);
        builders[0] = address(this);
        CredibleRegistry realRegistry = new CredibleRegistry(address(this), address(this), builders);
        realRegistry.markCurrentBlockCredible(block.timestamp);
        adapter = new AssertionAdapter(realRegistry, THRESHOLD, AUTHORIZED_CALLER, PROTOCOL_MANAGER);
        vm.roll(BASE_BLOCK + 1);

        vm.txGasPrice(0);
        _check(true);
        assertEq(realRegistry.lastCredibleBlock(), BASE_BLOCK);

        vm.expectRevert(AssertionAdapter.UnauthorizedCaller.selector);
        vm.prank(UNAUTHORIZED_CALLER);
        adapter.check(true);

        vm.txGasPrice(1 gwei);
        vm.expectRevert(AssertionAdapter.NonCredibleBlock.selector);
        _check(true);

        realRegistry.markCurrentBlockCredible(block.timestamp);
        _check(true);
    }

    function test_checkTrueSucceedsOnCredibleBlock() public {
        registry.setLastCredibleBlock(block.number);
        registry.setCredibleBlock(block.number, true);

        _check(true);
    }

    function test_checkTrueRejectsNonCredibleBlockInsideLiveWindow() public {
        registry.setLastCredibleBlock(block.number - 1);

        vm.expectRevert(AssertionAdapter.NonCredibleBlock.selector);
        _check(true);
    }

    function test_checkTrueRejectsNonCredibleBlockAtExactThreshold() public {
        registry.setLastCredibleBlock(block.number - THRESHOLD);

        vm.expectRevert(AssertionAdapter.NonCredibleBlock.selector);
        _check(true);
    }

    function test_checkTrueFailsOpenStrictlyAfterThreshold() public {
        registry.setLastCredibleBlock(block.number - (THRESHOLD + 1));
        registry.setCredibleBlockMode(AssertionAdapterRegistryMock.ResponseMode.Revert);

        _check(true);
    }

    function test_checkTrueBubblesLastBlockReadFailure() public {
        registry.setLastBlockMode(AssertionAdapterRegistryMock.ResponseMode.Revert);

        vm.expectRevert("registry lastCredibleBlock failed");
        _check(true);
    }

    function test_checkTrueBubblesCredibilityReadFailure() public {
        registry.setLastCredibleBlock(block.number);
        registry.setCredibleBlockMode(AssertionAdapterRegistryMock.ResponseMode.Revert);

        vm.expectRevert("registry isCredibleBlock failed");
        _check(true);
    }

    function test_checkTrueFailsClosedOnFutureLastCredibleBlock() public {
        uint256 futureBlock = block.number + 1;
        registry.setLastCredibleBlock(futureBlock);
        registry.setCredibleBlock(block.number, true);

        vm.expectRevert(
            abi.encodeWithSelector(AssertionAdapter.FutureLastCredibleBlock.selector, futureBlock, block.number)
        );
        _check(true);
    }
}
