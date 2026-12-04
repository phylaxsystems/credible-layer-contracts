// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {IAccessControl} from "@openzeppelin-v5.6.1/contracts/access/IAccessControl.sol";
import {TimelockController} from "@openzeppelin-v5.6.1/contracts/governance/TimelockController.sol";
import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {CredibleRegistry} from "../../src/ethereum/CredibleRegistry.sol";
import {ICredibleRegistry} from "../../src/ethereum/interfaces/ICredibleRegistry.sol";

contract CredibleRegistryTest is Test {
    CredibleRegistry private registry;
    TimelockController private timelock;

    address private admin = address(0xA11CE);
    address private guardian = address(0x6A7D1A);
    address private initialBuilder = address(0x1B01D);
    address private builder = address(0xB01D);
    address private other = address(0xB0B);

    bytes32 private constant CALL_SCHEDULED_TOPIC =
        keccak256("CallScheduled(bytes32,uint256,address,uint256,bytes,bytes32,uint256)");
    bytes32 private constant BUILDER_WHITELISTED_TOPIC = keccak256("BuilderWhitelisted(address)");
    bytes32 private constant BUILDER_DEWHITELISTED_TOPIC = keccak256("BuilderDewhitelisted(address)");

    function setUp() public {
        // Use paid execution by default; simulation tests explicitly select zero gas price.
        vm.txGasPrice(1 gwei);
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = initialBuilder;
        registry = new CredibleRegistry(admin, guardian, initialBuilders);
        timelock = registry.timelock();
    }

    // --- Configuration ---

    function testConstructorGrantsDefaultAdminRoleAndDeploysTimelock() public view {
        assertTrue(registry.hasRole(registry.DEFAULT_ADMIN_ROLE(), admin));
        assertFalse(registry.hasRole(registry.DEFAULT_ADMIN_ROLE(), other));
        assertNotEq(address(timelock), address(0));
        assertNotEq(address(timelock), address(registry));
        assertTrue(registry.hasRole(registry.GUARDIAN_ROLE(), guardian));
        assertTrue(_isBuilder(initialBuilder));
    }

    function testCredibleBuilderRoleUsesAccessControl() public view {
        assertEq(registry.CREDIBLE_BUILDER_ROLE(), keccak256("CREDIBLE_BUILDER_ROLE"));
        assertEq(registry.getRoleAdmin(registry.CREDIBLE_BUILDER_ROLE()), registry.DEFAULT_ADMIN_ROLE());
    }

    function testConstructorGrantsMechanicalRolesOnlyToRegistry() public view {
        address registryAddress = address(registry);

        assertTrue(timelock.hasRole(timelock.PROPOSER_ROLE(), registryAddress));
        assertTrue(timelock.hasRole(timelock.CANCELLER_ROLE(), registryAddress));
        assertTrue(timelock.hasRole(timelock.EXECUTOR_ROLE(), registryAddress));

        assertFalse(timelock.hasRole(timelock.PROPOSER_ROLE(), admin));
        assertFalse(timelock.hasRole(timelock.CANCELLER_ROLE(), admin));
        assertFalse(timelock.hasRole(timelock.EXECUTOR_ROLE(), admin));

        assertFalse(timelock.hasRole(timelock.PROPOSER_ROLE(), address(0)));
        assertFalse(timelock.hasRole(timelock.CANCELLER_ROLE(), address(0)));
        assertFalse(timelock.hasRole(timelock.EXECUTOR_ROLE(), address(0)));
    }

    function testTimelockIsSelfAdministeredWithoutExternalAdmin() public view {
        assertTrue(timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), address(timelock)));
        assertFalse(timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), address(registry)));
        assertFalse(timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), admin));
        assertFalse(timelock.hasRole(timelock.DEFAULT_ADMIN_ROLE(), address(0)));
    }

    function testTimelockStartsWithSevenDayDelay() public view {
        assertEq(timelock.getMinDelay(), 7 days);
        assertEq(registry.MIN_TIMELOCK_DELAY(), 7 days);
        assertEq(registry.MAX_TIMELOCK_DELAY(), 365 days);
    }

    function testConstructorRejectsZeroAdmin() public {
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = initialBuilder;

        vm.expectRevert(CredibleRegistry.ZeroAdminAddress.selector);
        new CredibleRegistry(address(0), guardian, initialBuilders);
    }

    function testConstructorRejectsZeroGuardian() public {
        address[] memory initialBuilders = new address[](1);
        initialBuilders[0] = initialBuilder;

        vm.expectRevert(CredibleRegistry.ZeroGuardianAddress.selector);
        new CredibleRegistry(admin, address(0), initialBuilders);
    }

    function testConstructorRequiresInitialBuilder() public {
        address[] memory initialBuilders = new address[](0);

        vm.expectRevert(CredibleRegistry.NoInitialBuilders.selector);
        new CredibleRegistry(admin, guardian, initialBuilders);
    }

    function testLastCredibleBlockDefaultsToZero() public view {
        assertEq(registry.lastCredibleBlock(), 0);
        assertFalse(registry.isCredibleBlock());
    }

    function testLastCredibleBlockSlotUsesERC7201Namespace() public view {
        bytes32 expectedSlot = bytes32(
            uint256(keccak256(abi.encode(uint256(keccak256("phylax.storage.CredibleRegistry")) - 1))) & ~uint256(0xff)
        );

        assertEq(registry.LAST_CREDIBLE_BLOCK_SLOT(), expectedSlot);
    }

    // --- Access control ---

    function testCallbacksRejectCallsOutsideTimelock() public {
        vm.expectRevert(CredibleRegistry.CallerNotTimelock.selector);
        vm.prank(admin);
        registry.whitelistBuilder(builder);

        vm.expectRevert(CredibleRegistry.CallerNotTimelock.selector);
        vm.prank(admin);
        registry.dewhitelistBuilder(builder);
    }

    function testAccountWithoutDefaultAdminRoleCannotScheduleOperations() public {
        _assertMissingDefaultAdminRole(abi.encodeCall(registry.scheduleWhitelistBuilder, (builder)));
        _assertMissingDefaultAdminRole(abi.encodeCall(registry.scheduleDewhitelistBuilder, (builder)));
        _assertMissingDefaultAdminRole(abi.encodeCall(registry.scheduleDelayUpdate, (1 days)));
    }

    function testAccountWithoutGuardianRoleCannotCancelOperations() public {
        _assertMissingGuardianRole(abi.encodeCall(registry.cancelWhitelistBuilder, (builder)));
        _assertMissingGuardianRole(abi.encodeCall(registry.cancelDewhitelistBuilder, (builder)));
        _assertMissingGuardianRole(abi.encodeCall(registry.cancelDelayUpdate, (1 days)));
    }

    function testGuardianRoleIsAdministeredByDefaultAdmin() public view {
        assertEq(registry.getRoleAdmin(registry.GUARDIAN_ROLE()), registry.DEFAULT_ADMIN_ROLE());
    }

    function testGuardianCannotGrantOrRevokeGuardianRole() public {
        bytes32 guardianRole = registry.GUARDIAN_ROLE();
        bytes32 defaultAdminRole = registry.DEFAULT_ADMIN_ROLE();

        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, guardian, defaultAdminRole)
        );
        vm.prank(guardian);
        registry.grantRole(guardianRole, other);

        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, guardian, defaultAdminRole)
        );
        vm.prank(guardian);
        registry.revokeRole(guardianRole, guardian);

        assertTrue(registry.hasRole(guardianRole, guardian));
        assertFalse(registry.hasRole(guardianRole, other));
    }

    function testDefaultAdminCanGrantAndRevokeGuardianRole() public {
        bytes32 guardianRole = registry.GUARDIAN_ROLE();

        vm.prank(admin);
        registry.grantRole(guardianRole, other);
        assertTrue(registry.hasRole(guardianRole, other));

        vm.prank(admin);
        registry.revokeRole(guardianRole, other);
        assertFalse(registry.hasRole(guardianRole, other));
    }

    function testDefaultAdminCanReplaceLostOrCompromisedGuardian() public {
        bytes32 guardianRole = registry.GUARDIAN_ROLE();

        vm.startPrank(admin);
        registry.grantRole(guardianRole, other);
        registry.revokeRole(guardianRole, guardian);
        vm.stopPrank();

        assertTrue(registry.hasRole(guardianRole, other));
        assertFalse(registry.hasRole(guardianRole, guardian));
    }

    function testBuilderRoleCannotBeGrantedDirectly() public {
        bytes32 builderRole = registry.CREDIBLE_BUILDER_ROLE();

        vm.expectRevert(abi.encodeWithSelector(CredibleRegistry.RoleManagedByTimelock.selector, builderRole));
        vm.prank(admin);
        registry.grantRole(builderRole, builder);

        assertFalse(_isBuilder(builder));
    }

    function testBuilderRoleCannotBeRevokedDirectly() public {
        _whitelist(builder);
        bytes32 builderRole = registry.CREDIBLE_BUILDER_ROLE();

        vm.expectRevert(abi.encodeWithSelector(CredibleRegistry.RoleManagedByTimelock.selector, builderRole));
        vm.prank(admin);
        registry.revokeRole(builderRole, builder);

        assertTrue(_isBuilder(builder));
    }

    function testBuilderRoleCannotBeRenouncedDirectly() public {
        _whitelist(builder);
        bytes32 builderRole = registry.CREDIBLE_BUILDER_ROLE();

        vm.expectRevert(abi.encodeWithSelector(CredibleRegistry.RoleManagedByTimelock.selector, builderRole));
        vm.prank(builder);
        registry.renounceRole(builderRole, builder);

        assertTrue(_isBuilder(builder));
    }

    function testDefaultAdminCanDelegateWrapperAuthorityWithoutBypassingTimelock() public {
        bytes32 defaultAdminRole = registry.DEFAULT_ADMIN_ROLE();

        vm.prank(admin);
        registry.grantRole(defaultAdminRole, other);

        assertTrue(registry.hasRole(defaultAdminRole, other));

        vm.prank(other);
        registry.scheduleWhitelistBuilder(builder);

        assertFalse(_isBuilder(builder));
    }

    function testTimelockRejectsDirectScheduleFromRegistryAdmin() public {
        bytes memory data = _whitelistCalldata(builder);
        bytes32 proposerRole = timelock.PROPOSER_ROLE();

        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, proposerRole)
        );
        vm.prank(admin);
        timelock.schedule(address(registry), 0, data, bytes32(0), bytes32(uint256(1)), 7 days);
    }

    // --- Whitelist lifecycle ---

    function testWhitelistRequiresSevenDayTimelock() public {
        bytes32 id = _scheduleWhitelistAndGetId(builder);

        assertNotEq(id, bytes32(0));
        assertFalse(timelock.isOperationReady(id));
        assertTrue(timelock.isOperationPending(id));
        assertFalse(_isBuilder(builder));

        vm.expectRevert(
            abi.encodeWithSelector(
                TimelockController.TimelockUnexpectedOperationState.selector,
                id,
                _bitmap(TimelockController.OperationState.Ready)
            )
        );
        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);

        // The pre-external-call salt deletion is reverted along with the failed timelock call.
        assertTrue(timelock.isOperationPending(id));

        vm.warp(block.timestamp + 7 days);
        assertTrue(timelock.isOperationReady(id));

        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);

        assertTrue(_isBuilder(builder));
        assertTrue(timelock.isOperationDone(id));

        vm.expectRevert(
            abi.encodeWithSelector(
                CredibleRegistry.NoPendingOperation.selector,
                _operationKey(address(registry), _whitelistCalldata(builder))
            )
        );
        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);
    }

    function testExecuteWhitelistOneSecondEarlyReverts() public {
        bytes32 id = _scheduleWhitelistAndGetId(builder);

        vm.warp(block.timestamp + 7 days - 1);

        vm.expectRevert(
            abi.encodeWithSelector(
                TimelockController.TimelockUnexpectedOperationState.selector,
                id,
                _bitmap(TimelockController.OperationState.Ready)
            )
        );
        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);

        assertFalse(_isBuilder(builder));
        assertTrue(timelock.isOperationPending(id));
    }

    function testWhitelistingZeroAddressRevertsOnScheduleWithoutCreatingOperation() public {
        vm.recordLogs();
        vm.expectRevert(CredibleRegistry.ZeroBuilderAddress.selector);
        vm.prank(admin);
        registry.scheduleWhitelistBuilder(address(0));

        assertEq(vm.getRecordedLogs().length, 0);

        bytes32 id = timelock.hashOperation(
            address(registry), 0, _whitelistCalldata(address(0)), bytes32(0), bytes32(uint256(1))
        );
        assertFalse(timelock.isOperation(id));
    }

    // --- Dewhitelist lifecycle ---

    function testDewhitelistRequiresSevenDayTimelock() public {
        _whitelist(builder);
        bytes32 id = _scheduleDewhitelistAndGetId(builder);

        assertNotEq(id, bytes32(0));
        assertFalse(timelock.isOperationReady(id));
        assertTrue(_isBuilder(builder));

        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDewhitelistBuilder(builder);

        assertFalse(_isBuilder(builder));
        assertTrue(timelock.isOperationDone(id));
    }

    function testBuilderCanBeRewhitelistedAfterRemoval() public {
        bytes32 firstWhitelistId = _scheduleWhitelistAndGetId(builder);
        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);

        vm.prank(admin);
        registry.scheduleDewhitelistBuilder(builder);
        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDewhitelistBuilder(builder);
        assertFalse(_isBuilder(builder));

        bytes32 secondWhitelistId = _scheduleWhitelistAndGetId(builder);

        assertNotEq(secondWhitelistId, firstWhitelistId);

        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);

        assertTrue(_isBuilder(builder));
        assertTrue(timelock.isOperationDone(firstWhitelistId));
        assertTrue(timelock.isOperationDone(secondWhitelistId));
    }

    function testRedundantWhitelistDoesNotEmitBuilderWhitelisted() public {
        _whitelist(builder);
        _scheduleWhitelistAndGetId(builder);
        vm.warp(block.timestamp + 7 days);

        vm.recordLogs();
        vm.prank(other);
        registry.executeWhitelistBuilder(builder);

        assertFalse(_recordedLogsContain(BUILDER_WHITELISTED_TOPIC));
    }

    function testRedundantDewhitelistDoesNotEmitBuilderDewhitelisted() public {
        _scheduleDewhitelistAndGetId(builder);
        vm.warp(block.timestamp + 7 days);

        vm.recordLogs();
        vm.prank(other);
        registry.executeDewhitelistBuilder(builder);

        assertFalse(_recordedLogsContain(BUILDER_DEWHITELISTED_TOPIC));
    }

    function testMaturedOperationsCanBeExecutedWithoutDefaultAdminRole() public {
        _scheduleWhitelistAndGetId(builder);
        _scheduleDelayUpdateAndGetId(3 days);

        vm.warp(block.timestamp + 7 days);

        vm.prank(other);
        registry.executeWhitelistBuilder(builder);
        assertTrue(_isBuilder(builder));

        vm.prank(other);
        registry.executeDelayUpdate(3 days);
        assertEq(timelock.getMinDelay(), 3 days);

        _scheduleDewhitelistAndGetId(builder);
        vm.warp(block.timestamp + 7 days);

        vm.prank(other);
        registry.executeDewhitelistBuilder(builder);
        assertFalse(_isBuilder(builder));
    }

    // --- Pending-operation bookkeeping and cancellation ---

    function testSameOperationCannotBeScheduledTwiceWhilePending() public {
        bytes memory data = _whitelistCalldata(builder);
        bytes32 operationKey = _operationKey(address(registry), data);

        vm.prank(admin);
        registry.scheduleWhitelistBuilder(builder);

        vm.expectRevert(abi.encodeWithSelector(CredibleRegistry.OperationAlreadyPending.selector, operationKey));
        vm.prank(admin);
        registry.scheduleWhitelistBuilder(builder);
    }

    function testDistinctOperationsCanBePendingAtTheSameTime() public {
        bytes32 builderId = _scheduleWhitelistAndGetId(builder);
        bytes32 otherId = _scheduleWhitelistAndGetId(other);
        bytes32 delayId = _scheduleDelayUpdateAndGetId(3 days);

        assertNotEq(builderId, bytes32(0));
        assertNotEq(otherId, bytes32(0));
        assertNotEq(delayId, bytes32(0));
        assertNotEq(builderId, otherId);
        assertNotEq(builderId, delayId);
    }

    function testDewhitelistCannotBeScheduledWhileWhitelistIsPending() public {
        bytes32 pendingOperationKey = _operationKey(address(registry), _whitelistCalldata(builder));

        vm.prank(admin);
        registry.scheduleWhitelistBuilder(builder);

        vm.expectRevert(
            abi.encodeWithSelector(
                CredibleRegistry.OpposingBuilderOperationPending.selector, builder, pendingOperationKey
            )
        );
        vm.prank(admin);
        registry.scheduleDewhitelistBuilder(builder);
    }

    function testWhitelistCannotBeScheduledWhileDewhitelistIsPending() public {
        bytes32 pendingOperationKey = _operationKey(address(registry), _dewhitelistCalldata(builder));

        vm.prank(admin);
        registry.scheduleDewhitelistBuilder(builder);

        vm.expectRevert(
            abi.encodeWithSelector(
                CredibleRegistry.OpposingBuilderOperationPending.selector, builder, pendingOperationKey
            )
        );
        vm.prank(admin);
        registry.scheduleWhitelistBuilder(builder);
    }

    function testCancellingBuilderOperationAllowsOpposingOperationToBeScheduled() public {
        bytes32 whitelistId = _scheduleWhitelistAndGetId(builder);

        vm.prank(guardian);
        registry.cancelWhitelistBuilder(builder);

        bytes32 dewhitelistId = _scheduleDewhitelistAndGetId(builder);

        assertFalse(timelock.isOperation(whitelistId));
        assertTrue(timelock.isOperationPending(dewhitelistId));
    }

    function testExecuteWithoutPendingOperationReverts() public {
        bytes32 operationKey = _operationKey(address(registry), _whitelistCalldata(builder));

        vm.expectRevert(abi.encodeWithSelector(CredibleRegistry.NoPendingOperation.selector, operationKey));
        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);
    }

    function testCancelWithoutPendingOperationReverts() public {
        bytes32 operationKey = _operationKey(address(registry), _whitelistCalldata(builder));

        vm.expectRevert(abi.encodeWithSelector(CredibleRegistry.NoPendingOperation.selector, operationKey));
        vm.prank(guardian);
        registry.cancelWhitelistBuilder(builder);
    }

    function testAllOperationTypesCanBeCancelled() public {
        uint256 newDelay = 3 days;

        bytes32 whitelistId = _scheduleWhitelistAndGetId(builder);
        bytes32 dewhitelistId = _scheduleDewhitelistAndGetId(other);
        bytes32 delayId = _scheduleDelayUpdateAndGetId(newDelay);

        vm.startPrank(guardian);
        registry.cancelWhitelistBuilder(builder);
        registry.cancelDewhitelistBuilder(other);
        registry.cancelDelayUpdate(newDelay);
        vm.stopPrank();

        assertFalse(timelock.isOperation(whitelistId));
        assertFalse(timelock.isOperation(dewhitelistId));
        assertFalse(timelock.isOperation(delayId));
        assertTrue(registry.hasRole(registry.DEFAULT_ADMIN_ROLE(), admin));
        assertEq(timelock.getMinDelay(), 7 days);
        assertFalse(_isBuilder(builder));
    }

    function testCancelledOperationCanBeScheduledAgainWithFreshSalt() public {
        bytes32 cancelledId = _scheduleWhitelistAndGetId(builder);

        vm.prank(guardian);
        registry.cancelWhitelistBuilder(builder);

        bytes32 rescheduledId = _scheduleWhitelistAndGetId(builder);

        assertNotEq(rescheduledId, cancelledId);
        assertFalse(timelock.isOperation(cancelledId));
        assertTrue(timelock.isOperationPending(rescheduledId));
    }

    // --- Delay-update lifecycle ---

    function testDelayUpdatesExecuteInSchedulingOrder() public {
        uint256 firstDelay = 10 days;
        uint256 secondDelay = 30 days;
        bytes32 firstId = _scheduleDelayUpdateAndGetId(firstDelay);
        bytes32 secondId = _scheduleDelayUpdateAndGetId(secondDelay);

        vm.warp(block.timestamp + 7 days);

        vm.expectRevert(abi.encodeWithSelector(TimelockController.TimelockUnexecutedPredecessor.selector, firstId));
        registry.executeDelayUpdate(secondDelay);

        assertTrue(timelock.isOperationReady(firstId));
        assertTrue(timelock.isOperationReady(secondId));
        assertEq(timelock.getMinDelay(), 7 days);

        registry.executeDelayUpdate(firstDelay);
        assertEq(timelock.getMinDelay(), firstDelay);

        registry.executeDelayUpdate(secondDelay);
        assertEq(timelock.getMinDelay(), secondDelay);
    }

    function testDelayUpdatesMustBeCancelledInReverseSchedulingOrder() public {
        uint256 firstDelay = 10 days;
        uint256 secondDelay = 30 days;
        bytes32 firstId = _scheduleDelayUpdateAndGetId(firstDelay);
        bytes32 secondId = _scheduleDelayUpdateAndGetId(secondDelay);

        vm.expectRevert(abi.encodeWithSelector(CredibleRegistry.DelayUpdateNotLatest.selector, firstId, secondId));
        vm.prank(guardian);
        registry.cancelDelayUpdate(firstDelay);

        assertTrue(timelock.isOperationPending(firstId));
        assertTrue(timelock.isOperationPending(secondId));

        vm.startPrank(guardian);
        registry.cancelDelayUpdate(secondDelay);
        registry.cancelDelayUpdate(firstDelay);
        vm.stopPrank();

        assertFalse(timelock.isOperation(firstId));
        assertFalse(timelock.isOperation(secondId));
    }

    function testCancellingLatestDelayUpdateRewindsPredecessorChain() public {
        uint256 firstDelay = 10 days;
        uint256 cancelledDelay = 30 days;
        uint256 replacementDelay = 20 days;
        bytes32 firstId = _scheduleDelayUpdateAndGetId(firstDelay);
        bytes32 cancelledId = _scheduleDelayUpdateAndGetId(cancelledDelay);

        vm.prank(guardian);
        registry.cancelDelayUpdate(cancelledDelay);

        bytes32 replacementId = _scheduleDelayUpdateAndGetId(replacementDelay);
        vm.warp(block.timestamp + 7 days);

        vm.expectRevert(abi.encodeWithSelector(TimelockController.TimelockUnexecutedPredecessor.selector, firstId));
        registry.executeDelayUpdate(replacementDelay);

        registry.executeDelayUpdate(firstDelay);
        registry.executeDelayUpdate(replacementDelay);

        assertFalse(timelock.isOperation(cancelledId));
        assertTrue(timelock.isOperationDone(firstId));
        assertTrue(timelock.isOperationDone(replacementId));
        assertEq(timelock.getMinDelay(), replacementDelay);
    }

    function testDelayUpdateTargetsTimelockAndRequiresTimelock() public {
        uint256 newDelay = 3 days;
        bytes32 id = _scheduleDelayUpdateAndGetId(newDelay);

        assertNotEq(id, bytes32(0));
        assertFalse(timelock.isOperationReady(id));
        assertEq(timelock.getMinDelay(), 7 days);

        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDelayUpdate(newDelay);

        assertEq(timelock.getMinDelay(), newDelay);
        assertTrue(timelock.isOperationDone(id));
    }

    function testWrappersContinueUsingSevenDaysAfterDelayIsLowered() public {
        vm.prank(admin);
        registry.scheduleDelayUpdate(3 days);
        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDelayUpdate(3 days);

        bytes32 id = _scheduleWhitelistAndGetId(builder);

        vm.warp(block.timestamp + 3 days);
        assertFalse(timelock.isOperationReady(id));

        vm.warp(block.timestamp + 4 days);
        assertTrue(timelock.isOperationReady(id));
    }

    function testWrappersRespectConfiguredDelayAboveSevenDays() public {
        vm.prank(admin);
        registry.scheduleDelayUpdate(10 days);
        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDelayUpdate(10 days);

        assertEq(timelock.getMinDelay(), 10 days);

        bytes32 whitelistId = _scheduleWhitelistAndGetId(builder);

        vm.warp(block.timestamp + 7 days);
        assertFalse(timelock.isOperationReady(whitelistId));

        vm.warp(block.timestamp + 3 days);
        assertTrue(timelock.isOperationReady(whitelistId));

        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);
        assertTrue(_isBuilder(builder));
    }

    function testDelayCanBeLoweredAfterItWasRaisedAboveSevenDays() public {
        vm.prank(admin);
        registry.scheduleDelayUpdate(10 days);
        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDelayUpdate(10 days);

        bytes32 delayUpdateId = _scheduleDelayUpdateAndGetId(7 days);

        vm.warp(block.timestamp + 10 days - 1);
        assertFalse(timelock.isOperationReady(delayUpdateId));

        vm.warp(block.timestamp + 1);
        assertTrue(timelock.isOperationReady(delayUpdateId));

        vm.prank(admin);
        registry.executeDelayUpdate(7 days);
        assertEq(timelock.getMinDelay(), 7 days);
    }

    function testMaximumDelayCanBeAppliedAndNormalOperationsRemainSchedulable() public {
        uint256 maximumDelay = registry.MAX_TIMELOCK_DELAY();

        vm.prank(admin);
        registry.scheduleDelayUpdate(maximumDelay);
        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDelayUpdate(maximumDelay);

        assertEq(timelock.getMinDelay(), maximumDelay);

        bytes32 whitelistId = _scheduleWhitelistAndGetId(builder);
        vm.warp(block.timestamp + maximumDelay);
        assertTrue(timelock.isOperationReady(whitelistId));

        vm.prank(admin);
        registry.executeWhitelistBuilder(builder);
        assertTrue(_isBuilder(builder));
    }

    function testDelayCanBeLoweredAfterMaximumDelayIsApplied() public {
        uint256 maximumDelay = registry.MAX_TIMELOCK_DELAY();

        vm.prank(admin);
        registry.scheduleDelayUpdate(maximumDelay);
        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDelayUpdate(maximumDelay);

        bytes32 delayUpdateId = _scheduleDelayUpdateAndGetId(7 days);
        vm.warp(block.timestamp + maximumDelay);
        assertTrue(timelock.isOperationReady(delayUpdateId));

        vm.prank(admin);
        registry.executeDelayUpdate(7 days);
        assertEq(timelock.getMinDelay(), 7 days);
    }

    function testDelayAboveMaximumIsRejected() public {
        uint256 maximumDelay = registry.MAX_TIMELOCK_DELAY();

        vm.expectRevert(
            abi.encodeWithSelector(CredibleRegistry.TimelockDelayTooHigh.selector, maximumDelay + 1, maximumDelay)
        );
        vm.prank(admin);
        registry.scheduleDelayUpdate(maximumDelay + 1);
    }

    // --- Marker behavior ---

    function testBuilderCanMarkCurrentBlockCredible() public {
        _whitelist(builder);

        uint256 credibleBlock = 12_345;
        uint256 expectedBlockTimestamp = 1_000_000;
        vm.roll(credibleBlock);
        vm.warp(expectedBlockTimestamp);

        vm.prank(builder);
        registry.markCurrentBlockCredible(expectedBlockTimestamp);

        assertTrue(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), credibleBlock);

        vm.roll(credibleBlock + 1);
        assertFalse(registry.isCredibleBlock());
    }

    function testBuilderStoresLastCredibleBlockAtExposedSlot() public {
        uint256 credibleBlock = 12_345;
        vm.roll(credibleBlock);
        vm.warp(1_000_000);

        vm.prank(initialBuilder);
        registry.markCurrentBlockCredible(block.timestamp);

        bytes32 storedValue = vm.load(address(registry), registry.LAST_CREDIBLE_BLOCK_SLOT());
        assertEq(storedValue, bytes32(credibleBlock));
        assertEq(registry.lastCredibleBlock(), credibleBlock);
    }

    function testRemarkingSameBlockKeepsItCredibleAndDoesNotChangeLastCredibleBlock() public {
        uint256 credibleBlock = 12_345;
        uint256 firstTimestamp = 1_000_000;
        vm.roll(credibleBlock);
        vm.warp(firstTimestamp);

        vm.prank(initialBuilder);
        registry.markCurrentBlockCredible(firstTimestamp);
        uint256 lastCredibleBlockAfterFirstMark = registry.lastCredibleBlock();

        vm.warp(firstTimestamp + 12);
        vm.prank(initialBuilder);
        registry.markCurrentBlockCredible(block.timestamp);

        assertTrue(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), lastCredibleBlockAfterFirstMark);
        assertEq(registry.lastCredibleBlock(), credibleBlock);
    }

    function testMarkingBlockZeroDoesNotMakeZeroCredible() public {
        vm.roll(0);
        vm.warp(1_000_000);

        vm.prank(initialBuilder);
        registry.markCurrentBlockCredible(block.timestamp);

        assertFalse(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), 0);
    }

    function testFuzzBuilderCanMarkArbitraryBoundedBlockAndTimestamp(uint256 markerBlock, uint256 markerTimestamp)
        public
    {
        ICredibleRegistry registryInterface = registry;
        markerBlock = bound(markerBlock, 0, type(uint64).max);
        markerTimestamp = bound(markerTimestamp, 0, type(uint64).max);
        vm.roll(markerBlock);
        vm.warp(markerTimestamp);

        vm.prank(initialBuilder);
        registryInterface.markCurrentBlockCredible(markerTimestamp);

        assertEq(registryInterface.isCredibleBlock(), markerBlock != 0);
        assertEq(registryInterface.lastCredibleBlock(), markerBlock);
    }

    function testLegacyUnboundMarkerSelectorIsRejected() public {
        _whitelist(builder);

        uint256 includedBlock = 12_345;
        uint256 laterSlotTimestamp = 1_000_012;
        vm.roll(includedBlock);
        vm.warp(laterSlotTimestamp);

        vm.prank(builder);
        (bool success,) = address(registry).call(abi.encodeWithSignature("markCurrentBlockCredible()"));

        assertFalse(success);
        assertFalse(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), 0);
    }

    function testMarkerTransactionRevertsWhenReplayedInLaterSlot() public {
        _whitelist(builder);

        uint256 previousCredibleBlock = 12_344;
        uint256 replacementBlock = previousCredibleBlock + 1;
        uint256 previousBlockTimestamp = 999_988;
        uint256 expectedBlockTimestamp = 1_000_000;
        uint256 laterSlotTimestamp = expectedBlockTimestamp + 12;

        vm.roll(previousCredibleBlock);
        vm.warp(previousBlockTimestamp);
        vm.prank(builder);
        registry.markCurrentBlockCredible(previousBlockTimestamp);

        uint256 parentState = vm.snapshotState();
        bytes memory markerCallData =
            abi.encodeCall(ICredibleRegistry.markCurrentBlockCredible, (expectedBlockTimestamp));

        vm.roll(replacementBlock);
        vm.warp(expectedBlockTimestamp);
        vm.prank(builder);
        (bool initialExecutionSucceeded,) = address(registry).call(markerCallData);

        assertTrue(initialExecutionSucceeded);
        assertTrue(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), replacementBlock);

        assertTrue(vm.revertToState(parentState));

        vm.roll(replacementBlock);
        vm.warp(laterSlotTimestamp);
        vm.prank(builder);
        (bool replaySucceeded, bytes memory revertData) = address(registry).call(markerCallData);

        assertFalse(replaySucceeded);
        assertEq(
            revertData,
            abi.encodeWithSelector(
                CredibleRegistry.UnexpectedBlockTimestamp.selector, expectedBlockTimestamp, laterSlotTimestamp
            )
        );
        assertFalse(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), previousCredibleBlock);
    }

    function testZeroTimestampDoesNotDisableTimestampBinding() public {
        _whitelist(builder);

        uint256 actualBlockTimestamp = 1_000_000;
        vm.warp(actualBlockTimestamp);

        vm.expectRevert(
            abi.encodeWithSelector(CredibleRegistry.UnexpectedBlockTimestamp.selector, 0, actualBlockTimestamp)
        );
        vm.prank(builder);
        registry.markCurrentBlockCredible(0);
    }

    function testNonBuilderCannotMarkCurrentBlockCredible() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, other, registry.CREDIBLE_BUILDER_ROLE()
            )
        );
        vm.prank(other);
        registry.markCurrentBlockCredible(block.timestamp);
    }

    function testDewhitelistedBuilderCannotMarkCurrentBlockCredible() public {
        _whitelist(builder);

        vm.prank(admin);
        registry.scheduleDewhitelistBuilder(builder);
        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeDewhitelistBuilder(builder);

        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, builder, registry.CREDIBLE_BUILDER_ROLE()
            )
        );
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);
    }

    function testLastCredibleBlockTracksMostRecentMarkedBlock() public {
        _whitelist(builder);

        vm.roll(100);
        vm.warp(1_000_000);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        vm.roll(105);
        vm.warp(1_000_060);
        vm.prank(builder);
        registry.markCurrentBlockCredible(block.timestamp);

        assertTrue(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), 105);

        vm.roll(106);
        assertFalse(registry.isCredibleBlock());
    }

    // --- Zero-gas-price simulations ---

    function testZeroGasPriceAllowsCurrentUnmarkedBlock() public {
        vm.txGasPrice(0);
        vm.roll(100);

        vm.fee(1 gwei);
        assertTrue(registry.isCredibleBlock());

        // RPC clients can also zero the simulated base fee when the gas price is zero.
        vm.fee(0);
        assertTrue(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), 0);
        assertEq(vm.load(address(registry), registry.LAST_CREDIBLE_BLOCK_SLOT()), bytes32(0));
    }

    function testZeroGasPriceSimulationReadsMarkerWithoutWriting() public {
        vm.txGasPrice(0);
        vm.roll(100);
        bytes32 markerSlot = registry.LAST_CREDIBLE_BLOCK_SLOT();

        vm.record();
        vm.recordLogs();
        assertTrue(registry.isCredibleBlock());

        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(registry));
        assertEq(reads.length, 1);
        assertEq(reads[0], markerSlot);
        assertEq(writes.length, 0);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function testZeroGasPriceBypassDoesNotMoveLastCredibleBlock() public {
        vm.txGasPrice(0);
        vm.roll(100);
        vm.prank(initialBuilder);
        registry.markCurrentBlockCredible(block.timestamp);

        vm.roll(101);
        vm.prank(initialBuilder);
        registry.markCurrentBlockCredible(block.timestamp);

        vm.roll(102);
        assertTrue(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), 101);

        vm.txGasPrice(1 gwei);
        assertFalse(registry.isCredibleBlock());
    }

    function testZeroGasPriceDoesNotMakeBlockZeroCredible() public {
        vm.txGasPrice(0);
        vm.roll(0);

        assertFalse(registry.isCredibleBlock());
    }

    function testFuzzNonzeroGasPriceRequiresMarkerOnAnyChain(uint64 chainId, uint64 gasPrice) public {
        vm.assume(gasPrice != 0);
        vm.chainId(chainId);
        vm.txGasPrice(gasPrice);
        vm.roll(100);

        assertFalse(registry.isCredibleBlock());

        vm.prank(initialBuilder);
        registry.markCurrentBlockCredible(block.timestamp);
        assertTrue(registry.isCredibleBlock());

        vm.roll(101);
        assertFalse(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), 100);
    }

    function testFuzzZeroGasPriceAllowsCurrentBlockOnAnyChain(uint64 chainId) public {
        vm.chainId(chainId);
        vm.txGasPrice(0);
        vm.roll(100);

        assertTrue(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), 0);

        vm.prank(initialBuilder);
        registry.markCurrentBlockCredible(block.timestamp);
        assertTrue(registry.isCredibleBlock());

        vm.roll(101);
        assertTrue(registry.isCredibleBlock());
        assertEq(registry.lastCredibleBlock(), 100);
    }

    function testZeroGasPriceDoesNotBypassMarkerAuthorization() public {
        vm.txGasPrice(0);

        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, other, registry.CREDIBLE_BUILDER_ROLE()
            )
        );
        vm.prank(other);
        registry.markCurrentBlockCredible(block.timestamp);

        assertEq(registry.lastCredibleBlock(), 0);
    }

    // --- Helpers ---

    function _scheduleWhitelistAndGetId(address account) private returns (bytes32) {
        vm.recordLogs();
        vm.prank(admin);
        registry.scheduleWhitelistBuilder(account);
        return _recordedScheduledOperationId();
    }

    function _scheduleDewhitelistAndGetId(address account) private returns (bytes32) {
        vm.recordLogs();
        vm.prank(admin);
        registry.scheduleDewhitelistBuilder(account);
        return _recordedScheduledOperationId();
    }

    function _scheduleDelayUpdateAndGetId(uint256 newDelay) private returns (bytes32) {
        vm.recordLogs();
        vm.prank(admin);
        registry.scheduleDelayUpdate(newDelay);
        return _recordedScheduledOperationId();
    }

    function _recordedScheduledOperationId() private view returns (bytes32) {
        Vm.Log[] memory logs = vm.getRecordedLogs();

        for (uint256 i = 0; i < logs.length; ++i) {
            if (
                logs[i].emitter == address(timelock) && logs[i].topics.length > 1
                    && logs[i].topics[0] == CALL_SCHEDULED_TOPIC
            ) {
                return logs[i].topics[1];
            }
        }

        revert("CallScheduled event not found");
    }

    function _recordedLogsContain(bytes32 topic) private view returns (bool) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; ++i) {
            if (logs[i].emitter == address(registry) && logs[i].topics[0] == topic) {
                return true;
            }
        }
        return false;
    }

    function _whitelist(address account) private {
        vm.prank(admin);
        registry.scheduleWhitelistBuilder(account);

        vm.warp(block.timestamp + 7 days);
        vm.prank(admin);
        registry.executeWhitelistBuilder(account);
    }

    function _assertMissingDefaultAdminRole(bytes memory callData) private {
        vm.prank(other);
        (bool success, bytes memory revertData) = address(registry).call(callData);

        assertFalse(success);
        assertEq(
            revertData,
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, other, registry.DEFAULT_ADMIN_ROLE()
            )
        );
    }

    function _assertMissingGuardianRole(bytes memory callData) private {
        vm.prank(other);
        (bool success, bytes memory revertData) = address(registry).call(callData);

        assertFalse(success);
        assertEq(
            revertData,
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, other, registry.GUARDIAN_ROLE()
            )
        );
    }

    function _isBuilder(address account) private view returns (bool) {
        return registry.hasRole(registry.CREDIBLE_BUILDER_ROLE(), account);
    }

    function _whitelistCalldata(address account) private pure returns (bytes memory) {
        return abi.encodeCall(CredibleRegistry.whitelistBuilder, (account));
    }

    function _dewhitelistCalldata(address account) private pure returns (bytes memory) {
        return abi.encodeCall(CredibleRegistry.dewhitelistBuilder, (account));
    }

    function _operationKey(address target, bytes memory data) private pure returns (bytes32) {
        return keccak256(abi.encode(target, data));
    }

    /// @dev Mirrors TimelockController's internal `_encodeStateBitmap`: 1 << uint8(state).
    function _bitmap(TimelockController.OperationState state) private pure returns (bytes32) {
        return bytes32(uint256(1) << uint8(state));
    }
}
