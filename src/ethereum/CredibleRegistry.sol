// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {AccessControl} from "@openzeppelin-v5.6.1/contracts/access/AccessControl.sol";
import {TimelockController} from "@openzeppelin-v5.6.1/contracts/governance/TimelockController.sol";
import {StorageSlot} from "@openzeppelin-v5.6.1/contracts/utils/StorageSlot.sol";

import {ICredibleRegistry} from "./interfaces/ICredibleRegistry.sol";

/// @title CredibleRegistry
/// @author Phylax Systems
/// @notice Tracks the latest block marked credible by a whitelisted credible block builder, with
/// privileged registry operations gated behind an embedded 7-day timelock.
/// @dev The registry deploys and controls a separate OpenZeppelin {TimelockController}. The registry
/// is the timelock's sole proposer, canceller, and executor, while accounts with
/// `DEFAULT_ADMIN_ROLE` can call the registry's typed schedule wrappers and administer
/// `GUARDIAN_ROLE`. Accounts with `GUARDIAN_ROLE` can cancel, and execution is permissionless once
/// an operation matures. The timelock has no external administrator and never grants its open
/// executor role.
///
/// The registry only relays three operation types: whitelisting a builder, dewhitelisting a builder,
/// and updating the timelock delay. Registry callbacks require `msg.sender == address(timelock)`, so
/// none can be invoked directly by a registry admin. Each schedule uses a fresh salt and permits at
/// most one pending instance of the same operation. Delay updates are linked through timelock
/// predecessors so they can only execute in scheduling order.
contract CredibleRegistry is ICredibleRegistry, AccessControl {
    /// @notice Role held by addresses allowed to mark blocks as credible.
    bytes32 public constant CREDIBLE_BUILDER_ROLE = keccak256("CREDIBLE_BUILDER_ROLE");

    /// @notice Role held by accounts allowed to cancel pending operations.
    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    /// @notice The minimum delay used when scheduling every supported operation.
    uint256 public constant MIN_TIMELOCK_DELAY = 7 days;

    /// @notice The maximum configurable timelock delay.
    uint256 public constant MAX_TIMELOCK_DELAY = 365 days;

    /// @notice ERC-7201 storage slot containing the most recent credible block number.
    /// @dev Derived as `keccak256(abi.encode(uint256(keccak256("phylax.storage.CredibleRegistry"))
    /// - 1)) & ~bytes32(uint256(0xff))`.
    bytes32 public constant LAST_CREDIBLE_BLOCK_SLOT =
        0xea71760bd409b7f681f379b1efd3d437a12b164e4d00848ce3cdd924e118c800;

    /// @notice The composed timelock controlled exclusively by this registry.
    TimelockController public immutable timelock;

    uint256 private _saltNonce;
    mapping(bytes32 operationKey => bytes32 salt) private _pendingSalt;
    mapping(bytes32 operationKey => bytes32 predecessor) private _pendingPredecessor;
    mapping(address builder => bytes32 operationKey) private _pendingBuilderOperation;
    bytes32 private _latestDelayUpdateId;

    error UnexpectedBlockTimestamp(uint256 expectedBlockTimestamp, uint256 actualBlockTimestamp);
    error ZeroBuilderAddress();
    error ZeroAdminAddress();
    error ZeroGuardianAddress();
    error NoInitialBuilders();
    error CallerNotTimelock();
    error RoleManagedByTimelock(bytes32 role);
    error OperationAlreadyPending(bytes32 operationKey);
    error OpposingBuilderOperationPending(address builder, bytes32 pendingOperationKey);
    error NoPendingOperation(bytes32 operationKey);
    error DelayUpdateNotLatest(bytes32 operationId, bytes32 latestOperationId);
    error TimelockDelayTooHigh(uint256 requestedDelay, uint256 maximumDelay);

    /// @notice Emitted for every credible block marker, allowing historical marks to be
    /// reconstructed off-chain.
    event CredibleBlockMarked(uint256 indexed blockNumber, address indexed builder);
    event BuilderWhitelisted(address indexed builder);
    event BuilderDewhitelisted(address indexed builder);

    /// @param admin_ The initial account granted `DEFAULT_ADMIN_ROLE`.
    /// @param guardian_ The initial account granted `GUARDIAN_ROLE`.
    /// @param initialBuilders_ Audited builders seeded at deployment so the registry can become
    /// ready before consumers are deployed.
    constructor(address admin_, address guardian_, address[] memory initialBuilders_) {
        if (admin_ == address(0)) {
            revert ZeroAdminAddress();
        }
        if (guardian_ == address(0)) {
            revert ZeroGuardianAddress();
        }
        if (initialBuilders_.length == 0) {
            revert NoInitialBuilders();
        }

        _grantRole(DEFAULT_ADMIN_ROLE, admin_);
        _grantRole(GUARDIAN_ROLE, guardian_);

        for (uint256 i = 0; i < initialBuilders_.length; ++i) {
            if (_grantRole(CREDIBLE_BUILDER_ROLE, initialBuilders_[i])) {
                emit BuilderWhitelisted(initialBuilders_[i]);
            }
        }

        address[] memory registryAccounts = new address[](1);
        registryAccounts[0] = address(this);

        timelock = new TimelockController(MIN_TIMELOCK_DELAY, registryAccounts, registryAccounts, address(0));
    }

    /// @notice Reverts unless the call arrived from the composed timelock.
    modifier onlyTimelock() {
        if (msg.sender != address(timelock)) {
            revert CallerNotTimelock();
        }
        _;
    }

    /// @notice Schedules a builder to be whitelisted after the timelock delay.
    function scheduleWhitelistBuilder(address builder) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (builder == address(0)) {
            revert ZeroBuilderAddress();
        }

        _scheduleBuilderOperation(builder, abi.encodeCall(this.whitelistBuilder, (builder)));
    }

    /// @notice Executes a matured builder-whitelisting operation.
    function executeWhitelistBuilder(address builder) external {
        delete _pendingBuilderOperation[builder];
        _execute(address(this), abi.encodeCall(this.whitelistBuilder, (builder)));
    }

    /// @notice Cancels a pending builder-whitelisting operation.
    function cancelWhitelistBuilder(address builder) external onlyRole(GUARDIAN_ROLE) {
        delete _pendingBuilderOperation[builder];
        _cancel(address(this), abi.encodeCall(this.whitelistBuilder, (builder)));
    }

    /// @notice Schedules a builder to be removed after the timelock delay.
    function scheduleDewhitelistBuilder(address builder) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _scheduleBuilderOperation(builder, abi.encodeCall(this.dewhitelistBuilder, (builder)));
    }

    /// @notice Executes a matured builder-removal operation.
    function executeDewhitelistBuilder(address builder) external {
        delete _pendingBuilderOperation[builder];
        _execute(address(this), abi.encodeCall(this.dewhitelistBuilder, (builder)));
    }

    /// @notice Cancels a pending builder-removal operation.
    function cancelDewhitelistBuilder(address builder) external onlyRole(GUARDIAN_ROLE) {
        delete _pendingBuilderOperation[builder];
        _cancel(address(this), abi.encodeCall(this.dewhitelistBuilder, (builder)));
    }

    /// @notice Schedules an update to the composed timelock's minimum delay.
    /// @dev Uses the latest delay update as its predecessor, including when that update is already
    /// complete.
    function scheduleDelayUpdate(uint256 newDelay) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newDelay > MAX_TIMELOCK_DELAY) {
            revert TimelockDelayTooHigh(newDelay, MAX_TIMELOCK_DELAY);
        }

        _latestDelayUpdateId = _schedule(
            address(timelock), abi.encodeCall(TimelockController.updateDelay, (newDelay)), _latestDelayUpdateId
        );
    }

    /// @notice Executes a matured update to the composed timelock's minimum delay.
    function executeDelayUpdate(uint256 newDelay) external {
        _execute(address(timelock), abi.encodeCall(TimelockController.updateDelay, (newDelay)));
    }

    /// @notice Cancels a pending update to the composed timelock's minimum delay.
    /// @dev Delay updates must be cancelled in reverse scheduling order so no pending operation is
    /// left with a cancelled predecessor.
    function cancelDelayUpdate(uint256 newDelay) external onlyRole(GUARDIAN_ROLE) {
        address target = address(timelock);
        bytes memory data = abi.encodeCall(TimelockController.updateDelay, (newDelay));
        bytes32 operationKey = _operationKey(target, data);
        (bytes32 operationId, bytes32 predecessor) = _pendingOperation(operationKey, target, data);

        if (operationId != _latestDelayUpdateId) {
            revert DelayUpdateNotLatest(operationId, _latestDelayUpdateId);
        }

        _latestDelayUpdateId = predecessor;
        _cancel(target, data);
    }

    /// @notice Whitelists a credible block builder.
    /// @dev Only reachable through a matured operation executed by the composed timelock.
    function whitelistBuilder(address builder) external onlyTimelock {
        if (_grantRole(CREDIBLE_BUILDER_ROLE, builder)) {
            emit BuilderWhitelisted(builder);
        }
    }

    /// @notice Removes a credible block builder.
    /// @dev Only reachable through a matured operation executed by the composed timelock.
    function dewhitelistBuilder(address builder) external onlyTimelock {
        if (_revokeRole(CREDIBLE_BUILDER_ROLE, builder)) {
            emit BuilderDewhitelisted(builder);
        }
    }

    /// @notice Marks the current `block.number` as credible. Callable only by a whitelisted builder.
    /// @param expectedBlockTimestamp Must equal `block.timestamp`, binding the marker transaction to
    /// its intended slot so it reverts if included in a later slot.
    function markCurrentBlockCredible(uint256 expectedBlockTimestamp)
        external
        override
        onlyRole(CREDIBLE_BUILDER_ROLE)
    {
        if (expectedBlockTimestamp != block.timestamp) {
            revert UnexpectedBlockTimestamp(expectedBlockTimestamp, block.timestamp);
        }

        _lastCredibleBlockStorage().value = block.number;

        emit CredibleBlockMarked(block.number, msg.sender);
    }

    /// @inheritdoc ICredibleRegistry
    function isCredibleBlock() external view override returns (bool) {
        // Read the marker before allowing zero-price calls so gas estimation includes its cost.
        return block.number != 0 && (block.number == _lastCredibleBlockStorage().value || tx.gasprice == 0);
    }

    function lastCredibleBlock() external view override returns (uint256) {
        return _lastCredibleBlockStorage().value;
    }

    function _lastCredibleBlockStorage() private pure returns (StorageSlot.Uint256Slot storage) {
        return StorageSlot.getUint256Slot(LAST_CREDIBLE_BLOCK_SLOT);
    }

    /// @notice Grants `role` to `account` when called by the role's admin.
    /// @dev Reverts for `CREDIBLE_BUILDER_ROLE`, which is managed through the typed timelock
    /// lifecycle.
    function grantRole(bytes32 role, address account) public override {
        if (role == CREDIBLE_BUILDER_ROLE) {
            revert RoleManagedByTimelock(role);
        }

        super.grantRole(role, account);
    }

    /// @notice Revokes `role` from `account` when called by the role's admin.
    /// @dev Reverts for `CREDIBLE_BUILDER_ROLE`, which is managed through the typed timelock
    /// lifecycle.
    function revokeRole(bytes32 role, address account) public override {
        if (role == CREDIBLE_BUILDER_ROLE) {
            revert RoleManagedByTimelock(role);
        }

        super.revokeRole(role, account);
    }

    /// @notice Renounces `role` for the calling account.
    /// @dev Reverts for `CREDIBLE_BUILDER_ROLE`, which is managed through the typed timelock
    /// lifecycle.
    function renounceRole(bytes32 role, address callerConfirmation) public override {
        if (role == CREDIBLE_BUILDER_ROLE) {
            revert RoleManagedByTimelock(role);
        }

        super.renounceRole(role, callerConfirmation);
    }

    function _schedule(address target, bytes memory data) private {
        _schedule(target, data, bytes32(0));
    }

    function _schedule(address target, bytes memory data, bytes32 predecessor) private returns (bytes32 operationId) {
        bytes32 operationKey = _operationKey(target, data);
        if (_pendingSalt[operationKey] != bytes32(0)) {
            revert OperationAlreadyPending(operationKey);
        }

        bytes32 salt = bytes32(++_saltNonce);
        _pendingSalt[operationKey] = salt;
        _pendingPredecessor[operationKey] = predecessor;

        uint256 delay = timelock.getMinDelay();
        if (delay < MIN_TIMELOCK_DELAY) {
            delay = MIN_TIMELOCK_DELAY;
        }

        timelock.schedule(target, 0, data, predecessor, salt, delay);
        return timelock.hashOperation(target, 0, data, predecessor, salt);
    }

    function _scheduleBuilderOperation(address builder, bytes memory data) private {
        bytes32 operationKey = _operationKey(address(this), data);
        bytes32 pendingOperationKey = _pendingBuilderOperation[builder];
        if (pendingOperationKey != bytes32(0)) {
            if (pendingOperationKey == operationKey) {
                revert OperationAlreadyPending(operationKey);
            }
            revert OpposingBuilderOperationPending(builder, pendingOperationKey);
        }

        _schedule(address(this), data);
        _pendingBuilderOperation[builder] = operationKey;
    }

    function _execute(address target, bytes memory data) private {
        bytes32 operationKey = _operationKey(target, data);
        bytes32 salt = _pendingSalt[operationKey];
        if (salt == bytes32(0)) {
            revert NoPendingOperation(operationKey);
        }

        bytes32 predecessor = _pendingPredecessor[operationKey];
        delete _pendingSalt[operationKey];
        delete _pendingPredecessor[operationKey];
        timelock.execute(target, 0, data, predecessor, salt);
    }

    function _cancel(address target, bytes memory data) private {
        bytes32 operationKey = _operationKey(target, data);
        bytes32 salt = _pendingSalt[operationKey];
        if (salt == bytes32(0)) {
            revert NoPendingOperation(operationKey);
        }

        bytes32 predecessor = _pendingPredecessor[operationKey];
        delete _pendingSalt[operationKey];
        delete _pendingPredecessor[operationKey];

        bytes32 id = timelock.hashOperation(target, 0, data, predecessor, salt);
        timelock.cancel(id);
    }

    function _pendingOperation(bytes32 operationKey, address target, bytes memory data)
        private
        view
        returns (bytes32 operationId, bytes32 predecessor)
    {
        bytes32 salt = _pendingSalt[operationKey];
        if (salt == bytes32(0)) {
            revert NoPendingOperation(operationKey);
        }

        predecessor = _pendingPredecessor[operationKey];
        operationId = timelock.hashOperation(target, 0, data, predecessor, salt);
    }

    function _operationKey(address target, bytes memory data) private pure returns (bytes32) {
        return keccak256(abi.encode(target, data));
    }

    function _grantRole(bytes32 role, address account) internal override returns (bool) {
        if (role == CREDIBLE_BUILDER_ROLE && account == address(0)) {
            revert ZeroBuilderAddress();
        }

        return super._grantRole(role, account);
    }
}
