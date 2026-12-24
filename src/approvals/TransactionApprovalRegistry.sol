// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ITransactionApprovalRegistry} from "../interfaces/ITransactionApprovalRegistry.sol";

/// @title TransactionApprovalRegistry
/// @notice One approval registry per project. Only checks that explicitly consult it honor an approval.
contract TransactionApprovalRegistry is ITransactionApprovalRegistry {
    /// @inheritdoc ITransactionApprovalRegistry
    address public immutable override manager;
    /// @inheritdoc ITransactionApprovalRegistry
    uint64 public immutable override approvalDuration;

    struct Approval {
        uint256 expiresAt;
        uint256 maxUsdcOutflow;
    }

    mapping(bytes32 digest => Approval) private approvals;

    /// @param manager_ Only account authorized to approve or revoke, independent of project enrollment.
    /// @param approvalDuration_ Seconds from grant to exclusive expiry, or zero to disable time-based expiry.
    constructor(address manager_, uint64 approvalDuration_) {
        if (manager_ == address(0)) revert InvalidConfiguration();
        manager = manager_;
        approvalDuration = approvalDuration_;
    }

    modifier onlyManager() {
        if (msg.sender != manager) revert NotManager();
        _;
    }

    /// @inheritdoc ITransactionApprovalRegistry
    function approve(bytes32 digest, uint256 maxUsdcOutflow) external override onlyManager {
        // A missing entry expires at zero. An unlimited entry outlives any Ethereum block timestamp.
        uint256 expiresAt = approvalDuration == 0 ? type(uint256).max : block.timestamp + approvalDuration;
        approvals[digest] = Approval(expiresAt, maxUsdcOutflow);
        emit Approved(digest, msg.sender, maxUsdcOutflow);
    }

    /// @inheritdoc ITransactionApprovalRegistry
    function revoke(bytes32 digest) external override onlyManager {
        delete approvals[digest];
        emit Revoked(digest);
    }

    /// @inheritdoc ITransactionApprovalRegistry
    function getApproval(bytes32 digest) external view override returns (bool approved, uint256 maxUsdcOutflow) {
        Approval storage entry = approvals[digest];
        if (block.timestamp >= entry.expiresAt) return (false, 0);
        return (true, entry.maxUsdcOutflow);
    }
}
