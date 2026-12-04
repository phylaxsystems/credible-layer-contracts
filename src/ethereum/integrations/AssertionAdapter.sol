// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {IAssertionAdapter} from "./interfaces/IAssertionAdapter.sol";
import {ICredibleRegistry} from "../interfaces/ICredibleRegistry.sol";

/// @title AssertionAdapter
/// @author Phylax Systems
/// @notice Directly deployable assertion adopter for a single protocol integration and caller.
/// @dev A protocol hook touches this contract through {check}. Credible builders dispatch assertions
///      attached to this adapter through Credible Layer releases; this contract does not call them.
///      Passing `false` disables only the optional Credible-block gate for that call.
contract AssertionAdapter is IAssertionAdapter {
    /// @inheritdoc IAssertionAdapter
    ICredibleRegistry public immutable override credibleRegistry;

    /// @inheritdoc IAssertionAdapter
    uint256 public immutable override failOpenBlockThreshold;

    /// @inheritdoc IAssertionAdapter
    address public immutable override authorizedCaller;

    /// @notice The initial manager for this adapter's Credible Layer releases.
    address public immutable override initialProtocolManager;

    /// @notice Thrown when an address other than {authorizedCaller} calls {check}.
    error UnauthorizedCaller();
    /// @notice Thrown when the current block is not Credible while builders are live.
    error NonCredibleBlock();
    /// @notice Thrown when constructed with the zero address as the registry.
    error ZeroCredibleRegistryAddress();
    /// @notice Thrown when constructed with a zero fail-open threshold.
    error ZeroFailOpenBlockThreshold();
    /// @notice Thrown when constructed with the zero address as the authorized caller.
    error ZeroAuthorizedCaller();
    /// @notice Thrown when constructed with the zero address as the initial protocol manager.
    error ZeroInitialProtocolManager();
    /// @notice Thrown when the registry has never marked a Credible block.
    error CredibleRegistryNotReady();
    /// @notice Thrown when the registry reports a last Credible block beyond the current block.
    error FutureLastCredibleBlock(uint256 lastCredibleBlock, uint256 currentBlock);

    /// @param credibleRegistry_ The Credible Registry queried by the optional block gate.
    /// @param failOpenBlockThreshold_ Builder-silence gap tolerated before failing open.
    /// @param authorizedCaller_ The one protocol hook or contract allowed to call {check}.
    /// @param initialProtocolManager_ The initial manager for this adapter's Credible Layer releases.
    constructor(
        ICredibleRegistry credibleRegistry_,
        uint256 failOpenBlockThreshold_,
        address authorizedCaller_,
        address initialProtocolManager_
    ) {
        if (initialProtocolManager_ == address(0)) revert ZeroInitialProtocolManager();
        if (address(credibleRegistry_) == address(0)) revert ZeroCredibleRegistryAddress();
        if (failOpenBlockThreshold_ == 0) revert ZeroFailOpenBlockThreshold();
        if (authorizedCaller_ == address(0)) revert ZeroAuthorizedCaller();
        if (credibleRegistry_.lastCredibleBlock() == 0) revert CredibleRegistryNotReady();

        credibleRegistry = credibleRegistry_;
        failOpenBlockThreshold = failOpenBlockThreshold_;
        authorizedCaller = authorizedCaller_;
        initialProtocolManager = initialProtocolManager_;
    }

    /// @inheritdoc IAssertionAdapter
    /// @dev Returns no data. The disabled path intentionally performs no registry reads, but the
    ///      call still touches this adapter and therefore remains an assertion-dispatch surface on
    ///      Credible builders.
    function check(bool requireCredibleBlock) external view override {
        if (msg.sender != authorizedCaller) revert UnauthorizedCaller();
        if (!requireCredibleBlock) return;

        uint256 currentBlock = block.number;
        uint256 lastCredibleBlock = credibleRegistry.lastCredibleBlock();
        if (lastCredibleBlock > currentBlock) {
            revert FutureLastCredibleBlock(lastCredibleBlock, currentBlock);
        }

        if (currentBlock - lastCredibleBlock > failOpenBlockThreshold) return;
        if (!credibleRegistry.isCredibleBlock()) revert NonCredibleBlock();
    }
}
