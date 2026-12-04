// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.13;

import {ICredibleRegistry} from "../../interfaces/ICredibleRegistry.sol";
import {IInitialProtocolManager} from "../../../interfaces/IInitialProtocolManager.sol";

/// @title IAssertionAdapter
/// @author Phylax Systems
/// @notice Hook-agnostic assertion adopter and optional Credible-block gate for one protocol caller.
interface IAssertionAdapter is IInitialProtocolManager {
    /// @notice Touches the adapter so its attached assertions can run and optionally gates the call
    ///         on Credible-block inclusion while the builder set is live.
    /// @param requireCredibleBlock Whether to enforce the Credible-block gate for this call.
    function check(bool requireCredibleBlock) external view;

    /// @notice The Credible Registry queried when the block gate is enabled.
    function credibleRegistry() external view returns (ICredibleRegistry);

    /// @notice The maximum live-builder gap before the block gate fails open.
    function failOpenBlockThreshold() external view returns (uint256);

    /// @notice The only address permitted to call {check}.
    function authorizedCaller() external view returns (address);
}
