// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.13;

/// @title IInitialProtocolManager
/// @author Phylax Systems
/// @notice Optional declaration of a contract's intended initial assertion manager.
/// @dev This declaration does not register the contract or grant manager permissions. StateOracle
///      does not read this interface: registerAssertionAdopter verifies the caller through a
///      registered admin verifier, applies the caller whitelist when enabled, and records that
///      caller as manager. Any onboarding service using this declaration must separately arrange
///      that registration; no such automation is implemented by this interface.
///      Read StateOracle.getManager to determine the actual manager after registration or transfer.
interface IInitialProtocolManager {
    /// @notice The intended initial manager, not proof of current StateOracle authorization.
    /// @return The intended initial protocol manager address.
    function initialProtocolManager() external view returns (address);
}
