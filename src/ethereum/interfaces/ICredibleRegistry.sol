// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.4;

/// @title ICredibleRegistry
/// @author Phylax Systems
/// @notice Interface for the on-chain Credible Registry that tracks the latest block marked
///         credible by an authorized credible block builder.
/// @dev The registry retains only the latest credible block; historical marks are available from
///      `CredibleBlockMarked` events.
interface ICredibleRegistry {
    /// @notice Marks the current `block.number` as credible. Callable only by a whitelisted builder.
    /// @param expectedBlockTimestamp Must equal `block.timestamp`, binding the marker transaction to
    /// its intended slot so it reverts if included in a later slot.
    function markCurrentBlockCredible(uint256 expectedBlockTimestamp) external;

    /// @notice Returns whether the current block is the latest block marked credible, or the call
    /// qualifies for the zero-gas-price simulation bypass.
    /// @dev Only the latest marker is stored, so credibility can only be answered for the current
    /// block; historical marks are available from `CredibleBlockMarked` events. Calls with
    /// `tx.gasprice == 0` return true for the current nonzero block on every chain, including real
    /// zero-price transactions where supported. This does not update registry state; use
    /// `lastCredibleBlock()` to inspect the actual marker during simulations or RPC reads.
    /// @return True if `block.number` is the latest credible block or the simulation bypass applies.
    function isCredibleBlock() external view returns (bool);

    /// @notice Returns the most recent block number that was marked credible.
    /// @dev Returns 0 if no block has been marked credible. Block 0 itself cannot be represented as
    /// credible.
    /// @return The latest block number marked credible, or 0 when none has been marked.
    function lastCredibleBlock() external view returns (uint256);
}
