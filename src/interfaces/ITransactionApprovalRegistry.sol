// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title ITransactionApprovalRegistry
/// @notice Manager-issued transaction approvals for one project's opted-in assertion checks.
/// @dev Deploy one instance per project on its chain and environment. Its address is the project namespace;
///      the dApp and opting-in checks must pin that same address. A grant has no effect on any other check.
///      The constructor fixes the manager address, which can be a Safe and need not hold any StateOracle role.
///
///      The registry accepts opaque digests. This shared V1 recipe contains no assertion or project ID:
///      isolation comes from the deployment, and participating checks deliberately share the same approval.
///
///      For both digests and all transaction types, `chainId` is the execution chain's ID. The dApp uses the
///      invalidation's network chain ID as a uint64; the assertion uses `uint64(block.chainid)`. Do not use
///      `ph.getTxObject().chain_id`: it is zero for legacy transactions without a signed chain ID.
///      The remaining fields come from the outer transaction (`ph.getTxObject()` in the assertion): `from` and `to`
///      are addresses, `value` is uint256 in wei, and `input` is the full calldata, including any selector and leading zeros.
///
///      V1 excludes transactions with a missing or zero recipient. The dApp must not prepare an approval for either.
///      `ph.getTxObject()` reports `to == address(0)` for both contract creation and calls to address zero.
///      In that case the assertion must skip both exact-sender and open-sender lookups and run its normal checks.
///
///      inputHash   = keccak256(input)
///      exactDigest = keccak256(abi.encode(bytes8("EXACT_V1"), chainId, from, to, value, inputHash))
///      openDigest  = keccak256(abi.encode(bytes8("OPEN_V1"),  chainId,       to, value, inputHash))
///
///      Use standard ABI encoding, not packed encoding. The bytes8 tags are ASCII, right-padded with zeros.
///      For an open sender, omit `from`; do not substitute the zero address. Neither digest is a signed tx hash.
///      The manager approves one digest. An assertion supporting both forms reads `getApproval(exactDigest)`
///      at candidate pre-state. Only on a successful miss does it try `getApproval(openDigest)` at the same snapshot.
///      A live exact approval wins even with a zero ceiling. Use new tags when changing the recipe.
interface ITransactionApprovalRegistry {
    /// @notice The registry manager created or replaced the approval for `digest`.
    event Approved(bytes32 indexed digest, address indexed issuer, uint256 maxUsdcOutflow);

    /// @notice The registry manager revoked `digest`. Emitted even if no entry existed.
    event Revoked(bytes32 indexed digest);

    /// @notice The supplied manager address is zero.
    error InvalidConfiguration();

    /// @notice The caller is not this registry's manager.
    error NotManager();

    /// @notice The constructor-set account authorized to approve or revoke entries in this registry.
    function manager() external view returns (address);

    /// @notice Approval lifetime in seconds from the last grant. Zero disables time-based expiry.
    function approvalDuration() external view returns (uint64);

    /// @notice Creates or replaces one approval under the registry's lifetime policy. Only the manager may call.
    /// @dev The implementation sets one duration in seconds at deployment. Zero disables time-based expiry;
    ///      otherwise the approval expires at the grant's block timestamp plus the duration. Reapproval restarts it.
    /// @param digest Opaque digest computed by the producer.
    /// @param maxUsdcOutflow Inclusive per-transaction ceiling in six-decimal USDC units; type(uint256).max is uncapped.
    function approve(bytes32 digest, uint256 maxUsdcOutflow) external;

    /// @notice Removes one approval. Only the registry manager may call.
    /// @param digest The exact digest to remove; a separately granted open-sender approval is unaffected.
    function revoke(bytes32 digest) external;

    /// @notice Reads only the supplied digest, without consuming an approval or enforcing its ceiling.
    /// @dev An approval is live until revoked or expired. A failed or malformed pre-state read must not
    ///      authorize an exception.
    /// @param digest Opaque digest computed by the consumer.
    /// @return approved Whether this digest has a live approval.
    /// @return maxUsdcOutflow Per-use ceiling if approved, otherwise zero. An approved zero ceiling permits no outflow.
    function getApproval(bytes32 digest) external view returns (bool approved, uint256 maxUsdcOutflow);
}
