// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.4;

import {ICredibleRegistry} from "../interfaces/ICredibleRegistry.sol";

abstract contract CredibleBlockGuard {
    uint256 public constant DEFAULT_FAIL_OPEN_BLOCK_THRESHOLD = 10;

    /// @notice ERC-7201 storage slot for the guard's namespaced storage.
    /// @dev Derived as `keccak256(abi.encode(uint256(keccak256("phylax.storage.CredibleBlockGuard"))
    /// - 1)) & ~bytes32(uint256(0xff))`. The guard keeps no sequential storage, so inheriting it
    /// (in any position) never shifts the inheriting contract's storage layout, which keeps it safe
    /// to add to an already-deployed upgradeable contract. This layout is not compatible with earlier
    /// versions of the guard that stored the bypass mapping sequentially.
    bytes32 public constant CREDIBLE_BLOCK_GUARD_STORAGE_SLOT =
        0x7d84a5cb74cae34e0dd1df39e30dd41b76428f4d2776b82ea4dbd06d96425b00;

    ICredibleRegistry private immutable CREDIBLE_REGISTRY;

    /// @custom:storage-location erc7201:phylax.storage.CredibleBlockGuard
    struct CredibleBlockGuardStorage {
        mapping(address => bool) credibleBlockBypass;
    }

    error NonCredibleBlock();
    error CredibleRegistryNotReady();
    error ZeroBypassAddress();
    error ZeroCredibleRegistryAddress();

    event CredibleBlockBypassSet(address indexed account, bool bypassed);

    constructor(ICredibleRegistry credibleRegistry_) {
        if (address(credibleRegistry_) == address(0)) {
            revert ZeroCredibleRegistryAddress();
        }
        if (credibleRegistry_.lastCredibleBlock() == 0) {
            revert CredibleRegistryNotReady();
        }

        CREDIBLE_REGISTRY = credibleRegistry_;
    }

    modifier onlyCredibleBlock() {
        _checkCredibleBlock();

        _;
    }

    function credibleRegistry() public view returns (ICredibleRegistry) {
        return CREDIBLE_REGISTRY;
    }

    function failOpenBlockThreshold() public view virtual returns (uint256) {
        return DEFAULT_FAIL_OPEN_BLOCK_THRESHOLD;
    }

    /// @dev Virtual so that a contract running in another contract's storage context, such as
    /// `CredibleProxy`, can read the bypass from its own storage.
    function isCredibleBlockBypass(address account) public view virtual returns (bool) {
        return _getCredibleBlockGuardStorage().credibleBlockBypass[account];
    }

    /// @notice Whether a call from `msg.sender` would currently pass `onlyCredibleBlock`.
    /// @dev This preserves this repository's released bypass semantics: a configured caller
    /// bypasses the registry check. For all other callers, a current credible block is required
    /// while the builder set is live; the guard fails open only after the strict threshold.
    function isCurrentBlockAllowed() public view returns (bool) {
        return isCredibleBlockBypass(msg.sender) || _failOpenActive() || CREDIBLE_REGISTRY.isCredibleBlock();
    }

    /// @notice Whether the guard currently fails open because credible builders are stale.
    /// @dev A gap exactly equal to `failOpenBlockThreshold()` remains fail-closed; the gap must
    /// be strictly greater. Registry read failures are not caught by this generic guard and can
    /// revert callers; see `CredibleSafeGuard` for the Safe-specific fail-open-on-read-failure
    /// policy.
    function failOpenActive() public view returns (bool) {
        return _failOpenActive();
    }

    function _checkCredibleBlock() internal view {
        if (!isCurrentBlockAllowed()) {
            revert NonCredibleBlock();
        }
    }

    function _failOpenActive() internal view returns (bool) {
        uint256 lastCredibleBlock = CREDIBLE_REGISTRY.lastCredibleBlock();
        uint256 currentBlock = block.number;

        return currentBlock > lastCredibleBlock && currentBlock - lastCredibleBlock > failOpenBlockThreshold();
    }

    function _setCredibleBlockBypass(address account, bool bypassed) internal {
        if (account == address(0)) {
            revert ZeroBypassAddress();
        }

        _getCredibleBlockGuardStorage().credibleBlockBypass[account] = bypassed;

        emit CredibleBlockBypassSet(account, bypassed);
    }

    function _getCredibleBlockGuardStorage() private pure returns (CredibleBlockGuardStorage storage $) {
        assembly {
            $.slot := CREDIBLE_BLOCK_GUARD_STORAGE_SLOT
        }
    }
}
