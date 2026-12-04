// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.4;

import {CredibleBlockGuard} from "./CredibleBlockGuard.sol";
import {ICredibleRegistry} from "../interfaces/ICredibleRegistry.sol";

/// @title CredibleProxy
/// @author Phylax Systems
/// @notice Forwarding hop that applies the `CredibleBlockGuard` check to selected functions of an
///         already-deployed proxied contract, without changing its implementation.
/// @dev Install by pointing the existing proxy at this contract:
///      `existing proxy -> delegatecall CredibleProxy -> delegatecall implementation`.
///      Both hops are delegatecalls, so the host's address, storage, balance and `msg.sender` are
///      preserved. On each call the hop checks whether the selector is guarded. A guarded call must
///      pass the same decision as `onlyCredibleBlock` (bypass, then stale-builder fail-open, then
///      current credible block); every other call is forwarded unchanged.
///      Empty calldata uses selector 0x00000000 and is unguarded unless that selector is configured.
///      It shares that policy with short calldata that zero-pads to the same selector.
///
///      All configuration lives in this contract's own storage: the implementation, the guarded
///      selectors, the admin and queue mode as state variables, and bypasses in the inherited guard
///      namespace. The admin changes it by calling this contract directly. Running through the
///      host, the hop reads it with a staticcall to itself and never touches its state variables,
///      so they never alias the host's storage.
///
///      This contract is for hosts whose upgrade logic lives in the proxy (Transparent, Beacon,
///      custom). It does not answer `proxiableUUID()`, so a UUPS host refuses to upgrade to it.
contract CredibleProxy is CredibleBlockGuard {
    address private immutable SELF = address(this);

    // Read and written only when running on this contract (`address(this) == SELF`), never through
    // the host, where the same slots belong to the host.
    address private _implementation;
    bool private _queueNonCredibleCalls;
    address private _admin;
    // Position of each guarded selector in `_guardedSelectors`, plus one; zero when not guarded.
    mapping(bytes4 => uint256) private _guardedIndex;
    bytes4[] private _guardedSelectors;

    error NotDelegateCall();
    error UnexpectedDelegateCall();
    error NotCredibleProxyAdmin();
    error ImplementationHasNoCode();
    error NoGuardedSelectors();
    error QueuedCallWithValue();
    error NotGuardedSelector();
    error ImplementationAlreadyGuarded();
    error DuplicateGuardedSelector(bytes4 selector);

    /// @notice Emitted at the host address when queue mode defers a guarded call made outside a
    /// credible block. The call had no effect; `data` is the original calldata.
    event CredibleCallQueued(address indexed caller, bytes data);
    event CredibleProxyImplementationSet(address indexed implementation);
    event GuardedSelectorSet(bytes4 indexed selector, bool guarded);
    event CredibleProxyAdminSet(address indexed admin);
    event QueueNonCredibleCallsSet(bool queueNonCredibleCalls);

    /// @param credibleRegistry_ Registry consulted for the current block; must already be marked.
    /// @param implementation_ The host's current implementation, which this hop forwards to. Must
    /// not inherit CredibleBlockGuard itself, since the hop would shadow its guard functions.
    /// @param guardedSelectors_ At least one distinct selector that requires a credible block.
    /// Guarding a selector of this contract's own functions has no effect: those calls are answered
    /// here and never reach the guard.
    /// @param admin_ The only account that can change the configuration. It can point the protocol
    /// at any code, so use the protocol's upgrade authority (its timelock or proxy admin owner).
    /// Zero fixes the configuration.
    /// @param queueNonCredibleCalls_ When false, guarded calls outside a credible block revert with
    /// `NonCredibleBlock`, as with the guard. When true, they emit `CredibleCallQueued` and return
    /// without effect. Running a queued call means resubmitting its calldata to the host through
    /// the original entrypoint once the block is allowed; the hop records nothing about it.
    /// WARNING: whoever resubmits a queued call is its `msg.sender`, not the original caller. Only
    /// enable this when every guarded function is safe for anyone to call with the same calldata,
    /// i.e. it does not read `msg.sender` (or `msg.value`) for authorization, accounting or
    /// recipients. Otherwise resubmitted calls fail or, worse, act on behalf of the resubmitter.
    /// A queued call also returns success with no return data, so contract callers that do not
    /// decode return data (such as OpenZeppelin `SafeERC20`, or any call to a function that returns
    /// nothing) carry on as if it had taken effect.
    constructor(
        ICredibleRegistry credibleRegistry_,
        address implementation_,
        bytes4[] memory guardedSelectors_,
        address admin_,
        bool queueNonCredibleCalls_
    ) CredibleBlockGuard(credibleRegistry_) {
        if (guardedSelectors_.length == 0) {
            revert NoGuardedSelectors();
        }

        _setImplementation(implementation_);
        for (uint256 i; i < guardedSelectors_.length; ++i) {
            _addGuardedSelector(guardedSelectors_[i]);
        }
        _setAdmin(admin_);
        _setQueueNonCredibleCalls(queueNonCredibleCalls_);
    }

    modifier onlyDelegateCall() {
        _checkDelegateCall();

        _;
    }

    modifier onlyCredibleProxyAdmin() {
        _checkCredibleProxyAdmin();

        _;
    }

    // ----- Views -----
    // Through the host, each view calls this contract, where the configuration is stored.

    function credibleProxyImplementation() public view returns (address) {
        if (address(this) != SELF) {
            return CredibleProxy(payable(SELF)).credibleProxyImplementation();
        }

        return _implementation;
    }

    function credibleProxyAdmin() public view returns (address) {
        if (address(this) != SELF) {
            return CredibleProxy(payable(SELF)).credibleProxyAdmin();
        }

        return _admin;
    }

    function queuesNonCredibleCalls() public view returns (bool) {
        if (address(this) != SELF) {
            return CredibleProxy(payable(SELF)).queuesNonCredibleCalls();
        }

        return _queueNonCredibleCalls;
    }

    function guardedSelectors() external view returns (bytes4[] memory) {
        if (address(this) != SELF) {
            return CredibleProxy(payable(SELF)).guardedSelectors();
        }

        return _guardedSelectors;
    }

    /// @notice Whether calls to `selector` require a credible block.
    function isGuardedSelector(bytes4 selector) external view returns (bool guarded) {
        (, guarded) = credibleProxyRoute(selector);
    }

    /// @notice The implementation a call is forwarded to, and whether `selector` is guarded. The hop
    /// reads both with one staticcall to itself on every call.
    function credibleProxyRoute(bytes4 selector) public view returns (address implementation, bool guarded) {
        if (address(this) != SELF) {
            return CredibleProxy(payable(SELF)).credibleProxyRoute(selector);
        }

        return (_implementation, _guardedIndex[selector] != 0);
    }

    /// @dev Bypasses are kept in the guard's namespace in this contract's storage, so through the
    /// host this reads them from here. `isCurrentBlockAllowed` uses it too.
    function isCredibleBlockBypass(address account) public view override returns (bool) {
        if (address(this) != SELF) {
            return CredibleProxy(payable(SELF)).isCredibleBlockBypass(account);
        }

        return super.isCredibleBlockBypass(account);
    }

    // ----- Configuration, on this contract -----

    /// @notice Points the hop at a new implementation, for example after the protocol ships a new
    /// version, without reinstalling the hop.
    function setCredibleProxyImplementation(address implementation) external onlyCredibleProxyAdmin {
        _setImplementation(implementation);
    }

    /// @notice Adds `selectors` to the guarded set when `guarded` is true, or removes them.
    /// @dev Adding reverts for a selector that is already guarded; removing reverts for a selector
    /// that is not guarded.
    function setGuardedSelectors(bytes4[] calldata selectors, bool guarded) external onlyCredibleProxyAdmin {
        for (uint256 i; i < selectors.length; ++i) {
            if (guarded) {
                _addGuardedSelector(selectors[i]);
            } else {
                _removeGuardedSelector(selectors[i]);
            }
        }
    }

    function setCredibleBlockBypass(address account, bool bypassed) external onlyCredibleProxyAdmin {
        _setCredibleBlockBypass(account, bypassed);
    }

    /// @dev See the constructor's `queueNonCredibleCalls_` warning before enabling.
    function setQueueNonCredibleCalls(bool queueNonCredibleCalls) external onlyCredibleProxyAdmin {
        _setQueueNonCredibleCalls(queueNonCredibleCalls);
    }

    /// @notice Hands the configuration to another admin. Zero fixes the configuration for good.
    function setCredibleProxyAdmin(address admin) external onlyCredibleProxyAdmin {
        _setAdmin(admin);
    }

    // ----- Forwarding, through the host -----

    fallback(bytes calldata data) external payable onlyDelegateCall returns (bytes memory) {
        (address implementation, bool guarded) = credibleProxyRoute(msg.sig);
        if (guarded && !isCurrentBlockAllowed()) {
            if (!queuesNonCredibleCalls()) {
                revert NonCredibleBlock();
            }
            if (msg.value != 0) {
                revert QueuedCallWithValue();
            }

            emit CredibleCallQueued(msg.sender, data);
            return "";
        }

        return _delegate(implementation, data);
    }

    function _delegate(address implementation, bytes memory data) private returns (bytes memory result) {
        bool ok;
        (ok, result) = implementation.delegatecall(data);
        if (!ok) {
            // Solidity cannot revert with raw bytes, so bubble the implementation's revert data as is.
            assembly {
                revert(add(result, 32), mload(result))
            }
        }
    }

    function _setImplementation(address implementation) private {
        if (implementation.code.length == 0) {
            revert ImplementationHasNoCode();
        }
        if (_inheritsCredibleBlockGuard(implementation)) {
            revert ImplementationAlreadyGuarded();
        }

        _implementation = implementation;
        emit CredibleProxyImplementationSet(implementation);
    }

    function _setAdmin(address admin) private {
        _admin = admin;
        emit CredibleProxyAdminSet(admin);
    }

    function _setQueueNonCredibleCalls(bool queueNonCredibleCalls) private {
        _queueNonCredibleCalls = queueNonCredibleCalls;
        emit QueueNonCredibleCallsSet(queueNonCredibleCalls);
    }

    function _addGuardedSelector(bytes4 selector) private {
        if (_guardedIndex[selector] != 0) {
            revert DuplicateGuardedSelector(selector);
        }

        _guardedSelectors.push(selector);
        _guardedIndex[selector] = _guardedSelectors.length;
        emit GuardedSelectorSet(selector, true);
    }

    function _removeGuardedSelector(bytes4 selector) private {
        uint256 index = _guardedIndex[selector];
        if (index == 0) {
            revert NotGuardedSelector();
        }

        // Move the last selector into the removed one's position.
        uint256 length = _guardedSelectors.length;
        if (index != length) {
            bytes4 moved = _guardedSelectors[length - 1];
            _guardedSelectors[index - 1] = moved;
            _guardedIndex[moved] = index;
        }
        _guardedSelectors.pop();
        delete _guardedIndex[selector];
        emit GuardedSelectorSet(selector, false);
    }

    function _checkDelegateCall() private view {
        if (address(this) == SELF) {
            revert NotDelegateCall();
        }
    }

    /// @dev Configuration is written in this contract's own storage, so it must be changed directly,
    /// not through the host.
    function _checkCredibleProxyAdmin() private view {
        if (address(this) != SELF) {
            revert UnexpectedDelegateCall();
        }

        if (_admin == address(0) || msg.sender != _admin) {
            revert NotCredibleProxyAdmin();
        }
    }

    /// @dev Every CredibleBlockGuard exposes `credibleRegistry()`.
    function _inheritsCredibleBlockGuard(address implementation) private view returns (bool) {
        (bool ok, bytes memory registry) =
            implementation.staticcall(abi.encodeWithSelector(this.credibleRegistry.selector));
        return ok && registry.length == 32;
    }
}
