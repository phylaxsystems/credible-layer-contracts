// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";

import {
    PhylaxSafeDeployer,
    SAFE_141_FALLBACK_HANDLER,
    SAFE_141_FALLBACK_HANDLER_CODE_HASH,
    SAFE_141_L2_SINGLETON,
    SAFE_141_L2_SINGLETON_CODE_HASH,
    SAFE_141_PROXY_FACTORY,
    SAFE_141_PROXY_FACTORY_CODE_HASH
} from "../src/PhylaxSafeDeployer.sol";
import {CreateXDeployer} from "./CreateXDeployer.s.sol";

/// @notice Deploys one environment's {PhylaxSafeDeployer} through CreateX CREATE2, with hand-overs
///         paused. The address commits to the environment and the init code (the pinned build and
///         the owner), so the same environment and owner give the same address on every chain, from
///         any broadcaster. After deploying, the owner Safe calls `setSender`. See the README's
///         "Phylax Safe deployer" section for the runbook.
///
/// Configuration via environment variables:
/// - `PHYLAX_SAFE_DEPLOYER_ENVIRONMENT`: `ethereum-staging`, `ethereum-production`, `linea-staging`
///   or `linea-production`.
/// - `PHYLAX_SAFE_DEPLOYER_OWNER`: the Phylax Safe that owns the deployer.
contract DeployPhylaxSafeDeployer is Script, CreateXDeployer {
    string private constant SALT_NAME_PREFIX = "credible-layer-phylax-safe-deployer-";
    // Published runtime hash: https://github.com/pcaversaccio/createx#deployments
    bytes32 private constant CREATE_X_CODE_HASH = 0xbd8a7ea8cfca7b4e5f5041d7d4b17bc317c5ce42cfbc42066a00cf26b43eb53f;

    error UnknownEnvironment(string environment);
    error OwnerIsNotSafe(address owner);
    error UnexpectedCode(address account, bytes32 codeHash);
    error DeployerAlreadyDeployed(address deployer);
    error DeploymentMismatch(address deployer);

    function run() external returns (PhylaxSafeDeployer) {
        return deploy(
            vm.envString("PHYLAX_SAFE_DEPLOYER_ENVIRONMENT"), msg.sender, vm.envAddress("PHYLAX_SAFE_DEPLOYER_OWNER")
        );
    }

    /// @param account The broadcasting account. It does not affect the address.
    function deploy(string memory environment, address account, address owner)
        public
        returns (PhylaxSafeDeployer deployer)
    {
        bytes32 salt = _salt(environment);
        bytes memory initCode = _initCode(owner);
        address predicted = _predict(salt, initCode);

        _checkCode(address(CREATE_X), CREATE_X_CODE_HASH);
        _checkCode(SAFE_141_PROXY_FACTORY, SAFE_141_PROXY_FACTORY_CODE_HASH);
        _checkCode(SAFE_141_L2_SINGLETON, SAFE_141_L2_SINGLETON_CODE_HASH);
        _checkCode(SAFE_141_FALLBACK_HANDLER, SAFE_141_FALLBACK_HANDLER_CODE_HASH);
        _checkOwnerIsSafe(owner);
        if (predicted.code.length != 0) revert DeployerAlreadyDeployed(predicted);

        console2.log("Environment:", environment);
        console2.log("PhylaxSafeDeployer:", predicted);
        console2.log("Owner:", owner);

        vm.startBroadcast(account);
        deployer = PhylaxSafeDeployer(CREATE_X.deployCreate2(salt, initCode));
        vm.stopBroadcast();

        // These reads run in the script's simulation; verify the live chain too (README).
        if (
            address(deployer) != predicted || deployer.owner() != owner || deployer.sender() != address(0)
                || deployer.pendingOwner() != address(0) || deployer.predictSafe(bytes32(0)) == address(0)
        ) revert DeploymentMismatch(address(deployer));
        console2.log("Hand-overs are paused. Next: the owner Safe calls setSender(<environment sender>).");
    }

    /// @notice The deployer address for an environment and owner, on any chain with CreateX.
    function predictDeployer(string memory environment, address owner) public pure returns (address) {
        return _predict(_salt(environment), _initCode(owner));
    }

    /// @dev No permissioned sender (anyone can deploy this init code), no cross-chain redeploy protection.
    function _salt(string memory environment) private pure returns (bytes32) {
        bytes32 name = keccak256(bytes(environment));
        if (
            name != keccak256("ethereum-staging") && name != keccak256("ethereum-production")
                && name != keccak256("linea-staging") && name != keccak256("linea-production")
        ) revert UnknownEnvironment(environment);
        return _generateCreateXSalt(address(0), string.concat(SALT_NAME_PREFIX, environment));
    }

    /// @dev CreateX guards a zero-prefix salt with redeploy protection off as keccak256(abi.encode(salt)).
    function _predict(bytes32 salt, bytes memory initCode) private pure returns (address) {
        return vm.computeCreate2Address(keccak256(abi.encode(salt)), keccak256(initCode), address(CREATE_X));
    }

    function _initCode(address owner) private pure returns (bytes memory) {
        return abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(owner));
    }

    /// @dev A sanity check, not proof of the intended Safe: the owner must have code and answer like a
    ///      Safe, with 0 < threshold <= owners and no zero or sentinel owner. This rejects EOAs, typos,
    ///      precompiles, other code and the singleton itself (threshold 1 with no owners).
    function _checkOwnerIsSafe(address owner) private view {
        if (owner.code.length == 0) revert OwnerIsNotSafe(owner);
        (bool thresholdOk, bytes memory threshold) = owner.staticcall(abi.encodeWithSignature("getThreshold()"));
        (bool ownersOk, bytes memory owners) = owner.staticcall(abi.encodeWithSignature("getOwners()"));
        if (!thresholdOk || !ownersOk || threshold.length != 32 || owners.length < 64) revert OwnerIsNotSafe(owner);
        // Read the address[] encoding by hand so a malformed reply reverts with OwnerIsNotSafe.
        (uint256 offset, uint256 count) = abi.decode(owners, (uint256, uint256));
        uint256 required = abi.decode(threshold, (uint256));
        if (offset != 32 || count != (owners.length - 64) / 32 || owners.length % 32 != 0) {
            revert OwnerIsNotSafe(owner);
        }
        if (required == 0 || required > count) revert OwnerIsNotSafe(owner);
        for (uint256 i; i < count; ++i) {
            uint256 entry;
            assembly ("memory-safe") {
                entry := mload(add(owners, add(96, mul(i, 32))))
            }
            if (entry <= 1 || entry > type(uint160).max) revert OwnerIsNotSafe(owner);
        }
    }

    function _checkCode(address account, bytes32 expected) private view {
        if (account.codehash != expected) revert UnexpectedCode(account, account.codehash);
    }
}
