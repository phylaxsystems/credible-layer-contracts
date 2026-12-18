// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";

import {PhylaxSafeDeployer} from "../src/PhylaxSafeDeployer.sol";
import {CreateXDeployer} from "./CreateXDeployer.s.sol";

/// @notice Deploys {PhylaxSafeDeployer} through CreateX CREATE2.
/// Each environment (`ethereum-staging`, `ethereum-production`, `linea-staging`,
/// `linea-production`) has its own deployer. The address commits to the environment's salt name,
/// `SALT_PHYLAX_SAFE_DEPLOYER_NAME` + "-" + environment, and to the exact init code: the pinned
/// 0.8.36 build plus the constructor `owner` and `sender`. The salt is not permissioned and has
/// cross-chain redeploy protection off, so any account can deploy that same instance, and only that
/// instance, at the same address on every chain with CreateX. No broadcasting key is a trust root.
/// To reach the same address on a new chain, deploy with the original constructor owner and sender
/// from the same commit, then rotate them on-chain if they changed. Every predicted Safe address
/// depends on the deployer address, so fix the owner and sender before any customer Safe address is
/// whitelisted. The 0.8.36 artifact requires Cancun MCOPY support; deployment alone can succeed on an
/// earlier EVM while prediction/hand-over fail.
///
/// Configuration via environment variables:
/// - `PHYLAX_SAFE_DEPLOYER_ENVIRONMENT`: one of the four environment names above (required).
/// - `PHYLAX_SAFE_DEPLOYER_OWNER`: the Phylax-controlled Safe that can replace the sender (required).
/// - `PHYLAX_SAFE_DEPLOYER_SENDER`: the environment's sending address (required).
///
/// Example:
///   PHYLAX_SAFE_DEPLOYER_ENVIRONMENT=ethereum-staging PHYLAX_SAFE_DEPLOYER_OWNER=0x... \
///   PHYLAX_SAFE_DEPLOYER_SENDER=0x... \
///     forge script script/DeployPhylaxSafeDeployer.s.sol --rpc-url "$RPC_URL" --account deployer --broadcast
contract DeployPhylaxSafeDeployer is Script, CreateXDeployer {
    /// @notice The canonical Safe 1.4.1 addresses PhylaxSafeDeployer uses, and their safe-deployments
    ///         v1.4.1 `canonical` code hashes.
    address public constant SAFE_PROXY_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address public constant SAFE_L2_SINGLETON = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address public constant SAFE_FALLBACK_HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;
    bytes32 public constant SAFE_PROXY_FACTORY_CODE_HASH =
        0x50c3cdc4074750a7a974204a716c999edd37482f907608d960b2b025ee0b3317;
    bytes32 public constant SAFE_L2_SINGLETON_CODE_HASH =
        0xb1f926978a0f44a2c0ec8fe822418ae969bd8c3f18d61e5103100339894f81ff;
    bytes32 public constant SAFE_FALLBACK_HANDLER_CODE_HASH =
        0x7c6007a5d711cea8dfd5d91f5940ec29c7f200fe511eb1fc1397b367af3c42f9;

    error UnknownEnvironment(string environment);
    error OwnerIsSender(address account);
    error OwnerIsNotContract(address owner);
    error UnexpectedCode(address account, bytes32 codeHash);
    error DeployerAlreadyDeployed(address deployer);
    error DeploymentMismatch(address deployer);

    function run() external returns (PhylaxSafeDeployer) {
        return deploy(
            vm.envString("PHYLAX_SAFE_DEPLOYER_ENVIRONMENT"),
            msg.sender,
            vm.envAddress("PHYLAX_SAFE_DEPLOYER_OWNER"),
            vm.envAddress("PHYLAX_SAFE_DEPLOYER_SENDER")
        );
    }

    /// @param environment One of `ethereum-staging`, `ethereum-production`, `linea-staging`, `linea-production`.
    /// @param account The broadcasting account. It does not affect the address.
    function deploy(string memory environment, address account, address owner, address sender)
        public
        returns (PhylaxSafeDeployer deployer)
    {
        bytes32 salt = environmentSalt(environment);
        address predicted = predictDeployer(environment, owner, sender);
        _checkBeforeBroadcast(owner, sender, predicted);

        console2.log("Environment:", environment);
        console2.log("PhylaxSafeDeployer:", predicted);
        console2.log("Owner:", owner);
        console2.log("Sender:", sender);

        vm.startBroadcast(account);
        deployer = PhylaxSafeDeployer(CREATE_X.deployCreate2(salt, _initCode(owner, sender)));
        vm.stopBroadcast();

        if (
            address(deployer) != predicted || deployer.owner() != owner || deployer.sender() != sender
                || deployer.pendingOwner() != address(0)
        ) revert DeploymentMismatch(address(deployer));
    }

    /// @notice The deployer address for an environment and its constructor arguments, on any chain.
    function predictDeployer(string memory environment, address owner, address sender) public pure returns (address) {
        // CreateX guards a salt with a zero-address prefix and redeploy protection off as keccak256(abi.encode(salt)).
        return vm.computeCreate2Address(
            keccak256(abi.encode(environmentSalt(environment))), keccak256(_initCode(owner, sender)), address(CREATE_X)
        );
    }

    /// @notice The CreateX salt for `environment`: no permissioned sender, no cross-chain redeploy protection.
    function environmentSalt(string memory environment) public pure returns (bytes32) {
        return _generateCreateXSalt(address(0), environmentSaltName(environment));
    }

    /// @notice The salt name for `environment`. Reverts unless it is one of the four environments.
    function environmentSaltName(string memory environment) public pure returns (string memory) {
        bytes32 name = keccak256(bytes(environment));
        if (
            name != keccak256("ethereum-staging") && name != keccak256("ethereum-production")
                && name != keccak256("linea-staging") && name != keccak256("linea-production")
        ) revert UnknownEnvironment(environment);
        return string.concat(SALT_PHYLAX_SAFE_DEPLOYER_NAME, "-", environment);
    }

    function _checkBeforeBroadcast(address owner, address sender, address predicted) internal view {
        if (owner == sender) revert OwnerIsSender(owner);
        // The owner must be a contract (a Phylax Safe), not an EOA or a typo.
        if (owner.code.length == 0) revert OwnerIsNotContract(owner);
        _checkCode(SAFE_PROXY_FACTORY, SAFE_PROXY_FACTORY_CODE_HASH);
        _checkCode(SAFE_L2_SINGLETON, SAFE_L2_SINGLETON_CODE_HASH);
        _checkCode(SAFE_FALLBACK_HANDLER, SAFE_FALLBACK_HANDLER_CODE_HASH);
        if (predicted.code.length != 0) revert DeployerAlreadyDeployed(predicted);
    }

    function _checkCode(address account, bytes32 expected) private view {
        if (account.codehash != expected) revert UnexpectedCode(account, account.codehash);
    }

    function _initCode(address owner, address sender) private pure returns (bytes memory) {
        return abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(owner, sender));
    }
}
