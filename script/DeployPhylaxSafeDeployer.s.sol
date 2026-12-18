// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";

import {PhylaxSafeDeployer} from "../src/PhylaxSafeDeployer.sol";
import {CreateXDeployer} from "./CreateXDeployer.s.sol";

/// @notice Deploys {PhylaxSafeDeployer} through CreateX CREATE3 with a permissioned salt.
/// Each environment (`ethereum-staging`, `ethereum-production`, `linea-staging`,
/// `linea-production`) has its own deployer. The address depends only on the broadcasting account
/// and the environment's salt name, `SALT_PHYLAX_SAFE_DEPLOYER_NAME` + "-" + environment, so
/// environments sharing a chain and broadcaster get distinct addresses, and one environment keeps
/// its address on every chain with CreateX, whatever the nonce or the constructor arguments. Every
/// predicted Safe address depends on it: deploy from the final account before any customer Safe
/// address is whitelisted. Retain and secure this key for future chains: loss prevents deployment
/// there; compromise permits attacker-chosen owner/sender there. Deploy and verify before
/// supporting each chain. The current 0.8.36 artifact requires Cancun MCOPY support; deployment
/// alone can succeed on an earlier EVM while prediction/hand-over fail.
///
/// Configuration via environment variables:
/// - `PHYLAX_SAFE_DEPLOYER_ENVIRONMENT`: one of the four environment names above (required).
/// - `PHYLAX_SAFE_DEPLOYER_OWNER`: the Phylax-controlled owner that can replace the sender (required).
/// - `PHYLAX_SAFE_DEPLOYER_SENDER`: the environment's sending address (required).
///
/// Example:
///   PHYLAX_SAFE_DEPLOYER_ENVIRONMENT=ethereum-staging PHYLAX_SAFE_DEPLOYER_OWNER=0x... \
///   PHYLAX_SAFE_DEPLOYER_SENDER=0x... \
///     forge script script/DeployPhylaxSafeDeployer.s.sol --rpc-url "$RPC_URL" --account deployer --broadcast
contract DeployPhylaxSafeDeployer is Script, CreateXDeployer {
    error UnknownEnvironment(string environment);

    function run() external returns (PhylaxSafeDeployer) {
        return deploy(
            vm.envString("PHYLAX_SAFE_DEPLOYER_ENVIRONMENT"),
            msg.sender,
            vm.envAddress("PHYLAX_SAFE_DEPLOYER_OWNER"),
            vm.envAddress("PHYLAX_SAFE_DEPLOYER_SENDER")
        );
    }

    /// @param environment One of `ethereum-staging`, `ethereum-production`, `linea-staging`, `linea-production`.
    /// @param account The broadcasting account. Its address is the first 20 bytes of the salt.
    function deploy(string memory environment, address account, address owner, address sender)
        public
        returns (PhylaxSafeDeployer deployer)
    {
        string memory saltName = environmentSaltName(environment);
        vm.startBroadcast(account);
        deployer = PhylaxSafeDeployer(
            CREATE_X.deployCreate3(
                _generateCreateXSalt(account, saltName),
                abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(owner, sender))
            )
        );
        vm.stopBroadcast();

        console2.log("PhylaxSafeDeployer for", environment, "deployed at", address(deployer));
    }

    /// @notice The CREATE3 salt name for `environment`. Reverts unless it is one of the four environments.
    function environmentSaltName(string memory environment) public pure returns (string memory) {
        bytes32 name = keccak256(bytes(environment));
        if (
            name != keccak256("ethereum-staging") && name != keccak256("ethereum-production")
                && name != keccak256("linea-staging") && name != keccak256("linea-production")
        ) revert UnknownEnvironment(environment);
        return string.concat(SALT_PHYLAX_SAFE_DEPLOYER_NAME, "-", environment);
    }
}
