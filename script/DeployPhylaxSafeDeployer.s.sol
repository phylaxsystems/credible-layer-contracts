// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";

import {PhylaxSafeDeployer} from "../src/PhylaxSafeDeployer.sol";
import {CreateXDeployer} from "./CreateXDeployer.s.sol";

/// @notice Deploys {PhylaxSafeDeployer} through CreateX CREATE3 with a permissioned salt.
/// The address depends only on the broadcasting account and `SALT_PHYLAX_SAFE_DEPLOYER_NAME`,
/// so the same account gets the same address on every chain, whatever its nonce or the
/// constructor arguments. Every predicted Safe address depends on it: deploy from the final
/// account before any customer Safe address is whitelisted. Retain and secure this key for future
/// chains: loss prevents deployment there; compromise permits attacker-chosen owner/sender there.
/// Deploy and verify before supporting each chain. The current 0.8.36 artifact requires Cancun
/// MCOPY support; deployment alone can succeed on an earlier EVM while prediction/hand-over fail.
///
/// Configuration via environment variables:
/// - `PHYLAX_SAFE_DEPLOYER_OWNER`: the Phylax-controlled owner that can replace the sender (required).
/// - `PHYLAX_SAFE_DEPLOYER_SENDER`: the platform's sending address (required).
///
/// Example:
///   PHYLAX_SAFE_DEPLOYER_OWNER=0x... PHYLAX_SAFE_DEPLOYER_SENDER=0x... \
///     forge script script/DeployPhylaxSafeDeployer.s.sol --rpc-url "$RPC_URL" --account deployer --broadcast
contract DeployPhylaxSafeDeployer is Script, CreateXDeployer {
    function run() external returns (PhylaxSafeDeployer) {
        return
            deploy(
                msg.sender, vm.envAddress("PHYLAX_SAFE_DEPLOYER_OWNER"), vm.envAddress("PHYLAX_SAFE_DEPLOYER_SENDER")
            );
    }

    /// @param account The broadcasting account. Its address is the first 20 bytes of the salt.
    function deploy(address account, address owner, address sender) public returns (PhylaxSafeDeployer deployer) {
        vm.startBroadcast(account);
        deployer = PhylaxSafeDeployer(
            CREATE_X.deployCreate3(
                _generateCreateXSalt(account, SALT_PHYLAX_SAFE_DEPLOYER_NAME),
                abi.encodePacked(type(PhylaxSafeDeployer).creationCode, abi.encode(owner, sender))
            )
        );
        vm.stopBroadcast();

        console2.log("PhylaxSafeDeployer deployed at", address(deployer));
    }
}
