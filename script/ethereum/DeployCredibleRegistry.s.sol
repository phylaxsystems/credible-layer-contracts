// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.20;

import {Script, console2} from "forge-std/Script.sol";

import {CredibleRegistry} from "../../src/ethereum/CredibleRegistry.sol";

/// @notice Deploys a {CredibleRegistry} whose builder allowlist is gated behind an embedded 7-day
/// timelock. The registry deploys and becomes the sole proposer, canceller, and executor of a
/// separate {TimelockController}. `ADMIN` receives `DEFAULT_ADMIN_ROLE`, `GUARDIAN` receives the
/// cancellation-only role administered by `DEFAULT_ADMIN_ROLE`, and `INITIAL_BUILDERS` are seeded
/// so one can mark a credible block before guarded consumers are deployed.
///
/// Configuration via environment variables:
/// - `ADMIN`: the initial holder of the registry's `DEFAULT_ADMIN_ROLE` (required).
/// - `GUARDIAN`: the initial holder of the registry's `GUARDIAN_ROLE` (required).
/// - `INITIAL_BUILDERS`: comma-separated audited builder addresses (required).
///
/// The timelock has no external admin, and its executor role is not open to `address(0)`.
///
/// Example:
///   ADMIN=0x... GUARDIAN=0x... INITIAL_BUILDERS=0x...,0x... \
///     forge script script/ethereum/DeployCredibleRegistry.s.sol \
///     --rpc-url "$RPC" --account deployer --broadcast
///
/// `--account deployer` selects the deployment signer; `ADMIN` is the separate governance account
/// that receives `DEFAULT_ADMIN_ROLE`.
contract DeployCredibleRegistry is Script {
    function run() external returns (CredibleRegistry registry) {
        address admin = vm.envAddress("ADMIN");
        address guardian = vm.envAddress("GUARDIAN");
        address[] memory initialBuilders = vm.envAddress("INITIAL_BUILDERS", ",");

        vm.startBroadcast();

        registry = new CredibleRegistry(admin, guardian, initialBuilders);

        vm.stopBroadcast();

        console2.log("CredibleRegistry:", address(registry));
        console2.log("TimelockController:", address(registry.timelock()));
        console2.log("Default admin:", admin);
        console2.log("Guardian:", guardian);
        console2.log("Initial builder count:", initialBuilders.length);
        console2.log("Timelock delay (seconds):", registry.timelock().getMinDelay());
    }
}
