<div align="center">

<img src="https://phylax.systems/apple-touch-icon.png" alt="Phylax" width="76" height="76" />

<h1>Credible Registry</h1>

<p><b>On-chain registry of blocks marked credible by authorized Credible Layer builders.</b></p>

<p><sub>THE POLICY ENGINE FOR PROGRAMMABLE CAPITAL</sub></p>

<p>
  <img src="https://img.shields.io/badge/Credible_Layer-registry-0092FF?style=for-the-badge&labelColor=160F0C" alt="Credible Layer" />
  <img src="https://img.shields.io/badge/Solidity-0.8.20-160F0C?style=for-the-badge&logo=solidity&logoColor=white" alt="Solidity" />
  <img src="https://img.shields.io/badge/license-BUSL--1.1-160F0C?style=for-the-badge" alt="License: BUSL-1.1" />
</p>

<p>
  <a href="https://docs.phylax.systems"><b>Docs</b></a> &nbsp;·&nbsp;
  <a href="https://phylax.systems"><b>Website</b></a> &nbsp;·&nbsp;
  <a href="https://x.com/phylaxsystems"><b>X</b></a>
</p>

</div>

---

The Credible Registry tracks which blocks were marked credible by authorized block builder addresses.

## Where this integration applies

The registry and its consumers are Ethereum-specific protocol integrations. Ethereum has a subset
of Credible builders, so applications use the registry to distinguish their blocks from other
builders' blocks. StateOracle and the admin/DA verifiers are system-wide components, independent
of this gate. In L2 deployments where every transaction is protected by default, protocols do not
need a separate registry or guard to select protected blocks.

The contracts do not enforce a chain ID. Their behavior on other EVM chains, including the
zero-price exception below, describes code semantics rather than a recommendation to install
Ethereum guards on fully protected L2s.

For relocated imports, dependency installation and deployment entrypoints, see the
[registry migration guide](../REGISTRY_MIGRATION.md).

See [Production deployments](https://docs.phylax.systems/credible/credible-layer-contracts#production-deployments) for the Ethereum mainnet Registry address and verified ABI.

A whitelisted builder (an address with `CREDIBLE_BUILDER_ROLE`) can call `markCurrentBlockCredible(uint256 expectedBlockTimestamp)` to mark the current `block.number` as credible. The expected timestamp must exactly match `block.timestamp`, binding the signed marker transaction to its intended slot and making it revert if included in a later slot. Applications can query `isCredibleBlock()` and `lastCredibleBlock()`.

The latest credible block is stored in the ERC-7201 namespace `phylax.storage.CredibleRegistry`. Its stable storage location is exposed by the public `LAST_CREDIBLE_BLOCK_SLOT` constant so off-chain consumers and proof systems can read the raw word directly, while contract integrations should continue to use `lastCredibleBlock()`.

## Zero-gas-price simulations

On every chain, `isCredibleBlock()` also returns true without a marker when
`tx.gasprice == 0` and the current block is nonzero. This lets compatible
wallets simulate guarded transactions before a builder inserts the marker. The registry still
reads the marker storage slot so gas estimation includes that read; it does not write a marker
or emit an event. Positive-gas-price calls retain the marker requirement.

There is no chain-ID or base-fee restriction. On chains that permit real zero-price transactions,
those transactions can also use the exception during on-chain execution.

The result of `isCredibleBlock` therefore depends on the call context. Off-chain monitoring and
builder code must use `lastCredibleBlock()`, the marker storage slot, or `CredibleBlockMarked`
events to inspect actual marking. Block zero remains false.

Omitting fee fields does not guarantee that a wallet or RPC simulates at zero gas price. Simulations
using positive fees still need marker-aware support. A passing simulation does not arrange
credible-builder routing or guarantee inclusion: paid transactions still require the same-block
marker unless their consumer's existing fail-open or caller-bypass policy allows them.

## Registry integrations

This repository is also the authoritative source for its on-chain registry integrations:

- [Assertion integration: Assertion adopter](ASSERTION_ADOPTER.md) explains how protocol hooks
  can add assertions without changing upstream contracts.
- [Protocol integration: CredibleBlockGuard](PROTOCOL_GUARD.md) documents the released
  generic guard, its same-block marker ordering, default ten-block strict fail-open threshold,
  readiness check, and application-managed caller bypass.
- [Protocol integration: CredibleProxy](CREDIBLE_PROXY.md) applies the same guard to selected
  functions of an already-deployed upgradeable contract by inserting a forwarding hop between its
  proxy and implementation, without changing the implementation.
- [Safe integration: CredibleSafeGuard](SAFE_GUARD.md) documents the Safe owner-path guard,
  its intentionally different fail-open-on-registry-failure policy, module boundary, deployment,
  and JSON-only Transaction Builder workflow.

The generic guard preserves this repository’s released API: readiness check, virtual default
threshold, and caller bypass. Its compatibility-preserving inspection helpers are covered by
tests.

## Embedded builder timelock

The Registry implementation in this repository sets a **7-day minimum delay** for privileged operations. The Ethereum mainnet deployment uses a **3-day minimum**. During construction, the registry deploys a separate OpenZeppelin [`TimelockController`](https://docs.openzeppelin.com/contracts/5.x/api/governance#TimelockController) and makes itself the timelock's sole proposer, canceller, and executor. The timelock is deployed without an external admin and its executor role is never granted to the open `address(0)` sentinel.

Registry governance uses OpenZeppelin `AccessControl`. Accounts with `DEFAULT_ADMIN_ROLE` do not hold any timelock role and cannot submit arbitrary timelock calls. They can schedule operations through the registry's typed API:

- `scheduleWhitelistBuilder` / `executeWhitelistBuilder` / `cancelWhitelistBuilder`
- `scheduleDewhitelistBuilder` / `executeDewhitelistBuilder` / `cancelDewhitelistBuilder`
- `scheduleDelayUpdate` / `executeDelayUpdate` / `cancelDelayUpdate`

Each schedule call records a fresh salt internally, waits for the greater of the Registry minimum and the controller's configured delay, and permits at most one pending instance of the same operation. Whitelist and dewhitelist operations for the same builder cannot be pending simultaneously. Delay updates use OpenZeppelin predecessor dependencies to execute deterministically in scheduling order. Because cancelling a predecessor would permanently block its successors, pending delay updates must be cancelled in reverse scheduling order. Cancellation is restricted to `GUARDIAN_ROLE`, which is administered by `DEFAULT_ADMIN_ROLE`, while anyone can execute a matured operation through its typed facade. This lets governance replace a lost or compromised guardian. The matching execute or cancel call reconstructs the timelock operation, so callers do not need to track salts or predecessors. Builder callbacks require `msg.sender == address(registry.timelock())`; direct calls from a registry admin or any other account revert.

Whitelist and dewhitelist operations target the registry and grant or revoke `CREDIBLE_BUILDER_ROLE`. Direct calls to `grantRole`, `revokeRole`, or `renounceRole` for that role revert, so inherited `AccessControl` functions cannot bypass the timelock. Other roles, including `DEFAULT_ADMIN_ROLE`, retain the standard OpenZeppelin role-management behavior. Delay updates target the timelock itself because OpenZeppelin's `updateDelay` can only be invoked by a timelock self-call.

The generic `schedule`, `execute`, and `cancel` functions still exist at the address returned by `registry.timelock()`, but their roles are held only by the registry. Because the registry only relays the three operation types above, a compromised admin cannot queue an arbitrary call, instantly change the builder set, or open timelock execution.

Deploy with:

```shell
ADMIN=0x... GUARDIAN=0x... INITIAL_BUILDERS=0x...,0x... \
  forge script script/ethereum/DeployCredibleRegistry.s.sol \
  --rpc-url "$RPC" \
  --account deployer \
  --broadcast
```

`--account deployer` selects the Foundry keystore account that signs and pays for the deployment
(a `--private-key` or unlocked `--sender` may be used instead). `ADMIN` is a separate governance
address: it receives the registry's initial `DEFAULT_ADMIN_ROLE` and may differ from the deployer.
`GUARDIAN` receives the cancellation-only role administered by `DEFAULT_ADMIN_ROLE`. `INITIAL_BUILDERS` seeds
audited builders at deployment; at least one must mark a credible block before any
`CredibleBlockGuard` consumer can be deployed. Accounts with `DEFAULT_ADMIN_ROLE` can schedule,
guardians can cancel, and anyone can execute matured operations.

## Security assumptions

Timestamp binding does not distinguish competing blocks in the same slot because they have the same timestamp. The marker transaction is assumed to remain private until the validator signs the block header, and the validator is assumed not to equivocate.

## Development

This project uses Foundry v1.8.6. From the repository root, initialize dependencies with
`git submodule update --init --recursive`, then run the commands below from the repository root.
The root `forge build`, `forge test`, and `forge fmt` cover StateOracle and registry contracts.
PCL suites use 2.0.1, with 1.5.1 retained for the upstream signing compatibility suite.

### Build

```shell
forge build
```

### Test

```shell
forge test
```

### Format

```shell
forge fmt
```

Focused guard checks:

```shell
forge test --match-path test/ethereum/integrations/CredibleBlockGuard.t.sol
forge test --match-path test/ethereum/integrations/CredibleProxy.t.sol
FOUNDRY_PROFILE=safe-guard forge test --match-path test/ethereum/integrations/CredibleSafeGuard.t.sol
FOUNDRY_PROFILE=safe-guard forge test --match-path test/ethereum/integrations/CredibleSafeGuardScripts.t.sol
FOUNDRY_PROFILE=safe-guard forge test --match-path test/ethereum/integrations/safe/CredibleSafeGuardSafeIntegration.t.sol
```

Run the [complete live harness checks](PROTOCOL_GUARD.md#live-harness-checks) separately.

Focused assertion adopter checks:

```shell
forge test --match-path test/ethereum/integrations/AssertionAdapter.t.sol
FOUNDRY_PROFILE=assertion-adapter-pcl pcl test
```

---

<div align="center">
<sub><b>Phylax Systems</b> &nbsp;·&nbsp; <a href="https://docs.phylax.systems">Credible Layer docs</a> &nbsp;·&nbsp; <a href="https://phylax.systems">phylax.systems</a> &nbsp;·&nbsp; Licensed under BUSL-1.1</sub>
</div>
