<div align="center">

<img src="https://phylax.systems/apple-touch-icon.png" alt="Phylax" width="76" height="76" />

<h1>Credible Layer Contracts</h1>

<p><b>Assertion coordination. Credible block marking. On-chain enforcement.</b></p>

<p>
  <a href="https://github.com/phylaxsystems/credible-layer-contracts/actions/workflows/solidity-test.yml"><img src="https://github.com/phylaxsystems/credible-layer-contracts/actions/workflows/solidity-test.yml/badge.svg" alt="Core CI" /></a>
  <a href="https://github.com/phylaxsystems/credible-layer-contracts/actions/workflows/integration-test.yml"><img src="https://github.com/phylaxsystems/credible-layer-contracts/actions/workflows/integration-test.yml/badge.svg" alt="Integration CI" /></a>
</p>

<p><a href="https://docs.phylax.systems"><b>Documentation</b></a> &nbsp;·&nbsp;
<a href="docs/ethereum/REGISTRY.md"><b>Registry &amp; integrations</b></a> &nbsp;·&nbsp;
<a href="CONTRIBUTING.md"><b>Contributing</b></a></p>

</div>

---

Smart contracts for the Credible Layer protocol, built with Foundry. StateOracle coordinates
assertions; the Credible Registry records builder-marked blocks and supplies application guards.

StateOracle and the verifiers are system-wide components. On Ethereum, only a subset of builders
enforces Credible assertions, so the registry and its consumers let applications gate execution
on those builders' blocks. L2 deployments that protect every transaction by default do not need
that registry gate. This is an architectural boundary, not an EVM chain-ID restriction; see
[registry applicability](docs/ethereum/REGISTRY.md#where-this-integration-applies).

Moving from `credible-registry`? Start with the [migration guide](docs/REGISTRY_MIGRATION.md)
for old-to-new import paths, Foundry remappings, npm imports, and deployment entrypoints.

## Repository map

| Path | Purpose |
| --- | --- |
| `src/`, `src/interfaces/`, `src/verification/` | Chain-independent StateOracle, verification, shared interfaces, and the Phylax Safe deployer |
| `src/ethereum/`, `src/ethereum/interfaces/` | Ethereum builder registry and its interface |
| `src/ethereum/integrations/` | Registry consumers: block guard, Safe guard, proxy, adapter, and module interfaces |
| `test/`, `script/` | Tests and deployment scripts; Ethereum-specific files mirror the source under `ethereum/` |
| [`docs/ethereum/`](docs/ethereum) | Registry integration and operational guides |
| [`examples/ethereum/`](examples/ethereum) | Runnable protocol guard examples |
| `test-pcl/ethereum/` | Credible cheatcode suites selected by root PCL profiles |
| [`bindings/rust/`](bindings/rust) | Versioned StateOracle bindings |
| `shell/` | Artifact generation, compatibility checks, and deployment helpers |

One root Foundry project builds and tests all contracts. Its compilation restrictions preserve
StateOracle’s Solidity 0.8.36 settings and the registry’s optimized 0.8.20 ceiling, including
Safe 1.3–1.5 compatibility builds. Existing StateOracle imports and ABI paths stay stable.

## Quick start

```sh
git clone --recurse-submodules https://github.com/phylaxsystems/credible-layer-contracts.git
cd credible-layer-contracts
# Install Foundry v1.8.6, then:
npm run build
npm test
npm run format:check
```

These npm scripts are command wrappers; Foundry builds use the pinned Git submodules.
The npm dependency supplies the versioned OpenZeppelin alias for registry source imports from
the published package. Plain `forge build`, `forge test`, and `forge fmt` cover the shared project from the repository root. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the full check matrix and PCL setup.

## Release contents

`npm run prepare` builds the shared project. Existing ABI paths are preserved, with registry ABIs
added under `artifacts/registry/` and registry interfaces under `artifacts/registry/interfaces/`.
The npm package also includes all contracts under `src/`, integration guides under `docs/`, and the shared license.
GitHub releases use the same generated ABI files. The contracts utility image builds the shared project.
Tags retain the repository's existing release versioning; this migration does not deploy contracts.

## Licensing

First-party code and documentation are licensed under [BUSL-1.1](LICENSE), including the
[registry](LICENSE) and Rust bindings. Standard BUSL-1.1 terms apply, retaining the registry's parameters:
production use is granted to customers under active contract, with a change date of
2030-08-07 and MIT as the change license. The transition occurs on that date or the fourth
anniversary of the first public distribution of a version, whichever comes first. This is source-available software.
Third-party code retains its upstream license; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Overview

The Credible Layer is a protocol that enables trustless and verifiable assertion execution
on smart contracts. This repository contains the core smart contracts that power the protocol.

### Components

```
                           +------------+------------+            +-------------------------+
###############            |                         |            |                         |
#             #            |                         |            |  Protocol               |
#    User     #----------->+      State Oracle       +----------->|  Admin                  |
#             #            |                         |            |  Verification           |
###############            |                         |            |                         |
                           +------------+------------+            +-------------------------+
                                        |
                                        |
                                        v
                           +------------+------------+
                           |                         |
                           |  Data Availability      |
                           |  Verification           |
                           |                         |
                           +-------------------------+
```

### The State Oracle

The state oracle coordinates protocol admins/managers and network operators.
Protocol admins attach assertions to their protocol by adding entries in the state oracle contract.
Network operators and/or block builders operate the assertion executor who adhere to the entries of
the contracts and enforce the validation of assertions.

#### State Oracle Behavior

- Each assertion adopter maintains a manager and a set of assertion windows, preserving the existing window storage layout and `getAssertionWindow` getter.
- A removed assertion ID can be added again at or after its previous deactivation block. There is no additional cooldown; re-add still requires the normal authorization, whitelist, DA verification, and capacity checks, followed by a new activation timelock.
- Activation and deactivation blocks are stored in the latest window and emitted in events for enforcement off-chain. Re-add replaces the window with a new activation block and zero deactivation; earlier lifecycle history remains in events.
- `hasAssertion` reports whether an ID has ever been associated with the adopter, including after removal. The assertion count increases on add and decreases on a removal request, rather than at the effective deactivation block.
- External admin verifiers (owner-based, whitelist) govern who may register new adopters.
- Managers select a registered DA verifier when adding each assertion, enabling per-assertion choice of data availability mechanism from a governance-managed registry.

### Protocol Admin Verification

The Protocol Admin Verification interface allows for methods to verify who the rightful admin
of a protocol is. This adapter acts as an oracle which verifies who has the administrative authority
over the protocol. It is needed for initial registration.

### Data Availability Verification

The Data Availability Verification interface ensures that the assertion bytecode is available.
Governance can register multiple DA verifiers in the DA verifier registry, and managers select
which registered verifier to use when adding each assertion. Two DA verifier implementations
are available:

- **`DAVerifierECDSA`**: Requires a signature over the assertion ID from a configured `DA_PROVER_ADDRESS`. When storing the assertion at the [Assertion DA](https://github.com/phylaxsystems/assertion-da), the user will receive the signature in return.
- **`DAVerifierOnChain`**: Validates that `keccak256(proof) == assertionId`, proving that the assertion bytecode is available on-chain through the proof data itself.

Typical data availability layers include network-hosted DA servers, decentralized DA networks, and the underlying network itself.

### State Oracle Administration

The State Oracle owner retains privileged controls as a safety net for protocol operations:

- **Add or remove admin verifiers:** Adjust which verification modules are authorized to verify ownership of new assertion adopters.
- **Register or revoke managers:** Directly assign, revoke, or reset managers for assertion adopters when necessary.
- **Remove assertions:** Forcefully deactivate assertions if malicious or unwanted logic is introduced, or if a project requests emergency removal.
- **Add or remove DA verifiers:** Adjust which data availability verification modules are authorized for use when adding assertions (`addDAVerifier`, `removeDAVerifier`).

These controls are intended strictly for emergency response scenarios—such as attacks or lost manager keys—and should be exercised with operational safeguards to avoid disrupting legitimate protocol activity.

### Deployment

The deployment scripts (`script/DeployCore.s.sol`, `script/DeployCoreWithCreateX.s.sol`, and `script/DeployCoreWithStaging.s.sol`) provision the core protocol with both `DAVerifierECDSA` and `DAVerifierOnChain` implementations. Both DA verifiers are deployed and registered in the DA verifier registry during initialization, allowing managers to select either mechanism when adding assertions.

### Environment Variables

Set the following environment variables before running the deployment scripts:

- `STATE_ORACLE_MAX_ASSERTIONS_PER_AA`
- `STATE_ORACLE_ASSERTION_TIMELOCK_BLOCKS`
- `STATE_ORACLE_ADMIN_ADDRESS`
- `DA_PROVER_ADDRESS`
- `DEPLOY_ADMIN_VERIFIER_OWNER` (true/false)
- `DEPLOY_ADMIN_VERIFIER_WHITELIST` (true/false)
- `ADMIN_VERIFIER_WHITELIST_ADMIN_ADDRESS` (required when whitelist verifier is enabled)
- `STATE_ORACLE_WHITELIST_ENABLED` (optional, defaults to true)
- `DEPLOY_ADMIN_VERIFIER_ALWAYS_APPROVE` (optional, defaults to false; testing only)
- `DEPLOYMENT_IS_TESTING` (must be true when the Always Approve verifier is enabled)

The following additional variables apply only to `DeployCoreWithStaging.s.sol`:

- `STAGING_STATE_ORACLE_MAX_ASSERTIONS_PER_AA`
- `STAGING_STATE_ORACLE_ASSERTION_TIMELOCK_BLOCKS`

### Deployment Overview

Running `DeployCore`, `DeployCoreWithCreateX`, or `DeployCoreWithStaging` will:

1. Deploy the DA verifier (ECDSA) and log its address.
2. Deploy the DA verifier (OnChain) and log its address.
3. Deploy `AdminVerifierOwner` if `DEPLOY_ADMIN_VERIFIER_OWNER=true` and log its address.
4. Deploy `AdminVerifierWhitelist` if `DEPLOY_ADMIN_VERIFIER_WHITELIST=true` (using `ADMIN_VERIFIER_WHITELIST_ADMIN_ADDRESS` as constructor default admin and initial whitelist admin) and log its address.
5. Deploy `AdminVerifierAlwaysApprove` if `DEPLOY_ADMIN_VERIFIER_ALWAYS_APPROVE=true` and `DEPLOYMENT_IS_TESTING=true`, and log its address.
6. Deploy the `StateOracle` implementation and log its address.
7. Deploy the proxy, initialize it with the configured admin verifiers, DA verifiers, and initial whitelist state, and log the proxy address.

`DeployCoreWithStaging` repeats the last two steps for the staging oracle. It inherits the CreateX deployment path, so both State Oracle implementations, both proxies, both DA verifiers, and every selected admin verifier use named CREATE3 salts.

For a local testing deployment with registration whitelisting disabled and the Always Approve verifier enabled, combine the required values above with:

```sh
DEPLOYMENT_IS_TESTING=true \
STATE_ORACLE_WHITELIST_ENABLED=false \
DEPLOY_ADMIN_VERIFIER_OWNER=false \
DEPLOY_ADMIN_VERIFIER_WHITELIST=false \
DEPLOY_ADMIN_VERIFIER_ALWAYS_APPROVE=true \
forge script script/DeployCoreWithStaging.s.sol --rpc-url "$RPC_URL" --private-key "$DEPLOYER_PRIVATE_KEY" --broadcast
```

Console output will include labeled addresses for each deployed contract, e.g.:

```
DA Verifier (ECDSA) deployed at <address>
DA Verifier (OnChain) deployed at <address>
Admin Verifier (Owner) deployed at <address>
Admin Verifier (Whitelist) deployed at <address>
State Oracle Implementation deployed at <address>
State Oracle Proxy deployed at <address>
```

### Interactive deployment wizard

Run the terminal wizard from the repository root:

```sh
make deploy
```

The wizard uses the deterministic CreateX deployment backend and guides you through:

- production or testing mode, plus an optional staging State Oracle;
- admin verifier selection and assignment to the production and/or staging oracle;
- ECDSA and/or on-chain DA verification, independently assigned to each State Oracle;
- initial State Oracle whitelist state and addresses;
- optional explorer verification using `ETHERSCAN_API_KEY`;
- all State Oracle limits, timelocks, admins, and verifier-specific addresses; and
- a Foundry keystore account selected from `cast wallet list`.

The wallet password and explorer API key are read without echoing. The password is checked before
deployment and stored only in a temporary mode-`600` file that is removed when the wizard exits.
Before broadcasting, the wizard prints a redacted Forge command and a complete configuration
summary. After broadcasting, it reads Foundry's receipt file and prints every deployment address,
block number, transaction hash, and proxy admin address.

Testing mode also exposes the `Super Admin` and `Always Approve` admin verifiers. These options are
rejected by the Solidity deployment backend unless testing mode is explicitly enabled. Both testing
verifiers use named CREATE3 salts, as do every production and staging contract deployed by the wizard.
Every broadcast entrypoint in `DeployTestingAdminVerifiers.s.sol` likewise requires
`DEPLOYMENT_IS_TESTING=true`.

### Phylax Safe deployer

`PhylaxSafeDeployer` creates a project's Safe 1.4.1 at an address known before the customer's
signer is, and in the same transaction makes that signer the Safe's only owner with threshold 1.

- `predictSafe(projectId)` returns the Safe address. It depends only on the deployer's address,
  the canonical Safe 1.4.1 factory and fallback handler, the SafeL2 1.4.1 singleton
  (`SAFE_L2_SINGLETON`, also used on Ethereum L1), and the project id.
- `deploySafe(projectId, signer, signature)` can be called only by `sender`. It needs the
  signer's EIP-712 `SafeClaim(bytes32 projectId,address signer)` signature in the domain
  `PhylaxSafeDeployer`, version `1`, the current chain id, and the deployer's address. It still
  works when someone else already created the Safe through the factory. Each project is handed over
  at most once per deployer (`isHandedOver`); a second call reverts with `SafeAlreadyHandedOver`,
  even if the customer later makes the deployer a Safe owner again.
- The deployer starts with hand-overs paused (`sender` is `address(0)`). The owner (`Ownable2Step`)
  sets and replaces `sender` with `setSender`. Neither the owner nor `sender` changes any address.
  Setting `sender` to `address(0)` pauses hand-overs again. `renounceOwnership` always reverts, so
  the sender can always be rotated or paused.

`sender` is the trust root: it chooses the owner of every Safe not yet handed over. A claim proves
only that the signer holds its key, not that the signer belongs to the project; project ids are not
bound to customers on-chain. A stolen sending key lets an attacker sign a claim with their own EOA
and take any project's Safe that has not been handed over. The owner can rotate the sender or pause
hand-overs with `setSender(address(0))`; this does not recover Safes already handed over. Claims
accept EOA signatures only: 65-byte `r,s,v` with `v` of 0, 1, 27 or 28, or 64-byte EIP-2098 compact
signatures; ERC-1271 is unsupported. Claims have no expiry.

A project's Safe address matches across chains that use the same deployer address. Claims are
chain-scoped, so that Safe can have a different owner on each chain, chosen by that chain's
`sender`.

#### Deployment

Each environment has its own deployer and its own sender: `ethereum-staging`,
`ethereum-production`, `linea-staging` and `linea-production`. `script/DeployPhylaxSafeDeployer.s.sol`
deploys it through CreateX CREATE2 with the salt named
`credible-layer-phylax-safe-deployer-<environment>`, and rejects any other environment name. The salt
has no permissioned sender and cross-chain redeploy protection off, so the address commits only to
the environment and the init code: the pinned build of `src/PhylaxSafeDeployer.sol` and the
constructor `owner`. Each environment has its own deployer address, so `ethereum-staging` and
`linea-staging` predict different Safe addresses for the same project. The same environment, build
and owner give the same address on supported chains, from any broadcasting account. No broadcasting key is a trust root:
anyone can deploy that instance, and no one can deploy other code or another owner at its address.

The sender is not in the init code. Every deployment starts paused, and the owner Safe enables that
chain's sender with `setSender` after verifying the deployment. A sender retired on one chain
therefore never regains power on a chain deployed later. The owner is in the init code: an owner
Safe retired on one chain is still the owner wherever the deployer is deployed later, until it
transfers ownership there, so keep a retired owner Safe under Phylax control.

`foundry.toml` pins the build (Solidity 0.8.36, optimizer off, EVM `cancun`, no metadata hash, so
the checkout path does not change it), and `test_CreationCodeIsPinned` records its hash. Changing
the pinned creation bytecode changes every deployer address; update that test only on purpose,
before the first deployment customers rely on. Recompute the deployer and Safe addresses if they
were calculated with an earlier build. Settle each environment's owner Safe before any customer
Safe address is whitelisted, and record it with the commit.

Before broadcasting, the script requires a known environment, the published CreateX runtime code
hash, the safe-deployments v1.4.1 code hashes at the factory, SafeL2 singleton and fallback handler,
and an empty target address. The owner must have code and return a well-formed `getOwners()` list
with no zero or sentinel addresses and a `getThreshold()` between one and the owner count. On
every chain, independently confirm that this is the intended Phylax Safe with the intended
signers and threshold.

The owner Safe must exist at the same address on every chain. Create it with
`createProxyWithNonce`, not `createChainSpecificProxyWithNonce` (whose address includes the chain
id), and record its factory, singleton, setup data and salt nonce: a different factory or singleton
gives a different address. On a new chain, recreate it there first with those same inputs, and
check that it lands at the recorded owner address.
Recreating replays the original setup, so it starts with the original signers and threshold: only
rely on that address while Phylax controls that original quorum, and check the recreated Safe's
current owners and threshold (and update them to match the other chains) before using it. The script logs
the environment, address and owner, and checks the address, `owner()`, `sender() == address(0)`,
`pendingOwner()` and a `predictSafe` call. Those checks run in Forge's local simulation, not on the
chain.

Before broadcasting to a new chain, run this read-only call against its target RPC. The probe
copies one byte with `MCOPY` and returns `0x2a`. Proceed only if the RPC returns that value.

```sh
cast call --rpc-url "$RPC_URL" --create 0x602a6000536001600060015e60016001f3
```

```sh
PHYLAX_SAFE_DEPLOYER_ENVIRONMENT=ethereum-staging \
PHYLAX_SAFE_DEPLOYER_OWNER=0x... \
forge script script/DeployPhylaxSafeDeployer.s.sol --rpc-url "$RPC_URL" --account deployer --broadcast
```

Run it without `--broadcast` to print the address before deploying. Then, before any configuration
or whitelisting:

1. Confirm the creation transaction's receipt. If it reverted, check the address from
   `predictDeployer` with `cast code --rpc-url "$RPC_URL" "$PHYLAX_SAFE_DEPLOYER"`. Another
   broadcaster may have deployed the same instance after simulation, in which case CreateX
   reverts. If the address is empty, investigate the revert before retrying.
   If there is code there or the script stopped with `DeployerAlreadyDeployed`, check the existing
   instance's history before continuing to the live ownership checks in step 2. Read its `SenderUpdated`,
   `OwnershipTransferStarted`, `OwnershipTransferred` and `SafeHandedOver` logs since creation, and
   check `isHandedOver(projectId)` for every project you expect to be fresh. A project handed over
   once can never be handed over again by that deployer.
2. Read the live chain, with the RPC you deployed to: `owner()` is the owner Safe, `sender()` and
   `pendingOwner()` are `address(0)`, and this returns a nonzero address:

   ```sh
   cast call --rpc-url "$RPC_URL" "$PHYLAX_SAFE_DEPLOYER" "predictSafe(bytes32)(address)" "$(cast to-bytes32 0x00)"
   ```

   This checks the deployed instance in addition to the pre-broadcast `MCOPY` probe.
3. Have the owner Safe call `setSender(<environment sender>)`. Before configuration or whitelisting,
   confirm a `SenderUpdated(0x0, <environment sender>)` log from this deployer in a mined transaction
   and read `sender()` on the live chain: a Safe transaction with nonzero `safeTxGas` can succeed
   while its inner call fails.

Before each deployment, run `test/fork/PhylaxSafeDeployerMainnetFork.t.sol` with
`ETHEREUM_EXECUTION_HTTPS_RPC_URL` set: it runs the script and one hand-over against the real CreateX
and Safe 1.4.1 contracts on an Ethereum mainnet fork. For Linea and other chains, use the script's
preflight and the `MCOPY` probe on the target RPC. CI has no RPC, so it skips the fork test. Chains
with other Safe 1.4.1 addresses (zkSync-style) are unsupported.

To verify the contract on an explorer, use the same compiler settings and constructor argument:

```sh
forge verify-contract "$PHYLAX_SAFE_DEPLOYER" src/PhylaxSafeDeployer.sol:PhylaxSafeDeployer \
  --chain "$CHAIN_ID" --compiler-version 0.8.36 --compilation-profile safe-deployer --evm-version cancun \
  --constructor-args "$(cast abi-encode 'constructor(address)' "$PHYLAX_SAFE_DEPLOYER_OWNER")"
```

#### Consumers

Consumers read each environment's deployer address from their configuration. Treat a Safe as the
customer's only after a confirmed `SafeHandedOver(projectId, safe, signer)` log from the configured
deployer on that chain, together with the Safe's sole owner and threshold of one; Safe existence or
the transaction sender (the relayer) alone does not establish customer ownership. Monitor each
deployer for `SenderUpdated`, `OwnershipTransferStarted` and `OwnershipTransferred`; ownership and
the right to call `setSender` change only at `OwnershipTransferred`.

## Installation

See the [changelog](CHANGELOG.md) for release behavior and compatibility notes.

### Rust bindings

Versioned Alloy bindings for the StateOracle interfaces are maintained under
[`bindings/rust`](bindings/rust). They expose the historical `0.2.0` interface as
`credible_layer_contracts::state_oracle::v1::IStateOracleV1` and the interface
introduced in `0.3.0` as `credible_layer_contracts::state_oracle::v2::IStateOracleV2`.
Future breaking changes add another interface generation rather than replacing
an existing one. The committed ABI snapshots allow the Rust crate to compile
without installing Foundry.

### Solidity development

1. Clone the repository:

```bash
git clone --recurse-submodules https://github.com/phylaxsystems/credible-layer-contracts.git
cd credible-layer-contracts
```

2. Install dependencies:

```bash
git submodule update --init --recursive
```

### CreateX

The forge scripts `script/DeployCoreWithCreateX.s.sol`, `script/DeployCoreWithStaging.s.sol`, `script/DeployWizard.s.sol`, and `script/DeployTestingAdminVerifiers.s.sol` use the CreateX contract factory to maintain stable protocol contract addresses. CREATE3 derives each address from the deployer and a contract-specific salt, so transaction order, deployer nonce, and contract init code do not change it. Production and staging State Oracles use different salts; the testing-only SuperAdmin and AlwaysApprove verifiers also have distinct salts shared by the wizard and standalone testing script. `script/DeployPhylaxSafeDeployer.s.sol` uses CreateX CREATE2 instead, so its address also commits to the init code (see [Phylax Safe deployer](#phylax-safe-deployer)).

The fixed address must be empty when first deployed. On a retained chain, rerunning a salt whose contract already exists will revert; preserve the existing proxy and upgrade it for code changes, or reset the chain before performing a clean redeployment.
The deployment address of CreateX is `0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed`.
If CreateX is not deployed on your chain, you will find a helper script to deploy CreateX at
`shell/deploy_create_x.sh`.

Run

```sh
FUNDER_PRIVATE_KEY="0x..." \
RPC_URL="" \
./shell/deploy_create_x.sh
```

`Note: The funder account will send 0.5 ether to the deployer account of CreateX.`

For more information about CreateX see https://github.com/pcaversaccio/createx.

### Testing with Anvil

Start a fresh local node in one terminal:

```sh
anvil
```

In another terminal, run these commands from the repository root. The key below is a public
test key: never fund or reuse it on a live network.

```sh
cast rpc anvil_setBalance "0x8d63e0FE87CA36E06a076584fCA651A684D4c97d" "0xDE0B6B3A7640000" --rpc-url http://localhost:8545

FUNDER_PRIVATE_KEY="0xac431098061ca49f5b36121d01a17d30e1d0624227d08b583ff328f1efe0d4a2" \
RPC_URL="http://localhost:8545" \
./shell/deploy_create_x.sh

STATE_ORACLE_MAX_ASSERTIONS_PER_AA=5 \
STATE_ORACLE_ASSERTION_TIMELOCK_BLOCKS=10 \
STATE_ORACLE_ADMIN_ADDRESS=0xD2EfB83dd46094775188d927323b2523EaE3d087 \
DA_PROVER_ADDRESS=0x670cFA8781BF365Aefb6c048CDc522B857946C71 \
DEPLOY_ADMIN_VERIFIER_OWNER=true \
DEPLOY_ADMIN_VERIFIER_WHITELIST=true \
STATE_ORACLE_WHITELIST_ENABLED=true \
ADMIN_VERIFIER_WHITELIST_ADMIN_ADDRESS=0xD2EfB83dd46094775188d927323b2523EaE3d087 \
forge script script/DeployCoreWithCreateX.s.sol --rpc-url http://localhost:8545 --private-key 0xac431098061ca49f5b36121d01a17d30e1d0624227d08b583ff328f1efe0d4a2 --broadcast
```

Use the labeled addresses printed by Forge for this run, and retain
`broadcast/DeployCoreWithCreateX.s.sol/31337/run-latest.json` as its transaction record
(replace `31337` if you changed Anvil's chain ID). Do not treat illustrative addresses from
older documentation as deployment results.

In this example the contracts are deployed by

```
// keccak256("credible-layer-sandbox-deployer")
Private Key: 0xac431098061ca49f5b36121d01a17d30e1d0624227d08b583ff328f1efe0d4a2
Account: (0x8d63e0FE87CA36E06a076584fCA651A684D4c97d)
```

When broadcasting `script/DeployCoreWithCreateX.s.sol` with the above key, the contracts will always be
deployed at the same addresses on a clean chain. Neither init code nor nonce influences address generation.

## Compatibility Checks

Two snapshots guard the surfaces that break consumers silently. Both run on every pull request and
are reproducible locally.

| Check | Baseline | Verify | Refresh |
| --- | --- | --- | --- |
| Published ABI | base branch | `make check-abi` | not applicable |
| Storage layout | base revision's `.storage-layout` in CI; candidate snapshot for local drift | `bash shell/check_storage_layout.sh <base-ref>` | `make update-storage-layout` |

CI compares storage with the same base revision as the ABI gate, so updating a snapshot alongside
an incompatible slot/type change cannot bless the change. A safe additive change passes only when
the candidate snapshot is also current. Missing or invalid baselines fail closed. The storage
script returns `0` for compatible/current, `1` for a stale candidate snapshot, `2` for a break and
`3` when comparison cannot run. `make check-storage-layout` without a base remains a local snapshot
drift check, not a historical compatibility proof.

Before npm, GitHub release artifacts or contracts-utils images can publish, a read-only job runs
`bash shell/qualify_release.sh`. It requires successful `solidity-test.yml` push CI on `main` or
`linea` for the exact `GITHUB_SHA`, including successful compatibility, release-configuration and
Rust-binding jobs in that run attempt. PR merge-commit checks, skipped jobs, older green runs
superseded by failures, and checks for another SHA do not qualify. The script uses
`GITHUB_REPOSITORY`, `GITHUB_SHA` and `GH_TOKEN` (Actions read access); it records its receipt in
`GITHUB_STEP_SUMMARY` when available. No publishing credentials are granted to this job.

CI runs on both publishing branches. Qualification waits up to ten minutes for CI to appear;
the job's twenty-minute timeout bounds the full wait. API denial, incomplete results and missing
or failed checks block publication. Once CI succeeds, rerun the publishing workflow if its
qualification timed out. Manual publication of a feature-branch commit without qualifying branch
CI is intentionally refused. RC/stable tags are still human cuts. This does not configure branch
protection or establish compatibility against every supported release baseline.

The ABI check compares the working tree against the same contracts at a base revision. Nothing is
committed for it: the published ABI is a release artifact, generated by `shell/create_artifacts.sh`
into a gitignored `artifacts/` and published on tag, so a second copy in the repository would only
duplicate it. The baseline is built in a temporary worktree and thrown away.

```sh
make check-abi                          # against origin/main
make check-abi ABI_BASE_REF=<ref>       # against any revision
```

It covers the contracts published by `shell/create_artifacts.sh`, plus `AdminVerifierWhitelist`,
whose signatures the dapp seed script calls by literal string. Entries are keyed by function
selector and event topic0, so reordering by the toolchain never causes a failure. A removed entry,
a changed parameter or return type, a changed `indexed` layout, or tightened state mutability fails
the check; new functions and events are reported as additive rather than breaking.

`make` reports any failed recipe as `Error 2`, so a purely additive change shows `Error 2` locally.
CI treats that case as a warning and lets the build pass. The script's own exit codes are
`0` unchanged, `1` additive, `2` breaking, `3` could not run.

One change is invisible to this check by construction: swapping two parameters of the same type, such
as the two `address` arguments of `addToWhitelist(address,address)`, leaves the canonical signature
and therefore the selector untouched. No selector-based comparison can detect it, so review argument
order by hand.
