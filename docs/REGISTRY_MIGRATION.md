# Registry migration

This project was imported from `phylaxsystems/credible-registry` at
`d8e9ba1f89ea6e23aad228a629bc38766afb681b`. Only the current tracked project files and exact
public dependency commits were imported; private repository history was not copied.

## Import path changes

Replace the old `credible-registry/` dependency prefix with `credible-layer-contracts/` for
Foundry, or `@phylax-systems/credible-layer-contracts/` for npm. Then update the suffix:

| Old path inside credible-registry | New path inside credible-layer-contracts |
| --- | --- |
| `src/CredibleRegistry.sol` | `src/ethereum/CredibleRegistry.sol` |
| `src/CredibleBlockGuard.sol` | `src/ethereum/integrations/CredibleBlockGuard.sol` |
| `src/CredibleSafeGuard.sol` | `src/ethereum/integrations/CredibleSafeGuard.sol` |
| `src/CredibleProxy.sol` | `src/ethereum/integrations/CredibleProxy.sol` |
| `src/AssertionAdapter.sol` | `src/ethereum/integrations/AssertionAdapter.sol` |
| `src/ICredibleRegistry.sol` | `src/ethereum/interfaces/ICredibleRegistry.sol` |
| `src/IAssertionAdapter.sol` | `src/ethereum/integrations/interfaces/IAssertionAdapter.sol` |
| `src/IInitialProtocolManager.sol` | `src/interfaces/IInitialProtocolManager.sol` |

A prefix-only remapping is insufficient. Existing StateOracle paths are unchanged; the shared
`IInitialProtocolManager` declaration remains outside the Ethereum module.

### Foundry consumers

From your consuming project's root, install a reviewed commit or tag containing this migration:

```sh
CONTRACTS_REF="<reviewed-commit-or-tag>"
forge install "phylaxsystems/credible-layer-contracts@$CONTRACTS_REF"
git submodule update --init --recursive
```

Add these entries to your project's `remappings.txt` (adjust the install directory if needed):

```text
credible-layer-contracts/=lib/credible-layer-contracts/
@openzeppelin-v5.6.1/contracts/=lib/credible-layer-contracts/lib/openzeppelin-contracts-v5.6.1/contracts/
```

For example:

```solidity
// Before: import {ICredibleRegistry} from "credible-registry/src/ICredibleRegistry.sol";
import {ICredibleRegistry} from "credible-layer-contracts/src/ethereum/interfaces/ICredibleRegistry.sol";
```

Keep the versioned OpenZeppelin alias separate from your application's existing OpenZeppelin
dependency. `CredibleRegistry` and `AssertionAdapter` require Solidity 0.8.20; consumer compilation
units importing them must be compatible with that exact version. This repository's multi-compiler
configuration is not a requirement to replace your application's configuration wholesale.

### npm consumers

Once a release containing the migrated sources is published, install that exact release:

```sh
CONTRACTS_VERSION="<published-version-containing-the-migration>"
npm install "@phylax-systems/credible-layer-contracts@$CONTRACTS_VERSION"
```

Use the scoped package name, with your compiler configured to resolve `node_modules`:

```solidity
import {CredibleRegistry} from "@phylax-systems/credible-layer-contracts/src/ethereum/CredibleRegistry.sol";
import {ICredibleRegistry} from "@phylax-systems/credible-layer-contracts/src/ethereum/interfaces/ICredibleRegistry.sol";
```

The package supplies the exact OpenZeppelin 5.6.1 npm alias used by registry imports. It does not
include Git submodules or runnable tests/scripts; use the Git checkout for development and deployment.

## Repository commands and deployment

- Run all builds, tests, deployments, and examples from the repository root.
- Registry ABIs are published under `artifacts/registry/` in the shared npm package.
- Existing deployed addresses, roles, storage slots, and public interfaces are unaffected.
- Registry deployment entrypoints live in `script/ethereum/`; StateOracle's existing
  entrypoints stay in `script/`. Environment variables and broadcast filenames are unchanged.
- Ethereum tests live in `test/ethereum/` and `test-pcl/ethereum/`; integration guides and
  runnable examples live in `docs/ethereum/` and `examples/ethereum/`.

One `foundry.toml` preserves compiler and optimizer settings through compilation restrictions,
including the Safe compatibility matrix and PCL profiles. Production dependency revisions are
retained in `lib/`; both suites now share the existing root forge-std pin. Solidity changes cover
import paths, formatting, license headers and documentation corrections, not contract logic.
Source paths and metadata changes mean rebuilt bytecode is not
byte-for-byte identical to earlier deployments.

## Cutover order

1. Merge the contracts-repository import after CI and license review.
2. Merge the source repository's redirect/retirement change.
3. Update downstream dependencies to a reviewed contracts-repository commit or release.
4. Archive the old repository when maintainers have completed downstream migration.

Do not remove the old checkout or retire its workflow before the destination is available on main.

## Licensing

At the repository owner's direction, first-party code and documentation now consistently use
the standard BUSL-1.1 terms, including SPDX headers and package metadata. The existing registry's
additional use grant, 2030-08-07 change date, and MIT change license parameters are retained;
the standard earlier-of-change-date/fourth-anniversary rule applies. Upstream third-party licenses
are unchanged; see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

Migration modifications made on 2026-12-02 and 2026-12-03: project paths, workflow and package integration,
license identifiers, and contributor documentation. Contract logic is unchanged.
