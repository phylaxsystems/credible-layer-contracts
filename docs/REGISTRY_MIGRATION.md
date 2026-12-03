# Registry migration

This project was imported from `phylaxsystems/credible-registry` at
`d8e9ba1f89ea6e23aad228a629bc38766afb681b`. Only the current tracked project files and exact
public dependency commits were imported; private repository history was not copied.

## Consumers

- Use `phylaxsystems/credible-layer-contracts` as the repository dependency.
- Import `CredibleRegistry.sol` from `credible-layer-contracts/src/ethereum/`.
- Import `CredibleBlockGuard.sol`, `CredibleSafeGuard.sol`, `CredibleProxy.sol`, and
  `AssertionAdapter.sol` from `credible-layer-contracts/src/ethereum/integrations/`.
- Import `ICredibleRegistry.sol` from `credible-layer-contracts/src/ethereum/interfaces/`
  and `IAssertionAdapter.sol` from `credible-layer-contracts/src/ethereum/integrations/interfaces/`.
  The chain-independent `IInitialProtocolManager.sol` lives in `credible-layer-contracts/src/interfaces/`.
- With Foundry, use `credible-layer-contracts/=lib/credible-layer-contracts/` and import the
  new paths above. The old interface paths require updates; a prefix-only remapping is insufficient.
- Run all builds, tests, deployments, and examples from the repository root.
- Registry ABIs are published under `artifacts/registry/` in the shared npm package.
- Existing deployed addresses, roles, storage slots, and public interfaces are unaffected.
- Registry deployment entrypoints live in `script/ethereum/`; StateOracle's existing
  entrypoints stay in `script/`. Environment variables and broadcast filenames are unchanged.
- Ethereum tests live in `test/ethereum/` and `test-pcl/ethereum/`; integration guides and
  runnable examples live in `docs/ethereum/` and `examples/ethereum/`.

One `foundry.toml` preserves compiler and optimizer settings through compilation restrictions,
including the Safe compatibility matrix and PCL profiles. Production dependency revisions are
retained in `lib/`; both suites now share the existing root forge-std pin. Solidity changes are import paths
and license headers only. Source paths and metadata changes mean rebuilt bytecode is not
byte-for-byte identical to earlier deployments.

## Cutover order

1. Merge the contracts-repository import after CI and license review.
2. Merge the source repository's redirect/retirement change.
3. Update downstream dependencies to a reviewed contracts-repository commit or release.
4. Archive the old repository when maintainers have completed downstream migration.

Do not remove the old checkout or retire its workflow before the destination is available on main.

## Licensing

At the repository owner's direction, first-party code and documentation now consistently use
BUSL-1.1, including SPDX headers and package metadata. The existing registry's additional use
grant, 2030-08-07 change date, and MIT change license are retained. Upstream third-party licenses
are unchanged; see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

Migration modifications made on 2026-12-02 and 2026-12-03: project paths, workflow and package integration,
license identifiers, and contributor documentation. Contract logic is unchanged.
