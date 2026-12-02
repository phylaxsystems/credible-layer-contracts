# Registry migration

This project was imported from `phylaxsystems/credible-registry` at
`d8e9ba1f89ea6e23aad228a629bc38766afb681b`. Only the current tracked project files and exact
public dependency commits were imported; private repository history was not copied.

## Consumers

- Use `phylaxsystems/credible-layer-contracts` as the repository dependency.
- Change `credible-registry/src/...` imports to `credible-layer-contracts/registry/src/...`,
  or retain the old import prefix with a Foundry remapping:
  `credible-registry/=lib/credible-layer-contracts/registry/`.
- Run deployment and example commands from `registry/`.
- Registry ABIs are published under `artifacts/registry/` in the shared npm package.
- Existing deployed addresses, roles, storage slots, and public interfaces are unaffected.
- The root StateOracle deployment wizard continues to deploy StateOracle components; registry
  deployment entrypoints remain in `registry/script/`.

The compiler configuration, optimizer settings, dependency revisions, Safe compatibility matrix,
and PCL profiles are retained. The copied contracts and tests are behavior-preserving.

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

Migration modifications made on 2026-12-02: project paths, workflow and package integration,
license identifiers, and contributor documentation. Contract logic is unchanged.
