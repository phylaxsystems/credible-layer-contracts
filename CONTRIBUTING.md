# Contributing

Use Foundry **v1.8.6**, Node.js/npm for the command wrappers, Python 3.11+ for the existing
release and deployment-wizard tests, and `jq` for artifact generation. Initialize the exact
public dependency commits with `git submodule update --init --recursive`.

## Project layout

All contracts share one root `foundry.toml` and `lib/`. Ethereum contracts live in
`src/ethereum/`, with registry consumers in `src/ethereum/integrations/` and interfaces
scoped to each module. Tests, scripts, examples, and integration guides mirror the
Ethereum boundary. Existing StateOracle paths and shared interfaces stay unchanged.
Run every first-party build, test, deployment, and example from the root.
Compilation restrictions retain StateOracle's 0.8.36 settings and the registry's optimized
0.8.20 ceiling, including Safe's 0.7.6 handler. Two explicitly named OpenZeppelin versions
preserve the existing production dependencies; forge-std retains the existing root pin.

For downstream import changes, use the [registry migration guide](docs/REGISTRY_MIGRATION.md).

## Checks

| Scope | Command from repository root |
| --- | --- |
| Build all contracts | `npm run build` |
| Core and registry tests; deployment wizard | `npm test` |
| Format Solidity | `npm run format` |
| Check formatting | `npm run format:check` |
| Integration CI fuzz/invariants | `FOUNDRY_PROFILE=ci forge test` |
| Safe compatibility | `FOUNDRY_PROFILE=safe-guard forge test --match-path 'test/ethereum/integrations/safe/CredibleSafeGuard*.t.sol'` |
| Release configuration | `python3 test/release/test_release_workflow.py` |
| Generate both ABI packages | `npm run prepare` |

Verify the actual npm tarball, including consumer compilation and required license files:

```sh
npm run prepare
npm pack --ignore-scripts
package_file="$(node -p 'const p = require("./package.json"); `${p.name.replace(/^@/, "").replace("/", "-")}-${p.version}.tgz`')"
bash shell/check_package.sh "$package_file"
```

`npm pack --dry-run` only lists planned contents; it does not run this verification.
For the protocol guard, run the [complete live harness checks](docs/ethereum/PROTOCOL_GUARD.md#live-harness-checks).

PCL checks require PCL **2.0.1**. The upstream Safe signing suites retain **1.5.1** because
their compiler and execution behavior is version-sensitive. The complete commands and working
directories are in [Integration CI](.github/workflows/integration-test.yml). Run all migrated PCL
suites when changing a registry consumer or its pinned `credible-std` dependency.

## Changes and releases

Preserve contract behavior, storage layout, public interfaces, and license notices during
mechanical moves. Format with `forge fmt`; include focused tests for behavior changes and
update the nearest integration guide when changing operational commands.

Registry and core changes share the existing npm/GitHub release process. Artifact generation
must succeed for the shared project before packaging. Publishing remains a tagged-release operation;
local checks and pull requests do not broadcast on-chain deployments.

Report suspected vulnerabilities privately through the organization's security process rather
than posting an exploit in a public issue.
