# Contributing

Use Foundry **v1.7.1**, Node.js/npm for the command wrappers, Python 3.11+ for the existing
release and deployment-wizard tests, and `jq` for artifact generation. Initialize the exact
public dependency commits with `git submodule update --init --recursive`.

## Project boundaries

The root Foundry project owns StateOracle and verifier contracts. `registry/` owns the registry
and its consumers, tests, scripts, examples, and guides. Run registry-specific commands from
`registry/`; its compiler restrictions and dependency pins are deliberately independent.
Do not move registry sources into the root compiler graph or upgrade dependencies as part of
formatting changes.

## Checks

| Scope | Command from repository root |
| --- | --- |
| Build both projects | `npm run build` |
| Core and registry tests; deployment wizard | `npm test` |
| Format both projects | `npm run format` |
| Check formatting | `npm run format:check` |
| Registry CI fuzz/invariants | `FOUNDRY_PROFILE=ci forge test --root registry` |
| Safe compatibility | `FOUNDRY_PROFILE=safe-guard forge test --root registry --match-path 'test/integration/CredibleSafeGuard*.t.sol'` |
| Release configuration | `python3 test/release/test_release_workflow.py` |
| Generate both ABI packages | `npm run prepare` |
| Verify npm package contents | `npm pack --dry-run --ignore-scripts` |

For the protocol guard harness, run these from `registry/`:

```sh
bash examples/protocol-guard/test/test-script-arguments.sh
bash examples/protocol-guard/script/test-protocol-guard.sh
bash examples/protocol-guard/test/test-string-state.sh
```

PCL checks require PCL **2.0.1**. The upstream Safe signing suites retain **1.5.1** because
their compiler and execution behavior is version-sensitive. The complete commands and working
directories are in [Registry CI](.github/workflows/registry-test.yml). Run all migrated PCL
suites when changing a registry consumer or its pinned `credible-std` dependency.

## Changes and releases

Preserve contract behavior, storage layout, public interfaces, and license notices during
mechanical moves. Format with `forge fmt`; include focused tests for behavior changes and
update the nearest integration guide when changing operational commands.

Registry and core changes share the existing npm/GitHub release process. Artifact generation
must succeed for both projects before packaging. Publishing remains a tagged-release operation;
local checks and pull requests do not broadcast on-chain deployments.

Report suspected vulnerabilities privately through the organization's security process rather
than posting an exploit in a public issue.
