# Protocol guard live upgrade validation

This directory contains a live-Anvil integration runner for
[`CredibleBlockGuard`](../../../src/ethereum/integrations/CredibleBlockGuard.sol). It proves the
marker transaction and guarded user transaction can execute in the same manually mined block, and
also exercises rejection and strict fail-open behavior.

`GuardedCounter` is the default runnable fixture. A passing fixture run proves the harness and base
guard work; it does **not** validate a protocol upgrade. Use target mode to validate the actual
upgraded contract.

## What is tested

| Case | Expected transaction result | Required state proof |
| --- | --- | --- |
| Marker then guarded call, queued and mined together | Both succeed in the same block | Target state changes from `--state-before` to `--state-after` |
| Guarded call alone while the builder window is live | Reverts with `--guard-error` | Target state remains `--state-before` |
| Builder inactivity | Reverts at `gap == threshold`; succeeds at `gap > threshold` | State is unchanged at the boundary and changes after fail-open |

The runner starts Anvil with FIFO transaction ordering, disables automining, submits both same-block
transactions with `cast send --async`, and calls `evm_mine` once. Do not replace this with two
automined sends: they would be in different blocks and would not test protocol-guard bundling.

## Fixture run

From the repository root:

```shell
./examples/ethereum/protocol-guard/script/test-protocol-guard.sh
```

This deploys this repository’s production [`CredibleRegistry`](../../../src/ethereum/CredibleRegistry.sol) with
the marker account whitelisted, then [`GuardedCounter`](src/GuardedCounter.sol), calls `bump()`,
and reads `count()`. The runner sets the next Anvil block timestamp, supplies that exact value to
`markCurrentBlockCredible(uint256)`, then queues the marker before the guarded call in FIFO order.
The expected output
identifies the run as `GuardedCounter fixture coverage`, reports three case sections, and finishes
with `Summary: 14 passed, 0 failed`.

## Real upgraded-contract run

The target and registry must exist on the fresh Anvil instance started by the runner. Usually this
means supplying deployment/upgrade commands:

```shell
./examples/ethereum/protocol-guard/script/test-protocol-guard.sh \
  --registry-deploy-command \
    'cd "$REPO_ROOT"; ADMIN="$ADMIN_ADDRESS" GUARDIAN="$ADMIN_ADDRESS" INITIAL_BUILDERS="$MARKER_ADDRESS" forge script script/ethereum/DeployCredibleRegistry.s.sol --rpc-url "$RPC_URL" --private-key "$ADMIN_KEY" --broadcast; jq -r "[.transactions[] | select(.transactionType == \"CREATE\") | .contractAddress] | last" "broadcast/DeployCredibleRegistry.s.sol/$(cast chain-id --rpc-url "$RPC_URL")/run-latest.json"' \
  --target-deploy-command \
    'forge script script/UpgradeVault.s.sol --rpc-url "$RPC_URL" --broadcast; echo 0xPROXY' \
  --guarded-call 'deposit(uint256)' \
  --guarded-call-arg 1000000 \
  --state-read-call 'totalAssets()(uint256)' \
  --state-before 0 \
  --state-after 1000000 \
  --expected-threshold 75 \
  --marker-private-key 0xMARKER_PRIVATE_KEY \
  --guarded-private-key 0xUSER_PRIVATE_KEY
```

Each deployment command must print its resulting address as the final stdout line. Commands receive
these exported variables: `RPC_URL`, `REPO_ROOT`, `ADMIN_KEY`, `MARKER_KEY`, `GUARDED_KEY`,
`MARKER_ADDRESS`, `GUARDED_ADDRESS`, `ADMIN_ADDRESS`, `REGISTRY_ADDRESS` (for the target command), and
`EXPECTED_THRESHOLD`. The commands are passed to `bash -c`; only run trusted command text.

For contracts already created by a setup command, use `--registry-address` and `--target-address`.
Because every run starts a fresh chain, addresses from another node are not usable.

The full input surface is:

```text
--target-address ADDRESS | --target-deploy-command COMMAND
--registry-address ADDRESS | --registry-deploy-command COMMAND
--guarded-call "SIGNATURE"
--guarded-call-arg "ARGUMENT"                      # repeat once per argument
--state-read-call "SIGNATURE"
--state-read-call-arg "ARGUMENT"                   # repeat once per argument
--state-before VALUE
--state-after VALUE
--expected-threshold BLOCKS
--marker-private-key KEY
--guarded-private-key KEY
--admin-private-key KEY
--guard-error SIGNATURE                             # default NonCredibleBlock()
--rpc-port PORT
--gas-limit GAS
```

The runner always uses this registry’s timestamp-bound `markCurrentBlockCredible(uint256)` marker.
The default configuration check calls `credibleRegistry()(address)` and
`failOpenBlockThreshold()(uint256)` on the target. Override their signatures with
`--registry-read-call` and `--threshold-read-call`. If the upgrade exposes no suitable getters,
provide a contract-specific adapter/assertion:

```shell
--config-assert-command \
  'cast call --rpc-url "$RPC_URL" "$TARGET_ADDRESS" "guardConfigHash()(bytes32)" |
   grep -qi "$(cast keccak "$(cast abi-encode "f(address,uint256)" \
     "$REGISTRY_ADDRESS" "$EXPECTED_THRESHOLD")")"'
```

The assertion must exit zero only after proving that `TARGET_ADDRESS` uses exactly
`REGISTRY_ADDRESS` and `EXPECTED_THRESHOLD`. A deployment script may instead assert the immutable,
storage slot, or emitted upgrade/configuration event and expose that assertion through this hook.
The runner fails before behavioral cases when the assertion fails.

Use `--validate-only` to check arguments without starting Anvil. The
[complete harness check sequence](../../../docs/ethereum/PROTOCOL_GUARD.md#live-harness-checks)
includes argument parsing, both state fixtures and the failed-snapshot regression.

Expected state values must use the exact single-line representation printed by `cast call` (apart
from numeric magnitude annotations such as ` [1e6]`, which the runner removes). In particular, ABI
strings include their surrounding double quotes. The live string regression in that sequence
covers a spaced call argument, an empty string and the quoted state representation.

## Requirements and limitations

- `anvil`, `cast`, `forge`, and `jq` must be on `PATH`.
- The selected RPC port must be unused; the runner refuses to adopt an existing node.
- The marker account must be authorized by the supplied registry configuration.
- The guarded account must have all target-specific balances, approvals, roles, and prerequisites.
  Deployment commands are responsible for arranging them.
- `--state-read-call` must return one stable, directly comparable `cast call` value. Pass string
  expectations with the quotes emitted by `cast` (for example `--state-after '"hello world"'`). For
  complex effects, deploy a read-only adapter that returns a digest or scalar assertion value.
- Each success case starts from the same post-deployment snapshot, so `--state-before` and
  `--state-after` describe one guarded call.
- The runner validates guard wiring and behavior, not the correctness or completeness of the
  upgrade process itself.
- Fixture and user-supplied deployments use the shared root Foundry project. The runner does not
  select a separate profile; it inherits `FOUNDRY_PROFILE` if set, otherwise Foundry uses `default`.
- On macOS, Foundry may abort while reading system proxy settings inside a restricted sandbox. Run
  the live integration outside that sandbox; `--validate-only` and the argument tests do not start
  Foundry and can remain sandboxed.
