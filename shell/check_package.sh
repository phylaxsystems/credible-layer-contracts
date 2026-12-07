#!/usr/bin/env bash
# Verify the actual npm tarball consumed by publishing, without running lifecycle scripts.
set -euo pipefail

if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "Usage: $0 <npm-package.tgz>" >&2
  exit 1
fi
entries=$(tar -tzf "$1")
require_file() {
  if ! grep -Fxq "package/$1" <<< "$entries"; then
    echo "Missing package file: $1" >&2
    exit 1
  fi
}

require_file artifacts/StateOracle.json
require_file artifacts/interfaces/IStateOracleV1.json
require_file artifacts/interfaces/IStateOracleV2.json
require_file LICENSE
require_file licenses/GPL-3.0-or-later.txt
require_file THIRD_PARTY_NOTICES.md
require_file docs/ethereum/REGISTRY.md
require_file docs/REGISTRY_MIGRATION.md
require_file docs/ethereum/SAFE_GUARD.md
require_file docs/ethereum/PROTOCOL_GUARD.md
require_file src/ethereum/CredibleRegistry.sol
require_file src/ethereum/interfaces/ICredibleRegistry.sol
require_file src/interfaces/IInitialProtocolManager.sol
for contract in CredibleBlockGuard CredibleProxy CredibleSafeGuard; do
  require_file "src/ethereum/integrations/${contract}.sol"
done
for contract in CredibleRegistry CredibleBlockGuard CredibleProxy CredibleSafeGuard; do
  require_file "artifacts/registry/${contract}.json"
  tar -xOzf "$1" "package/artifacts/registry/${contract}.json" | jq -e 'type == "array" and length > 0' >/dev/null
done
for interface in ICredibleRegistry IInitialProtocolManager; do
  require_file "artifacts/registry/interfaces/${interface}.json"
done
if grep -Eq '^package/(registry/)?(lib|cache|out|broadcast|safe-guard-output)/|/\.env($|\.)' <<< "$entries"; then
  echo "Package includes dependencies, build output, deployment data, or environment files" >&2
  exit 1
fi

# Compile from the packed consumer installation, not this checkout's remappings or lib/.
package_path="$(realpath "$1")"
consumer=$(mktemp -d)
trap 'rm -rf "$consumer"' EXIT
npm install --prefix "$consumer" --ignore-scripts --no-package-lock --no-audit --no-fund "$package_path" >/dev/null
# Keep compiler tooling separate from the consumer and install its exact dependency tree.
verifier="$consumer/verifier"
mkdir -p "$verifier"
cp "$(dirname "${BASH_SOURCE[0]}")/package-verifier/"package*.json "$verifier/"
npm ci --prefix "$verifier" --ignore-scripts --no-audit --no-fund >/dev/null
cat > "$consumer/Consumer.sol" <<'EOF'
// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.20;
import {CredibleRegistry} from "@phylax-systems/credible-layer-contracts/src/ethereum/CredibleRegistry.sol";
import {CredibleBlockGuard} from "@phylax-systems/credible-layer-contracts/src/ethereum/integrations/CredibleBlockGuard.sol";
import {CredibleSafeGuard} from "@phylax-systems/credible-layer-contracts/src/ethereum/integrations/CredibleSafeGuard.sol";
import {CredibleProxy} from "@phylax-systems/credible-layer-contracts/src/ethereum/integrations/CredibleProxy.sol";
EOF
"$verifier/node_modules/.bin/solcjs" --base-path "$consumer" \
  --include-path "$consumer/node_modules" --optimize --bin --output-dir "$consumer/out" "$consumer/Consumer.sol"
echo "Verified core and registry npm package contents."
