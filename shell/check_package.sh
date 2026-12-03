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
require_file THIRD_PARTY_NOTICES.md
require_file docs/REGISTRY.md
require_file docs/REGISTRY_MIGRATION.md
require_file docs/SAFE_GUARD.md
require_file docs/PROTOCOL_GUARD.md
for contract in CredibleRegistry CredibleBlockGuard CredibleProxy CredibleSafeGuard AssertionAdapter; do
  require_file "src/${contract}.sol"
  require_file "artifacts/registry/${contract}.json"
  tar -xOzf "$1" "package/artifacts/registry/${contract}.json" | jq -e 'type == "array" and length > 0' >/dev/null
done
for interface in ICredibleRegistry IAssertionAdapter IInitialProtocolManager; do
  require_file "src/interfaces/${interface}.sol"
  require_file "artifacts/registry/interfaces/${interface}.json"
done
if grep -Eq '^package/(registry/)?(lib|cache|out|broadcast|safe-guard-output)/|/\.env($|\.)' <<< "$entries"; then
  echo "Package includes dependencies, build output, deployment data, or environment files" >&2
  exit 1
fi
echo "Verified core and registry npm package contents."
