#!/usr/bin/env bash
set -euo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/script/test-protocol-guard.sh"
TOOLS=$(mktemp -d)
trap 'rm -rf "$TOOLS"' EXIT
export REAL_CAST="$(command -v cast)"
export REVERT_ID_FILE="$TOOLS/snapshot-id"

# Consume the real snapshot first, so the harness receives a successful RPC
# response containing false rather than a transport error.
cat > "$TOOLS/cast" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ " $* " == *" evm_revert "* ]]; then
    printf '%s' "${@: -1}" > "$REVERT_ID_FILE"
    "$REAL_CAST" "$@" >/dev/null
fi
exec "$REAL_CAST" "$@"
EOF
chmod +x "$TOOLS/cast"

status=0
output=$(PATH="$TOOLS:$PATH" "$SCRIPT" --rpc-port "${RPC_PORT:-18547}" 2>&1) || status=$?
if [[ "$status" != 2 || "$output" != *"failed to revert snapshot $(cat "$REVERT_ID_FILE")"* ]]; then
    printf 'FAIL: expected snapshot reset error with its ID (exit 2), got exit %s:\n%s\n' "$status" "$output" >&2
    exit 1
fi
echo "Failed snapshot reset aborts the harness with its snapshot ID."
