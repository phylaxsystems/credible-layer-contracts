#!/usr/bin/env bash
set -euo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/script/test-protocol-guard.sh"
TOOLS=$(mktemp -d)
trap 'rm -rf "$TOOLS"' EXIT
export REAL_CAST="$(command -v cast)"
export RECEIPT_ATTEMPTS="$TOOLS/attempts"

# Delay visibility of a real mined receipt, or submit a genuinely reverting marker.
cat > "$TOOLS/cast" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == receipt ]]; then
    attempts=$(cat "$RECEIPT_ATTEMPTS" 2>/dev/null || echo 0)
    echo "$((attempts + 1))" > "$RECEIPT_ATTEMPTS"
    if [[ "$CASE" == timeout || ( "$CASE" == delayed && "$attempts" -lt 2 ) ]]; then
        echo null
        exit 1
    fi
elif [[ "$1" == send && "$CASE" == reverted ]]; then
    args=("$@")
    args[$(($# - 1))]=$((${args[$(($# - 1))]} + 1))
    exec "$REAL_CAST" "${args[@]}"
fi
exec "$REAL_CAST" "$@"
EOF
chmod +x "$TOOLS/cast"

failures=0
for CASE in delayed reverted timeout; do
    export CASE
    rm -f "$RECEIPT_ATTEMPTS"
    status=0
    output=$(PATH="$TOOLS:$PATH" "$SCRIPT" --rpc-port "${RPC_PORT:-18548}" 2>&1) || status=$?
    case "$CASE" in
        delayed) expected_status=0; expected_message="0 failed" ;;
        reverted) expected_status=2; expected_message="registry readiness marker reverted" ;;
        timeout) expected_status=2; expected_message="timed out waiting for receipt" ;;
    esac
    # Strip the harness's color escapes before matching the summary.
    plain=$(printf '%s' "$output" | sed $'s/\033\\[[0-9;]*m//g')
    if [[ "$status" != "$expected_status" || "$plain" != *"$expected_message"* ]]; then
        printf 'FAIL (%s): expected exit %s and "%s", got exit %s:\n%s\n' \
            "$CASE" "$expected_status" "$expected_message" "$status" "$output" >&2
        failures=$((failures + 1))
    else
        echo "PASS: readiness marker $CASE"
    fi
done
[[ "$failures" -eq 0 ]]
