#!/bin/bash
# Test script for filter API.
#
# SOCK is the gvproxy services socket, such as the one run-vm-qemu.sh creates
# at tmp/gvproxy-qemu-services.sock. The script exits with an error as soon as
# a request fails.
#
# Run it against a test instance that nothing else manages. It undoes its own
# changes on exit, but the API has no rule IDs: if another client adds the
# same allowlist domain or blocklist entry while the script runs, the cleanup
# removes that client's rule as well. Requests carry no instance identity
# either, so do not restart gvproxy on the same socket while it runs: the
# cleanup would change the new instance's rules.
set -euo pipefail

SOCK="${SOCK:-/tmp/gvproxy-services.sock}"
BASE_URL="http://localhost/services/filter"

# api METHOD PATH [JSON_BODY] sends a request and pretty-prints the response.
# curl -f turns HTTP errors into a failure, and pipefail propagates it.
api() {
    local method="$1" path="$2" body="${3:-}"
    local args=(-sS -f --unix-socket "$SOCK" -X "$method" "$BASE_URL$path")
    if [ -n "$body" ]; then
        args+=(-H "Content-Type: application/json" -d "$body")
    fi
    curl "${args[@]}" | jq .
}

# get PATH JQ_FILTER prints one value from a GET response.
get() {
    curl -sS -f --unix-socket "$SOCK" "$BASE_URL$1" | jq -r "$2"
}

TEST_DOMAIN="example.com"
TEST_BLOCK='{"protocol":"tcp","ip":"10.0.0.5","port":443}'

# Note what is already configured, so the script only undoes its own changes
# and leaves an operator's existing rules and enforcement state alone.
HAD_DOMAIN=$(get /allowlist "any(.domains[]?; .domain == \"$TEST_DOMAIN\")")
WAS_ENFORCED=$(get /allowlist '.enforced')
HAD_BLOCK=$(get /blocklist 'any(.entries[]?; .protocol == "tcp" and .ip == "10.0.0.5" and .port == 443)')
ADDED_DOMAIN=false
ADDED_BLOCK=false
# Enforcement goes back off at the end only if it was off at the start.
RESTORE_ENFORCEMENT=false
if [ "$WAS_ENFORCED" = false ]; then
    RESTORE_ENFORCEMENT=true
fi

# Undo the script's changes on any exit, so that a failure halfway does not
# leave the test domain allowed, allowlist enforcement on, or the test IP
# blocked.
cleanup() {
    if [ "$ADDED_DOMAIN" = true ]; then
        api DELETE /allowlist "{\"domain\":\"$TEST_DOMAIN\"}" >/dev/null 2>&1 || true
    fi
    if [ "$RESTORE_ENFORCEMENT" = true ]; then
        api DELETE /allowlist/enforcement >/dev/null 2>&1 || true
    fi
    if [ "$ADDED_BLOCK" = true ]; then
        api DELETE /blocklist "$TEST_BLOCK" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

echo "=== Testing Filter API ==="

echo -e "\n1. Get statistics:"
api GET /stats

echo -e "\n2. Get all connections:"
api GET /connections

echo -e "\n3. Get blocked connections:"
api GET /connections/blocked

echo -e "\n4. Get DNS queries:"
api GET /dns/queries

echo -e "\n5. Get allowlist:"
api GET /allowlist

echo -e "\n6. Add domain to dynamic allowlist:"
if [ "$HAD_DOMAIN" = true ]; then
    echo "$TEST_DOMAIN is already allowed; leaving it as it is"
else
    ADDED_DOMAIN=true
    api POST /allowlist "{\"domain\":\"$TEST_DOMAIN\"}"
fi

echo -e "\n7. Get updated allowlist:"
api GET /allowlist

echo -e "\n8. Get blocklist:"
api GET /blocklist

echo -e "\n9. Add to blocklist:"
if [ "$HAD_BLOCK" = true ]; then
    echo "tcp 10.0.0.5:443 is already blocked; leaving it as it is"
else
    ADDED_BLOCK=true
    api POST /blocklist '{"protocol":"tcp","ip":"10.0.0.5","port":443,"reason":"test block"}'
fi

echo -e "\n10. Get updated blocklist:"
api GET /blocklist

echo -e "\n11. Remove from allowlist:"
if [ "$ADDED_DOMAIN" = true ]; then
    api DELETE /allowlist "{\"domain\":\"$TEST_DOMAIN\"}"
    ADDED_DOMAIN=false
else
    echo "skipped: $TEST_DOMAIN was allowed before the script ran"
fi

# Enforcement started by the dynamic allowlist stays on after the last entry
# is removed; turn it off so the VM gets its outbound connectivity back, but
# only if it was off when the script started.
echo -e "\n11b. Turn off allowlist enforcement:"
if [ "$RESTORE_ENFORCEMENT" = true ]; then
    api DELETE /allowlist/enforcement
    RESTORE_ENFORCEMENT=false
else
    echo "skipped: enforcement was on before the script ran"
fi

echo -e "\n12. Remove from blocklist:"
if [ "$ADDED_BLOCK" = true ]; then
    api DELETE /blocklist "$TEST_BLOCK"
    ADDED_BLOCK=false
else
    echo "skipped: tcp 10.0.0.5:443 was blocked before the script ran"
fi

echo -e "\n=== Test Complete ==="
