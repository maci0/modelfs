#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/test_fault_tolerance.sh

Peer-auth rejection and expired-lease listing. The auth check skips
loudly unless a peer is listening (MF_TEST_HOST / MF_TEST_PORT, default
127.0.0.1:19081). See CONTRIBUTING.md.
EOF

echo "=== Fault tolerance tests ==="

PEER_HOST="${MF_TEST_HOST:-127.0.0.1}"
PEER_PORT="${MF_TEST_PORT:-19081}"
if [[ ! "${PEER_PORT}" =~ ^[0-9]+$ ]]; then
    echo "MF_TEST_PORT must be a whole number of ports, got '${PEER_PORT}'" >&2
    exit 1
fi
PEER_PORT=$((10#${PEER_PORT}))
if (( PEER_PORT < 1 || PEER_PORT > 65535 )); then
    echo "MF_TEST_PORT must be 1..65535, got ${PEER_PORT}" >&2
    exit 1
fi

cd "${ROOT_DIR}"
require_zig
require_python
zig build

MODELFS_BIN="${ROOT_DIR}/zig-out/bin/modelfs"

mkdir -p "${SCRATCH_DIR}"
TEMP_DIR="$(mktemp -d "${SCRATCH_DIR}/fault-XXXXXX")"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "${TEMP_DIR}"' EXIT

ORIGIN_DIR="${TEMP_DIR}/origin"
PSK_FILE="${TEMP_DIR}/modelfs.psk"
mkdir -p "${ORIGIN_DIR}"
# Per-run random PSK avoids authenticating against any live cluster using a default.
python3 -c 'import secrets,sys; sys.stdout.write(secrets.token_hex(32)+"\n")' > "${PSK_FILE}"
chmod 600 "${PSK_FILE}"

echo "=== Test 1: Invalid PSK Auth Rejection ==="
# Needs a live peer (e.g. run_cluster_e2e_9nodes.sh); skips loudly if unreachable.
# Use MF_* (not MODELFS_*, which the daemon rejects when unknown).
AUTH_OUT="$(python3 "${SCRIPTS_DIR}/peer_auth_probe.py" "${PEER_HOST}" "${PEER_PORT}")" || {
    echo "Error: PSK auth probe failed" >&2
    exit 1
}
echo "${AUTH_OUT}"
AUTH_SKIPPED=0
if grep -q '^SKIP:' <<<"${AUTH_OUT}"; then
    AUTH_SKIPPED=1
fi

echo "=== Test 2: Expired Cluster Lease Marking ==="
# Plant an expired lease in .cluster and assert `peers` marks it expired (2>&1 captures warnings).
CLUSTER_DIR="${ORIGIN_DIR}/.cluster"
mkdir -p "${CLUSTER_DIR}"
EXPIRED_LEASE="${CLUSTER_DIR}/dead_node.json"
echo '{"id":"dead_node","until":100,"addrs":[{"ip":"127.0.0.1","port":19999,"mbps":1000}]}' > "${EXPIRED_LEASE}"

PEERS_OUT="$("${MODELFS_BIN}" peers --origin "${ORIGIN_DIR}" --psk "${PSK_FILE}" 2>&1)" || {
    echo "Error: peers command failed" >&2
    exit 1
}
echo "${PEERS_OUT}"
grep -q "dead_node" <<<"${PEERS_OUT}" || { echo "Error: dead_node lease missing from peers output" >&2; exit 1; }
dead_node_line="$(grep "dead_node" <<<"${PEERS_OUT}")"
if grep -q "expired" <<<"${dead_node_line}"; then
    echo "✓ Expired lease correctly marked as expired"
else
    echo "Error: expired dead_node lease was not marked expired" >&2
    exit 1
fi

if [[ "${AUTH_SKIPPED}" -eq 1 ]]; then
    echo "=== Fault tolerance: expired-lease passed; PSK auth skipped (no peer) ==="
else
    echo "=== All fault-tolerance tests passed ==="
fi
