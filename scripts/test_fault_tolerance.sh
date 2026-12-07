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
# Per-run random PSK: a committed, guessable string would authenticate
# against any live cluster started with the same harness default.
python3 -c 'import secrets,sys; sys.stdout.write(secrets.token_hex(32)+"\n")' > "${PSK_FILE}"
chmod 600 "${PSK_FILE}"

echo "=== Test 1: Invalid PSK Auth Rejection ==="
# Needs a live peer endpoint (e.g. started by run_cluster_e2e_9nodes.sh).
# Without one this is skipped loudly, never counted as a pass.
# Harness knobs stay outside the MODELFS_ namespace: the daemon refuses any
# unknown MODELFS_* variable as a typo'd knob, so exporting one of these
# would fail every modelfs invocation in the same shell.
PEER_HOST="${MF_TEST_HOST:-127.0.0.1}"
PEER_PORT="${MF_TEST_PORT:-19081}"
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
# Write an expired lease file directly to .cluster, then require the peers
# command to report it as expired. The listing goes to stdout; 2>&1 keeps
# any warnings in the same capture.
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
    echo "=== All Fault Tolerance Tests Passed Successfully ==="
fi
