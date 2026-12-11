#!/usr/bin/env bash
# Pin `modelfs update` on a live mount: in-place image swap without unmount, open fd keeps
# reading valid bytes across the swap, peer port stays bound, and a second update succeeds.
# Needs /dev/fuse and fusermount3 (local only, like run_cluster_e2e_9nodes.sh).
set -euo pipefail
shopt -s inherit_errexit
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/test_hot_reload.sh

Mount modelfs on a scratch origin, hold a file open, run `modelfs update`,
and assert the mount never dropped: same pid, same peer port, the held fd
reads the right bytes on both sides of the swap, and namespace operations
still work afterwards. MF_HOTRELOAD_PORT overrides the peer port (19556).
EOF

cd "${ROOT_DIR}"

PORT="${MF_HOTRELOAD_PORT:-19556}"
if [[ ! "${PORT}" =~ ^[0-9]+$ ]]; then
    echo "MF_HOTRELOAD_PORT must be a whole number of ports, got '${PORT}'" >&2
    exit 1
fi
PORT=$((10#${PORT}))
if (( PORT < 1 || PORT > 65535 )); then
    echo "MF_HOTRELOAD_PORT must be 1..65535, got ${PORT}" >&2
    exit 1
fi
# mktemp -d is 0700 so the per-run PSK under ${W} is never recreated in a
# world-traversable leftover dir from a prior run (unlike a fixed path).
W="$(mktemp -d "${SCRATCH_DIR}/hot-reload-XXXXXX")"
MNT="${W}/mnt"
LOG="${W}/daemon.log"
BIN="${W}/out/bin/modelfs"
daemon_pid=""
holder=""

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

cleanup() {
    rm -rf "${W}"
    if [[ -n "${holder}" ]] && kill -0 "${holder}" 2>/dev/null; then
        kill -KILL "${holder}" 2>/dev/null || true
        wait "${holder}" 2>/dev/null || true
    fi
    if [[ -n "${daemon_pid}" ]] && kill -0 "${daemon_pid}" 2>/dev/null; then
        kill -TERM "${daemon_pid}" 2>/dev/null || true
        for _ in $(seq 40); do
            if ! kill -0 "${daemon_pid}" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
        kill -KILL "${daemon_pid}" 2>/dev/null || true
    fi
    fusermount3 -u "${MNT}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

require_fuse
require_zig
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found on PATH (coreutils)"
require_gnu_dd

# Separate prefix avoids clobbering zig-out/. -Dfuse-static is required because distro
# libfuse3 returns -ENOTSUP for fuse_session_custom_io (kernel FUSE_INIT capture).
zig build --prefix "${W}/out" -Dfuse-static >/dev/null

rm -rf "${W}/origin" "${W}/cache" "${MNT}"
mkdir -p "${W}/origin/sub" "${W}/cache" "${MNT}"
# Multi-piece file so the held fd crosses a piece boundary and must hydrate after swap.
head -c 5000000 /dev/urandom > "${W}/origin/model.bin"
echo hello > "${W}/origin/sub/note.txt"
# Per-run random PSK avoids authenticating against any live cluster using a default.
python3 -c 'import secrets,sys; sys.stdout.write(secrets.token_hex(32)+"\n")' > "${W}/psk"
chmod 600 "${W}/psk"

port_open() {
    (exec 9<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null
}

status_pid() {
    sed -n 's/.*"pid":\([0-9]*\).*/\1/p' "${W}/cache/status.json"
}

mount_is_up() {
    grep -q " ${MNT} " /proc/self/mounts
}

# Fail fast on stale port/mount from a killed prior run.
# shellcheck disable=SC2310 # port_open is a probe; its status is the answer
if port_open; then
    fail "port ${PORT} is already in use (set MF_HOTRELOAD_PORT)"
fi
# shellcheck disable=SC2310 # mount_is_up is a probe; its status is the answer
if mount_is_up; then
    fail "a previous run left ${MNT} mounted; unmount it before rerunning"
fi

"${BIN}" mount "${MNT}" --origin "${W}/origin" --cache "${W}/cache" \
    --psk "${W}/psk" --listen "${PORT}" --piece 1048576 > "${LOG}" 2>&1 &
daemon_pid=$!

for _ in $(seq 100); do
    if [[ -f "${W}/cache/status.json" ]]; then
        break
    fi
    sleep 0.1
done
[[ -f "${W}/cache/status.json" ]] || fail "daemon never published status.json (see ${LOG})"

note="$(< "${MNT}/sub/note.txt")"
[[ "${note}" == "hello" ]] || fail "mount does not serve the origin"

pid_before="$(status_pid)"
[[ "${pid_before}" == "${daemon_pid}" ]] || fail "status.json names pid ${pid_before}, daemon is ${daemon_pid}"

dd if="${W}/origin/model.bin" bs=1M count=1 status=none | sha256sum | cut -d' ' -f1 > "${W}/want.before"
dd if="${W}/origin/model.bin" bs=1M skip=1 status=none | sha256sum | cut -d' ' -f1 > "${W}/want.after"

rm -f "${W}/held.ready" "${W}/held.go" "${W}/held.before" "${W}/held.after"
# Hold fd open across update; post-swap reads must match origin without error.
(
    exec 3< "${MNT}/model.bin"
    dd bs=1M count=1 <&3 status=none | sha256sum | cut -d' ' -f1 > "${W}/held.before"
    : > "${W}/held.ready"
    while [[ ! -f "${W}/held.go" ]]; do
        sleep 0.1
    done
    dd bs=1M status=none <&3 | sha256sum | cut -d' ' -f1 > "${W}/held.after"
) &
holder=$!

for _ in $(seq 100); do
    if [[ -f "${W}/held.ready" ]]; then
        break
    fi
    if ! kill -0 "${holder}" 2>/dev/null; then
        fail "held reader died before opening the held fd"
    fi
    sleep 0.1
done
[[ -f "${W}/held.ready" ]] || fail "reader never opened the held fd"

held_before="$(< "${W}/held.before")"
want_before="$(< "${W}/want.before")"
[[ "${held_before}" == "${want_before}" ]] || fail "read before the update returned the wrong bytes"

"${BIN}" update --reload --cache "${W}/cache" || fail "modelfs update exited nonzero"

: > "${W}/held.go"
wait "${holder}" || fail "the held reader exited nonzero across the update"
held_after="$(< "${W}/held.after")"
want_after="$(< "${W}/want.after")"
[[ "${held_after}" == "${want_after}" ]] || fail "read through the held fd after the update returned the wrong bytes"

kill -0 "${daemon_pid}" 2>/dev/null || fail "the daemon exited during the update"
pid_after="$(status_pid)"
[[ "${pid_after}" == "${pid_before}" ]] || fail "pid changed across the update; the image was not replaced in place"
grep -q "attached to the FUSE connection" "${LOG}" || fail "no replacement image attached (see ${LOG})"
# Post-update /proc/<pid>/cmdline must still name the mountpoint for ps visibility.
grep -qa -- "${MNT}" "/proc/${daemon_pid}/cmdline" || fail "post-update argv no longer names ${MNT}"
# shellcheck disable=SC2310 # port_open is a probe; its status is the answer
port_open || fail "peer port ${PORT} stopped accepting across the update"

note="$(< "${MNT}/sub/note.txt")"
[[ "${note}" == "hello" ]] || fail "mount stopped serving after the update"
mkdir "${MNT}/after" || fail "mkdir failed after the update"
echo swapped > "${MNT}/after/f.txt" || fail "write failed after the update"
body="$(< "${MNT}/after/f.txt")"
[[ "${body}" == "swapped" ]] || fail "read-back failed after the update"
mv "${MNT}/after/f.txt" "${MNT}/after/g.txt" || fail "rename failed after the update"
body="$(< "${MNT}/after/g.txt")"
[[ "${body}" == "swapped" ]] || fail "read after rename failed"
rm "${MNT}/after/g.txt" || fail "unlink failed after the update"
rmdir "${MNT}/after" || fail "rmdir failed after the update"

# Second update against the attached image proves captured FUSE_INIT survives round-trip.
"${BIN}" update --reload --cache "${W}/cache" || fail "second modelfs update exited nonzero"
note="$(< "${MNT}/sub/note.txt")"
[[ "${note}" == "hello" ]] || fail "mount stopped serving after the second update"
pid_after="$(status_pid)"
[[ "${pid_after}" == "${pid_before}" ]] || fail "pid changed across the second update"

# Attached image relies on the original mount's auto_unmount helper on SIGTERM.
kill -TERM "${daemon_pid}"
for _ in $(seq 100); do
    if ! kill -0 "${daemon_pid}" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if kill -0 "${daemon_pid}" 2>/dev/null; then
    fail "daemon did not exit on SIGTERM after the handover"
fi
daemon_pid=""
for _ in $(seq 100); do
    # shellcheck disable=SC2310 # mount_is_up is a probe; its status is the answer
    if ! mount_is_up; then
        break
    fi
    sleep 0.1
done
# shellcheck disable=SC2310 # mount_is_up is a probe; its status is the answer
if mount_is_up; then
    fail "mount survived the daemon; auto_unmount did not fire after the handover"
fi

echo "hot reload: image replaced twice with no unmount, held fd intact, peer port kept"
