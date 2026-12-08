#!/usr/bin/env bash
# Regression tests for scripts/dr_restore_drill.sh, hold_monthlies.sh,
# check_drill_log.sh, check_offsite.sh, dr_pool_restore.sh,
# dr_point_restore.sh, and install_nas_backup.sh. The real drill runs on
# the NAS against tank/ai; this drives it through a stub zfs(8) that
# copies fixture trees in place of clone, so CI can fail a drill that
# would hash the live export against itself, bless an empty or lease-only
# snapshot, ignore a dead autosnap schedule, hold a replica with no
# snapshots, bless a stale, unmounted or empty offsite copy, recv onto
# the live export, or leave a corrupted file unrestored.
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/test_dr_restore_drill.sh

Restore-drill regressions against a stub zfs(8). Also run by check.sh.
EOF

require_gnu_dd

unset MF_DRILL_LOG_MAX_AGE MF_NAS_DEST MF_OFFSITE_DATASET MF_OFFSITE_MAX_AGE \
    MF_RESTORE_FROM MF_RESTORE_LOCAL_FROM MF_RESTORE_MOUNTPOINT \
    MF_RESTORE_SHARENFS MF_RESTORE_LOG CHILD_DS CHILD_SNAP CHILD_CREATION \
    MF_STUB_CLONE_RACE

mkdir -p "${SCRATCH_DIR}"

FAILS=0
fail() {
    echo "FAIL: $1" >&2
    FAILS=$((FAILS + 1))
}

pass() {
    echo "ok: $1"
}

TEMP="$(mktemp -d "${SCRATCH_DIR}/dr-test-XXXXXX")"
cleanup() {
    rm -rf "${TEMP}"
}
trap cleanup EXIT

STUB_BIN="${TEMP}/bin"
STUB_STATE="${TEMP}/stub"
mkdir -p "${STUB_BIN}" "${STUB_STATE}"

# Stub implements the zfs subcommands the drill calls. Clone copies
# STUB_SNAP_TREE to the requested mountpoint; without -o mountpoint= it
# inherits the live tree, which is the production bug this suite exists to
# catch if the drill ever drops that flag.
cat >"${STUB_BIN}/zfs" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
STATE="${STUB_STATE:?}"
# "${STATE}/env" and "${STATE}/clone" are written at runtime by this stub
# (and the test harness). They are not files in the repo, so the source
# directives below cannot be followed at lint time.
read_state() {
    # shellcheck source=/dev/null
    source "${STATE}/env"
}
write_clone() {
    printf 'CLONE_NAME=%q\nCLONE_MP=%q\nCLONE_MOUNTED=%q\n' "$1" "$2" "$3" >"${STATE}/clone"
}
require_fixture_path() {
    local root path
    root="$(realpath -e "${STATE}/..")"
    path="$(realpath -m "$1")"
    case "${path}" in
        "${root}/"*) ;;
        *)
            echo "stub zfs: mountpoint outside fixture tree" >&2
            exit 1
            ;;
    esac
}
clear_clone() {
    if [[ -n "${CLONE_MP:-}" && -d "${CLONE_MP}" && "${CLONE_MP}" != "${ORIGIN_MP}" ]]; then
        require_fixture_path "${CLONE_MP}"
        rm -rf "${CLONE_MP}"
    fi
    rm -f "${STATE}/clone"
}
sub="$1"
shift
case "${sub}" in
    list)
        read_state
        t=""
        dataset=""
        rec=0
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H | -p)
                    shift
                    ;;
                -r)
                    rec=1
                    shift
                    ;;
                -o | -s)
                    shift 2
                    ;;
                -t)
                    t="${2-}"
                    shift 2
                    ;;
                *)
                    dataset="$1"
                    shift
                    ;;
            esac
        done
        if [[ "${t}" == "snapshot" ]]; then
            if [[ "${dataset}" == "${ORIGIN}" ]]; then
                if [[ -n "${SNAP_NAME}" ]]; then
                    printf '%s\t%s\n' "${SNAP_NAME}" "${SNAP_CREATION}"
                fi
                exit 0
            fi
            if [[ -n "${REPLICA:-}" && "${dataset}" == "${REPLICA}" ]]; then
                if [[ -n "${REPLICA_SNAP:-}" ]]; then
                    printf '%s\t%s\n' "${REPLICA_SNAP}" "${REPLICA_CREATION}"
                fi
                exit 0
            fi
            if [[ -n "${CHILD:-}" && "${dataset}" == "${CHILD}" ]]; then
                if [[ -n "${CHILD_SNAP_NAME:-}" ]]; then
                    printf '%s\t%s\n' "${CHILD_SNAP_NAME}" "${CHILD_SNAP_CREATION}"
                fi
                exit 0
            fi
            exit 0
        fi
        if [[ "${t}" == "filesystem" ]]; then
            if [[ "${dataset}" == "${ORIGIN}" ]]; then
                printf '%s\n' "${ORIGIN}"
                if [[ "${rec}" -eq 1 && -n "${CHILD:-}" ]]; then
                    printf '%s\n' "${CHILD}"
                fi
                exit 0
            fi
            if [[ -n "${REPLICA:-}" && "${dataset}" == "${REPLICA}" ]]; then
                printf '%s\n' "${REPLICA}"
                exit 0
            fi
            if [[ -n "${CHILD:-}" && "${dataset}" == "${CHILD}" ]]; then
                printf '%s\n' "${CHILD}"
                exit 0
            fi
            exit 1
        fi
        if [[ "${dataset}" == "${ORIGIN}" ]]; then
            printf '%s\n' "${ORIGIN}"
            exit 0
        fi
        if [[ -n "${REPLICA:-}" && "${dataset}" == "${REPLICA}" ]]; then
            printf '%s\n' "${REPLICA}"
            exit 0
        fi
        if [[ -n "${CHILD:-}" && "${dataset}" == "${CHILD}" ]]; then
            printf '%s\n' "${CHILD}"
            exit 0
        fi
        if [[ -f "${STATE}/clone" ]]; then
            # shellcheck source=/dev/null
            source "${STATE}/clone"
            if [[ "${dataset}" == "${CLONE_NAME}" ]]; then
                printf '%s\n' "${CLONE_NAME}"
                exit 0
            fi
        fi
        exit 1
        ;;
    get)
        read_state
        prop=""
        dataset=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H | -p)
                    shift
                    ;;
                -o)
                    shift 2
                    ;;
                *)
                    if [[ -z "${prop}" ]]; then
                        prop="$1"
                    else
                        dataset="$1"
                    fi
                    shift
                    ;;
            esac
        done
        case "${prop}" in
            mountpoint)
                if [[ "${dataset}" == "${ORIGIN}" ]]; then
                    printf '%s\n' "${ORIGIN_MP}"
                    exit 0
                fi
                if [[ -f "${STATE}/clone" ]]; then
                    # shellcheck source=/dev/null
                    source "${STATE}/clone"
                    if [[ "${dataset}" == "${CLONE_NAME}" ]]; then
                        printf '%s\n' "${CLONE_MP}"
                        exit 0
                    fi
                fi
                exit 1
                ;;
            mounted)
                if [[ -f "${STATE}/clone" ]]; then
                    # shellcheck source=/dev/null
                    source "${STATE}/clone"
                    if [[ "${dataset}" == "${CLONE_NAME}" ]]; then
                        printf '%s\n' "${CLONE_MOUNTED}"
                        exit 0
                    fi
                fi
                exit 1
                ;;
            *)
                echo "stub zfs: unsupported property ${prop}" >&2
                exit 1
                ;;
        esac
        ;;
    clone)
        read_state
        mp="${ORIGIN_MP}"
        read_only=""
        share_nfs=""
        share_smb=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -o)
                    kv="${2-}"
                    shift 2
                    case "${kv}" in
                        mountpoint=*)
                            mp="${kv#mountpoint=}"
                            ;;
                        readonly=*)
                            read_only="${kv#readonly=}"
                            ;;
                        sharenfs=*)
                            share_nfs="${kv#sharenfs=}"
                            ;;
                        sharesmb=*)
                            share_smb="${kv#sharesmb=}"
                            ;;
                        *)
                            ;;
                    esac
                    ;;
                *)
                    break
                    ;;
            esac
        done
        snap="${1-}"
        clone="${2-}"
        if [[ "${read_only}" != on || "${share_nfs}" != off || "${share_smb}" != off ]]; then
            echo "stub zfs: drill clone must be read-only and unshared" >&2
            exit 1
        fi
        [[ -n "${snap}" && -n "${clone}" ]] || exit 1
        [[ "${snap}" == "${SNAP_NAME}" ]] || exit 1
        require_fixture_path "${mp}"
        if [[ "${MF_STUB_CLONE_RACE:-0}" -eq 1 ]]; then
            mkdir -p "${mp}"
            printf 'concurrent recovery\n' >"${mp}/keepme"
            write_clone "${clone}" "${mp}" no
            exit 1
        fi
        [[ ! -f "${STATE}/clone" ]] || exit 1
        mkdir -p "${mp}"
        if [[ -d "${SNAP_TREE}" ]]; then
            cp -a "${SNAP_TREE}/." "${mp}/"
        fi
        write_clone "${clone}" "${mp}" yes
        ;;
    destroy)
        read_state
        [[ "${MF_STUB_DESTROY_FAIL:-0}" -eq 0 ]] || exit 1
        dataset="${1-}"
        if [[ -f "${STATE}/clone" ]]; then
            # shellcheck source=/dev/null
            source "${STATE}/clone"
            if [[ "${dataset}" == "${CLONE_NAME}" ]]; then
                clear_clone
                exit 0
            fi
        fi
        exit 1
        ;;
    unmount)
        read_state
        [[ "${MF_STUB_UNMOUNT_FAIL:-0}" -eq 0 ]] || exit 1
        dataset="${1-}"
        if [[ -f "${STATE}/clone" ]]; then
            # shellcheck source=/dev/null
            source "${STATE}/clone"
            if [[ "${dataset}" == "${CLONE_NAME}" ]]; then
                write_clone "${CLONE_NAME}" "${CLONE_MP}" no
                exit 0
            fi
        fi
        exit 1
        ;;
    *)
        echo "stub zfs: unsupported subcommand ${sub}" >&2
        exit 1
        ;;
esac
STUB
chmod +x "${STUB_BIN}/zfs"

DRILL="${SCRIPTS_DIR}/dr_restore_drill.sh"
export STUB_STATE
export PATH="${STUB_BIN}:${PATH}"

write_env() {
    cat >"${STUB_STATE}/env" <<EOF
ORIGIN=$(printf '%q' "$1")
ORIGIN_MP=$(printf '%q' "$2")
SNAP_NAME=$(printf '%q' "$3")
SNAP_CREATION=$(printf '%q' "$4")
SNAP_TREE=$(printf '%q' "$5")
REPLICA=$(printf '%q' "${6-}")
REPLICA_SNAP=$(printf '%q' "${7-}")
REPLICA_CREATION=$(printf '%q' "${8-}")
CHILD=$(printf '%q' "${CHILD_DS:-}")
CHILD_SNAP_NAME=$(printf '%q' "${CHILD_SNAP:-}")
CHILD_SNAP_CREATION=$(printf '%q' "${CHILD_CREATION:-}")
EOF
}

# The drill knobs every assertion below pins to their defaults. live and log
# vary per case and its own assignments ride in after these, so they win.
DRILL_DEFAULTS=(
    MF_DRILL_KEEP=
    MF_DRILL_CLONE_MP=
    "MF_DRILL_SCRATCH=${TEMP}/scratch"
    MF_DRILL_REPLICA=
    MF_DRILL_MAX_SNAP_AGE=
    MF_DRILL_MAX_REPLICA_AGE=
)

# env + the drill binary, not a function: a function inside $(...) or ||
# disables set -e (SC2310) and would hide a crash inside the helper.
expect_ok() {
    local name="$1"
    local live="$2"
    local log="$3"
    shift 3
    local out rc
    rc=0
    out="$(env "MF_DRILL_LIVE=${live}" "MF_DRILL_LOG=${log}" \
        "${DRILL_DEFAULTS[@]}" \
        "$@" \
        "${DRILL}" tank/ai 2>&1)" || rc=$?
    if [[ "${rc}" -ne 0 ]]; then
        fail "${name}: expected success, rc=${rc}: ${out}"
        return 0
    fi
    if ! grep -q "drill OK:" <<<"${out}"; then
        fail "${name}: missing drill OK in: ${out}"
        return 0
    fi
    pass "${name}"
}

expect_fail() {
    local name="$1"
    local needle="$2"
    local live="$3"
    local log="$4"
    shift 4
    local out rc
    rc=0
    out="$(env "MF_DRILL_LIVE=${live}" "MF_DRILL_LOG=${log}" \
        "${DRILL_DEFAULTS[@]}" \
        "$@" \
        "${DRILL}" tank/ai 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
        fail "${name}: expected failure, got success: ${out}"
        return 0
    fi
    if ! grep -q "${needle}" <<<"${out}"; then
        fail "${name}: expected '${needle}' in: ${out}"
        return 0
    fi
    pass "${name}"
}

NOW="$(date -u +%s)"
FRESH=$((NOW - 60))
STALE=$((NOW - 200000))

# --- 1. happy path: distinct clone mp, drift tolerated, largest file sampled
LIVE1="${TEMP}/live1"
SNAP1="${TEMP}/snap1"
mkdir -p "${LIVE1}/gguf" "${LIVE1}/.cluster" "${SNAP1}/gguf" "${SNAP1}/.cluster"
# 64-byte weight on both sides (stable). A larger file on both sides is the
# sample the sorter must pick over the tiny sidecar.
dd if=/dev/zero of="${SNAP1}/gguf/model.gguf" bs=4096 count=8 status=none
cp -a "${SNAP1}/gguf/model.gguf" "${LIVE1}/gguf/model.gguf"
echo tiny >"${SNAP1}/gguf/sidecar.txt"
echo tiny >"${LIVE1}/gguf/sidecar.txt"
echo lease-old >"${SNAP1}/.cluster/spark1.json"
echo lease-new >"${LIVE1}/.cluster/spark1.json"
echo 'only on live' >"${LIVE1}/gguf/new-after-snap.gguf"
LOG1="${TEMP}/drill1.log"
write_env tank/ai "${LIVE1}" tank/ai@autosnap_test "${FRESH}" "${SNAP1}"
expect_ok "happy path restores off the live tree" "${LIVE1}" "${LOG1}"
INHERITED_MP="${TEMP}/inherited-clone"
mkdir -p "${INHERITED_MP}"
printf 'preserve me\n' >"${INHERITED_MP}/sentinel"
MF_DRILL_CLONE_MP="${INHERITED_MP}" \
    expect_ok "inherited clone mountpoint is ignored" "${LIVE1}" "${TEMP}/inherited-clone.log"
if [[ ! -f "${INHERITED_MP}/sentinel" || -e "${INHERITED_MP}/gguf" ]]; then
    fail "inherited clone mountpoint was modified"
else
    pass "inherited clone mountpoint is untouched"
fi
MF_DRILL_REPLICA=tank/unconfigured MF_DRILL_MAX_SNAP_AGE=1 MF_DRILL_MAX_REPLICA_AGE=invalid \
    expect_ok "inherited drill policy is ignored" "${LIVE1}" "${TEMP}/inherited-policy.log"
if [[ -f "${LOG1}" ]] && grep -q "sample=/gguf/model.gguf" "${LOG1}" && grep -q "replica=unchecked" "${LOG1}"; then
    pass "log records weight sample and replica=unchecked"
else
    fail "log missing sample or replica field: $(cat "${LOG1}" 2>/dev/null || true)"
fi
if [[ -f "${LOG1}" ]] && grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z ' "${LOG1}"; then
    pass "log stamp is UTC Z-form"
else
    fail "log stamp is not UTC Z-form: $(cat "${LOG1}" 2>/dev/null || true)"
fi
# Clone must have been destroyed by the EXIT trap.
if [[ -f "${STUB_STATE}/clone" ]]; then
    fail "happy path left the clone dataset behind"
else
    pass "happy path destroyed the clone"
fi

# A concurrent second drill (timer + manual rerun) must refuse cleanly
# on the run lock instead of racing the fixed clone name: the holder
# here is this test process on the same scratch dir the drill uses.
(
    exec 8>"${TEMP}/scratch/drill.lock"
    flock -n 8
    expect_fail "concurrent drill refuses on the run lock" "already running" "${LIVE1}" "${TEMP}/locked.log"
    if [[ -f "${TEMP}/locked.log" && -s "${TEMP}/locked.log" ]]; then
        fail "refused concurrent drill wrote a success log"
    else
        pass "refused concurrent drill wrote no log line"
    fi
)

expect_ok "second drill succeeds without resetting clone state" "${LIVE1}" "${LOG1}"
LOG_LINES="$(wc -l <"${LOG1}")"
if [[ ! -f "${STUB_STATE}/clone" && "${LOG_LINES}" -eq 2 ]]; then
    pass "repeated drill leaves no clone and records both completed runs"
else
    fail "repeated drill left a clone or failed to record both runs"
fi

LOG_CLEANUP="${TEMP}/cleanup.log"
expect_fail "failed cleanup is an alarm" "cannot destroy drill clone" "${LIVE1}" "${LOG_CLEANUP}" \
    MF_STUB_UNMOUNT_FAIL=1 MF_STUB_DESTROY_FAIL=1
if [[ -f "${STUB_STATE}/clone" && ! -s "${LOG_CLEANUP}" ]]; then
    pass "failed cleanup retains the clone without publishing success"
else
    fail "failed cleanup lost the clone or published success"
fi
expect_fail "retry after failed cleanup preserves the mounted clone" "already exists" \
    "${LIVE1}" "${LOG_CLEANUP}"
zfs unmount tank/drill
expect_fail "retry preserves an unmounted leftover clone" "already exists" "${LIVE1}" "${LOG_CLEANUP}"
if [[ -f "${STUB_STATE}/clone" && ! -s "${LOG_CLEANUP}" ]]; then
    pass "unmounted leftover survives without publishing success"
else
    fail "retry deleted an unmounted dataset or published success"
fi
zfs destroy tank/drill
expect_ok "retry recovers after explicit leftover removal" "${LIVE1}" "${LOG_CLEANUP}"
LOG_LINES="$(wc -l <"${LOG_CLEANUP}")"
if [[ ! -f "${STUB_STATE}/clone" && "${LOG_LINES}" -eq 1 ]]; then
    pass "cleanup recovery publishes only the completed retry"
else
    fail "cleanup recovery left a clone or published failed attempts"
fi

expect_ok "destroy completes cleanup when explicit unmount fails" "${LIVE1}" "${TEMP}/unmount.log" \
    MF_STUB_UNMOUNT_FAIL=1
if [[ -f "${STUB_STATE}/clone" ]]; then
    fail "destroy after failed unmount left the clone behind"
fi

expect_ok "keep mode preserves the verified clone" "${LIVE1}" "${TEMP}/keep.log" MF_DRILL_KEEP=1
if [[ -f "${STUB_STATE}/clone" ]]; then
    pass "keep mode leaves the clone for inspection"
else
    fail "keep mode destroyed the clone"
fi
zfs unmount tank/drill
zfs destroy tank/drill

# --- 2. no snapshots
LIVE2="${TEMP}/live2"
mkdir -p "${LIVE2}"
write_env tank/ai "${LIVE2}" "" "${FRESH}" "${TEMP}/empty-snap"
# Override SNAP_NAME empty via env file: list -t snapshot prints a tab-only line
# if SNAP_NAME is empty. Force the stub to print nothing by using a snap name
# of empty string: printf '%s\t%s\n' "" epoch still prints a tab. Use a
# dedicated snaps-empty mode: SNAP_NAME empty and snap_creation 0, and tweak
# the stub to print nothing when SNAP_NAME is empty.
LOG2="${TEMP}/drill2.log"
write_env tank/ai "${LIVE2}" "" "${FRESH}" "${TEMP}/nosnap"
expect_fail "no snapshots is an alarm" "no snapshots" "${LIVE2}" "${LOG2}"

# --- 3. stale snapshot
LIVE3="${TEMP}/live3"
SNAP3="${TEMP}/snap3"
mkdir -p "${LIVE3}/gguf" "${SNAP3}/gguf"
echo weight >"${SNAP3}/gguf/m.gguf"
cp -a "${SNAP3}/gguf/m.gguf" "${LIVE3}/gguf/m.gguf"
LOG3="${TEMP}/drill3.log"
write_env tank/ai "${LIVE3}" tank/ai@old "${STALE}" "${SNAP3}"
expect_fail "stale snapshot is an alarm" "past the" "${LIVE3}" "${LOG3}"

# 200000s-old snap: octal 0300000 is 98304 (would still fail); decimal
# 300000 is above the age, so a leading zero must not keep the alarm.
LOG3A="${TEMP}/drill3a.log"
write_env tank/ai "${LIVE3}" tank/ai@old "${STALE}" "${SNAP3}"
expect_ok "padded MF_DRILL_MAX_SNAP_AGE=0300000 is decimal" "${LIVE3}" "${LOG3A}" \
    MF_DRILL_MAX_SNAP_AGE=0300000
LOG3A2="${TEMP}/drill3a2.log"
write_env tank/ai "${LIVE1}" tank/ai@autosnap_test "${FRESH}" "${SNAP1}"
expect_fail "padded MF_DRILL_MAX_SNAP_AGE=08 is decimal not an octal abort" "past the" "${LIVE1}" "${LOG3A2}" \
    MF_DRILL_MAX_SNAP_AGE=08

# --- 3b. snapshot creation in the future of date +%s
LIVE3B="${TEMP}/live3b"
SNAP3B="${TEMP}/snap3b"
mkdir -p "${LIVE3B}/gguf" "${SNAP3B}/gguf"
echo weight >"${SNAP3B}/gguf/m.gguf"
cp -a "${SNAP3B}/gguf/m.gguf" "${LIVE3B}/gguf/m.gguf"
LOG3B="${TEMP}/drill3b.log"
FUTURE=$((NOW + 3600))
write_env tank/ai "${LIVE3B}" tank/ai@future "${FUTURE}" "${SNAP3B}"
expect_fail "future snapshot creation is an alarm" "in the future" "${LIVE3B}" "${LOG3B}"

# --- 4. empty snapshot (no files at all)
LIVE4="${TEMP}/live4"
SNAP4="${TEMP}/snap4"
mkdir -p "${LIVE4}/gguf" "${SNAP4}"
echo weight >"${LIVE4}/gguf/m.gguf"
LOG4="${TEMP}/drill4.log"
write_env tank/ai "${LIVE4}" tank/ai@empty "${FRESH}" "${SNAP4}"
expect_fail "empty snapshot is an alarm" "zero files" "${LIVE4}" "${LOG4}"

# --- 5. lease-only snapshot (the previous FILE_COUNT hole)
LIVE5="${TEMP}/live5"
SNAP5="${TEMP}/snap5"
mkdir -p "${LIVE5}/.cluster" "${SNAP5}/.cluster"
echo lease >"${SNAP5}/.cluster/spark1.json"
echo lease >"${LIVE5}/.cluster/spark1.json"
LOG5="${TEMP}/drill5.log"
write_env tank/ai "${LIVE5}" tank/ai@leases "${FRESH}" "${SNAP5}"
expect_fail "lease-only snapshot is an alarm" "zero files" "${LIVE5}" "${LOG5}"

# --- 6. hash mismatch at the same size
LIVE6="${TEMP}/live6"
SNAP6="${TEMP}/snap6"
mkdir -p "${LIVE6}/gguf" "${SNAP6}/gguf"
printf 'AAAA' >"${SNAP6}/gguf/m.gguf"
printf 'BBBB' >"${LIVE6}/gguf/m.gguf"
LOG6="${TEMP}/drill6.log"
write_env tank/ai "${LIVE6}" tank/ai@bad "${FRESH}" "${SNAP6}"
expect_fail "content mismatch is an alarm" "hashes" "${LIVE6}" "${LOG6}"

# --- 7. size-changed file skipped; smaller stable file hashed
LIVE7="${TEMP}/live7"
SNAP7="${TEMP}/snap7"
mkdir -p "${LIVE7}/gguf" "${SNAP7}/gguf"
printf 'old-weight-xxxxx' >"${SNAP7}/gguf/growing.gguf"
printf 'old-weight-xxxxx-AND-MORE' >"${LIVE7}/gguf/growing.gguf"
printf 'stable-bytes' >"${SNAP7}/gguf/small.bin"
printf 'stable-bytes' >"${LIVE7}/gguf/small.bin"
LOG7="${TEMP}/drill7.log"
write_env tank/ai "${LIVE7}" tank/ai@grow "${FRESH}" "${SNAP7}"
expect_ok "size-changed file is skipped" "${LIVE7}" "${LOG7}"
if [[ -f "${LOG7}" ]] && grep -q "sample=/gguf/small.bin" "${LOG7}"; then
    pass "sampler hashed the size-stable file"
else
    fail "sampler did not pick small.bin: $(cat "${LOG7}" 2>/dev/null || true)"
fi

LIVE_NAMES="${TEMP}/live-names"
SNAP_NAMES="${TEMP}/snap-names"
mkdir -p "${LIVE_NAMES}/gguf" "${SNAP_NAMES}/gguf"
SAMPLE_NAME=$'model.gguf\t'
printf 'stable-bytes' >"${SNAP_NAMES}/gguf/${SAMPLE_NAME}"
cp -a "${SNAP_NAMES}/gguf/${SAMPLE_NAME}" "${LIVE_NAMES}/gguf/${SAMPLE_NAME}"
write_env tank/ai "${LIVE_NAMES}" tank/ai@names "${FRESH}" "${SNAP_NAMES}"
expect_ok "sampler preserves a trailing tab in a filename" "${LIVE_NAMES}" "${TEMP}/names.log"

# An origin filename carrying a newline cannot be written to the one-line
# drill log: the break would split the record, and check_drill_log.sh reads
# only the last non-empty line. Such a name must not be sampled.
LIVE_NL="${TEMP}/live-newline"
SNAP_NL="${TEMP}/snap-newline"
mkdir -p "${LIVE_NL}/gguf" "${SNAP_NL}/gguf"
NL_NAME="$(printf 'model\n2026-01-01T00:00:00Z ok forged')"
printf 'stable-bytes' >"${SNAP_NL}/gguf/${NL_NAME}"
printf 'stable-bytes' >"${LIVE_NL}/gguf/${NL_NAME}"
# A second, ordinary file so the drill still has a sampleable candidate.
printf 'stable-bytes' >"${SNAP_NL}/gguf/ordinary.gguf"
printf 'stable-bytes' >"${LIVE_NL}/gguf/ordinary.gguf"
write_env tank/ai "${LIVE_NL}" tank/ai@newline "${FRESH}" "${SNAP_NL}"
expect_ok "drill succeeds with a newline in an origin filename" "${LIVE_NL}" "${TEMP}/newline.log"
if grep -q "$(printf '2026-01-01T00:00:00Z ok forged')" "${TEMP}/newline.log" 2>/dev/null; then
    fail "a newline in the sampled name split the drill log record: $(cat "${TEMP}/newline.log" 2>/dev/null || true)"
else
    pass "a newline in an origin filename never reaches the drill log"
fi

# --- 8. clone mountpoint colliding with live is refused before clone
LIVE8="${TEMP}/live8"
SNAP8="${TEMP}/snap8"
mkdir -p "${LIVE8}/gguf" "${SNAP8}/gguf"
echo weight >"${SNAP8}/gguf/m.gguf"
cp -a "${SNAP8}/gguf/m.gguf" "${LIVE8}/gguf/m.gguf"
LOG8="${TEMP}/drill8.log"
write_env tank/ai "${LIVE8}" tank/ai@ok "${FRESH}" "${SNAP8}"
expect_fail "clone mp colliding with live is refused" "collides with the live tree" \
    "${LIVE8}" "${LOG8}" MF_DRILL_CLONE_MP="${LIVE8}"

# --- 9. replica missing
LIVE9="${TEMP}/live9"
SNAP9="${TEMP}/snap9"
mkdir -p "${LIVE9}/gguf" "${SNAP9}/gguf"
echo weight >"${SNAP9}/gguf/m.gguf"
cp -a "${SNAP9}/gguf/m.gguf" "${LIVE9}/gguf/m.gguf"
LOG9="${TEMP}/drill9.log"
write_env tank/ai "${LIVE9}" tank/ai@ok "${FRESH}" "${SNAP9}"
expect_fail "missing replica dataset is an alarm" "replica dataset" \
    "${LIVE9}" "${LOG9}" MF_DRILL_REPLICA="tank/ai-backup"

# --- 10. replica present and fresh
LIVE10="${TEMP}/live10"
SNAP10="${TEMP}/snap10"
mkdir -p "${LIVE10}/gguf" "${SNAP10}/gguf"
echo weight >"${SNAP10}/gguf/m.gguf"
cp -a "${SNAP10}/gguf/m.gguf" "${LIVE10}/gguf/m.gguf"
LOG10="${TEMP}/drill10.log"
write_env tank/ai "${LIVE10}" tank/ai@ok "${FRESH}" "${SNAP10}" \
    tank/ai-backup tank/ai-backup@ok "${FRESH}"
expect_ok "fresh replica is recorded" "${LIVE10}" "${LOG10}" MF_DRILL_REPLICA="tank/ai-backup"
if [[ -f "${LOG10}" ]] && grep -q "replica=ok" "${LOG10}"; then
    pass "log records replica=ok"
else
    fail "log missing replica=ok: $(cat "${LOG10}" 2>/dev/null || true)"
fi

# --- 11. replica stale
LIVE11="${TEMP}/live11"
SNAP11="${TEMP}/snap11"
mkdir -p "${LIVE11}/gguf" "${SNAP11}/gguf"
echo weight >"${SNAP11}/gguf/m.gguf"
cp -a "${SNAP11}/gguf/m.gguf" "${LIVE11}/gguf/m.gguf"
LOG11="${TEMP}/drill11.log"
write_env tank/ai "${LIVE11}" tank/ai@ok "${FRESH}" "${SNAP11}" \
    tank/ai-backup tank/ai-backup@old "${STALE}"
expect_fail "stale replica is an alarm" "replica newest snapshot" \
    "${LIVE11}" "${LOG11}" MF_DRILL_REPLICA="tank/ai-backup"

# --- 12. already-mounted leftover clone is refused
LIVE12="${TEMP}/live12"
SNAP12="${TEMP}/snap12"
mkdir -p "${LIVE12}/gguf" "${SNAP12}/gguf"
echo weight >"${SNAP12}/gguf/m.gguf"
cp -a "${SNAP12}/gguf/m.gguf" "${LIVE12}/gguf/m.gguf"
LOG12="${TEMP}/drill12.log"
write_env tank/ai "${LIVE12}" tank/ai@ok "${FRESH}" "${SNAP12}"
printf 'CLONE_NAME=%q\nCLONE_MP=%q\nCLONE_MOUNTED=%q\n' tank/drill "${TEMP}/leftover" yes >"${STUB_STATE}/clone"
expect_fail "mounted leftover clone is refused" "already exists" \
    "${LIVE12}" "${LOG12}"
rm -f "${STUB_STATE}/clone"

LEFTOVER="${TEMP}/unrelated-dataset"
mkdir -p "${LEFTOVER}"
printf 'recovery copy\n' >"${LEFTOVER}/keepme"
printf 'CLONE_NAME=%q\nCLONE_MP=%q\nCLONE_MOUNTED=%q\n' tank/drill "${LEFTOVER}" no >"${STUB_STATE}/clone"
expect_fail "unrelated unmounted dataset is refused" "already exists" "${LIVE12}" "${LOG12}"
if [[ -f "${STUB_STATE}/clone" && -f "${LEFTOVER}/keepme" && ! -s "${LOG12}" ]] &&
    [[ "$(<"${LEFTOVER}/keepme")" == "recovery copy" ]]; then
    pass "unrelated dataset and its recovery file survive the drill"
else
    fail "drill modified an unrelated dataset or published success"
fi
rm -f "${STUB_STATE}/clone"

RACE_MP="${TEMP}/concurrent-dataset"
RACE_LOG="${TEMP}/concurrent.log"
expect_fail "clone collision is an alarm" "zfs clone of" "${LIVE12}" "${RACE_LOG}" \
    MF_STUB_CLONE_RACE=1 MF_DRILL_CLONE_MP="${RACE_MP}"
if [[ -f "${STUB_STATE}/clone" && -f "${RACE_MP}/keepme" && ! -s "${RACE_LOG}" ]] &&
    [[ "$(<"${RACE_MP}/keepme")" == "concurrent recovery" ]]; then
    pass "failed clone leaves the concurrent dataset untouched"
else
    fail "failed clone removed a dataset it did not create"
fi
rm -f "${STUB_STATE}/clone"

# --- 13. unwritable artifact log fails before clone
LIVE13="${TEMP}/live13"
SNAP13="${TEMP}/snap13"
mkdir -p "${LIVE13}/gguf" "${SNAP13}/gguf"
echo weight >"${SNAP13}/gguf/m.gguf"
cp -a "${SNAP13}/gguf/m.gguf" "${LIVE13}/gguf/m.gguf"
LOG13="${TEMP}/readonly.log"
touch "${LOG13}"
chmod a-w "${LOG13}"
write_env tank/ai "${LIVE13}" tank/ai@ok "${FRESH}" "${SNAP13}"
expect_fail "unwritable log is an alarm" "cannot write the drill log" \
    "${LIVE13}" "${LOG13}"
chmod u+w "${LOG13}"

# --- 14. replica inside daily slack (26 h) is not an alarm
LIVE14="${TEMP}/live14"
SNAP14="${TEMP}/snap14"
mkdir -p "${LIVE14}/gguf" "${SNAP14}/gguf"
echo weight >"${SNAP14}/gguf/m.gguf"
cp -a "${SNAP14}/gguf/m.gguf" "${LIVE14}/gguf/m.gguf"
LOG14="${TEMP}/drill14.log"
REPLICA_26H=$((NOW - 93600))
write_env tank/ai "${LIVE14}" tank/ai@ok "${FRESH}" "${SNAP14}" \
    tank/ai-backup tank/ai-backup@ok "${REPLICA_26H}"
expect_ok "replica 26h old is inside the daily slack" "${LIVE14}" "${LOG14}" \
    MF_DRILL_REPLICA="tank/ai-backup"

# --- child datasets: sanoid recursive must still cover them
LIVE14C="${TEMP}/live14c"
SNAP14C="${TEMP}/snap14c"
mkdir -p "${LIVE14C}/gguf" "${SNAP14C}/gguf"
echo weight >"${SNAP14C}/gguf/m.gguf"
cp -a "${SNAP14C}/gguf/m.gguf" "${LIVE14C}/gguf/m.gguf"
LOG14C="${TEMP}/drill14c.log"
CHILD_DS="tank/ai/gguf" CHILD_SNAP="tank/ai/gguf@autosnap_ok" CHILD_CREATION="${FRESH}" \
    write_env tank/ai "${LIVE14C}" tank/ai@ok "${FRESH}" "${SNAP14C}"
expect_ok "fresh child dataset snapshot is recorded" "${LIVE14C}" "${LOG14C}"
unset CHILD_DS CHILD_SNAP CHILD_CREATION

LOG14D="${TEMP}/drill14d.log"
CHILD_DS="tank/ai/gguf" CHILD_SNAP="" CHILD_CREATION="${FRESH}" \
    write_env tank/ai "${LIVE14C}" tank/ai@ok "${FRESH}" "${SNAP14C}"
expect_fail "child dataset with no snapshots is an alarm" "child dataset" \
    "${LIVE14C}" "${LOG14D}"
unset CHILD_DS CHILD_SNAP CHILD_CREATION

LOG14E="${TEMP}/drill14e.log"
CHILD_DS="tank/ai/gguf" CHILD_SNAP="tank/ai/gguf@old" CHILD_CREATION="${STALE}" \
    write_env tank/ai "${LIVE14C}" tank/ai@ok "${FRESH}" "${SNAP14C}"
expect_fail "stale child dataset snapshot is an alarm" "stopped covering" \
    "${LIVE14C}" "${LOG14E}"
unset CHILD_DS CHILD_SNAP CHILD_CREATION

# --- --age-only: snapshot/replica freshness without clone or drill log
expect_age_ok() {
    local name="$1"
    local live="$2"
    local log="$3"
    shift 3
    local out rc
    rc=0
    out="$(env "MF_DRILL_LIVE=${live}" "MF_DRILL_LOG=${log}" \
        "${DRILL_DEFAULTS[@]}" \
        "$@" \
        "${DRILL}" --age-only tank/ai 2>&1)" || rc=$?
    if [[ "${rc}" -ne 0 ]]; then
        fail "${name}: expected success, rc=${rc}: ${out}"
        return 0
    fi
    if ! grep -q "snap-age OK:" <<<"${out}"; then
        fail "${name}: missing snap-age OK in: ${out}"
        return 0
    fi
    if grep -q "drill OK:" <<<"${out}"; then
        fail "${name}: --age-only ran the clone: ${out}"
        return 0
    fi
    pass "${name}"
}

expect_age_fail() {
    local name="$1"
    local needle="$2"
    local live="$3"
    local log="$4"
    shift 4
    local out rc
    rc=0
    out="$(env "MF_DRILL_LIVE=${live}" "MF_DRILL_LOG=${log}" \
        "${DRILL_DEFAULTS[@]}" \
        "$@" \
        "${DRILL}" --age-only tank/ai 2>&1)" || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
        fail "${name}: expected failure, got success: ${out}"
        return 0
    fi
    if ! grep -q "${needle}" <<<"${out}"; then
        fail "${name}: expected '${needle}' in: ${out}"
        return 0
    fi
    if grep -q "drill OK:" <<<"${out}"; then
        fail "${name}: --age-only ran the clone: ${out}"
        return 0
    fi
    pass "${name}"
}

LIVE15="${TEMP}/live15"
SNAP15="${TEMP}/snap15"
mkdir -p "${LIVE15}/gguf" "${SNAP15}/gguf"
echo weight >"${SNAP15}/gguf/m.gguf"
cp -a "${SNAP15}/gguf/m.gguf" "${LIVE15}/gguf/m.gguf"
LOG15="${TEMP}/drill15.log"
write_env tank/ai "${LIVE15}" tank/ai@ok "${FRESH}" "${SNAP15}"
expect_age_ok "age-only succeeds on a fresh snapshot" "${LIVE15}" "${LOG15}"
AGE_SCRATCH="${TEMP}/age-only-unused"
expect_age_ok "age-only does not create scratch" "${LIVE15}" "${LOG15}" \
    MF_DRILL_SCRATCH="${AGE_SCRATCH}"
if [[ -e "${AGE_SCRATCH}" ]]; then
    fail "age-only created an unused scratch directory"
fi
printf 'not a directory\n' >"${TEMP}/scratch-blocker"
expect_age_ok "age-only does not require writable scratch" "${LIVE15}" "${LOG15}" \
    MF_DRILL_SCRATCH="${TEMP}/scratch-blocker/unused"
if [[ -f "${STUB_STATE}/clone" ]]; then
    fail "age-only left a clone dataset behind"
else
    pass "age-only did not clone"
fi
if [[ -s "${LOG15}" ]]; then
    fail "age-only appended the drill log: $(cat "${LOG15}" 2>/dev/null || true)"
else
    pass "age-only did not append the drill log"
fi

LOG15A="${TEMP}/drill15a.log"
write_env tank/ai "${LIVE15}" tank/ai@old "${STALE}" "${SNAP15}"
expect_age_fail "age-only stale snapshot is an alarm" "past the" "${LIVE15}" "${LOG15A}"

LOG15B="${TEMP}/drill15b.log"
write_env tank/ai "${LIVE15}" "" "${FRESH}" "${TEMP}/nosnap-age"
expect_age_fail "age-only no snapshots is an alarm" "no snapshots" "${LIVE15}" "${LOG15B}"

LOG15C="${TEMP}/drill15c.log"
write_env tank/ai "${LIVE15}" tank/ai@ok "${FRESH}" "${SNAP15}"
expect_age_fail "age-only missing replica is an alarm" "replica dataset" \
    "${LIVE15}" "${LOG15C}" MF_DRILL_REPLICA="tank/ai-backup"

LOG15D="${TEMP}/readonly-age.log"
touch "${LOG15D}"
chmod a-w "${LOG15D}"
write_env tank/ai "${LIVE15}" tank/ai@ok "${FRESH}" "${SNAP15}"
expect_age_ok "age-only does not need a writable drill log" "${LIVE15}" "${LOG15D}"
chmod u+w "${LOG15D}"

LOG15E="${TEMP}/drill15e.log"
CHILD_DS="tank/ai/gguf" CHILD_SNAP="" CHILD_CREATION="${FRESH}" \
    write_env tank/ai "${LIVE15}" tank/ai@ok "${FRESH}" "${SNAP15}"
expect_age_fail "age-only child with no snapshots is an alarm" "child dataset" \
    "${LIVE15}" "${LOG15E}"
unset CHILD_DS CHILD_SNAP CHILD_CREATION

AGE_USAGE_RC=0
AGE_USAGE_OUT="$("${DRILL}" --age-only tank/ai extra 2>&1)" || AGE_USAGE_RC=$?
if [[ "${AGE_USAGE_RC}" -ne 2 ]]; then
    fail "age-only extra operand: expected rc=2, got ${AGE_USAGE_RC}: ${AGE_USAGE_OUT}"
elif ! grep -q "Usage:" <<<"${AGE_USAGE_OUT}"; then
    fail "age-only extra operand missing Usage: ${AGE_USAGE_OUT}"
else
    pass "age-only extra operand is a usage error"
fi

# --- hold_monthlies.sh: monthly snapshots get modelfs-dr; already-held is ok
HOLD="${SCRIPTS_DIR}/hold_monthlies.sh"
HOLD_BIN="${TEMP}/holdbin"
HOLD_STATE="${TEMP}/holdstub"
mkdir -p "${HOLD_BIN}" "${HOLD_STATE}"
cat >"${HOLD_BIN}/zfs" <<'HOLDSTUB'
#!/usr/bin/env bash
set -euo pipefail
STATE="${HOLD_STATE:?}"
read_state() {
    # shellcheck source=/dev/null
    source "${STATE}/env"
}
sub="$1"
shift
case "${sub}" in
    list)
        read_state
        t=""
        dataset=""
        rec=0
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H | -p)
                    shift
                    ;;
                -r)
                    rec=1
                    shift
                    ;;
                -o | -s)
                    shift 2
                    ;;
                -t)
                    t="${2-}"
                    shift 2
                    ;;
                *)
                    dataset="$1"
                    shift
                    ;;
            esac
        done
        if [[ "${t}" == "snapshot" ]]; then
            if [[ -f "${STATE}/snaps" ]]; then
                while IFS= read -r snap; do
                    [[ -n "${snap}" ]] || continue
                    ds="${snap%%@*}"
                    if [[ "${ds}" == "${dataset}" ]]; then
                        printf '%s\n' "${snap}"
                    elif [[ "${rec}" -eq 1 && "${ds}" == "${dataset}/"* ]]; then
                        printf '%s\n' "${snap}"
                    fi
                done <"${STATE}/snaps"
            fi
            exit 0
        fi
        if [[ "${dataset}" == "${ORIGIN}" ]]; then
            printf '%s\n' "${ORIGIN}"
            exit 0
        fi
        exit 1
        ;;
    hold)
        read_state
        tag="${1-}"
        snap="${2-}"
        [[ -n "${tag}" && -n "${snap}" ]] || exit 1
        mkdir -p "${STATE}/holds"
        if [[ "${HOLD_DENY:-}" == "${snap}" ]]; then
            echo "cannot hold snapshot '${snap}': permission denied" >&2
            exit 1
        fi
        if [[ -f "${STATE}/holds/${snap//\//_}" ]]; then
            echo "cannot hold snapshot '${snap}': tag already exists on this dataset" >&2
            exit 1
        fi
        printf '%s\n' "${tag}" >"${STATE}/holds/${snap//\//_}"
        exit 0
        ;;
    holds)
        read_state
        hflag=""
        snap=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H)
                    hflag=1
                    shift
                    ;;
                *)
                    snap="$1"
                    shift
                    ;;
            esac
        done
        [[ -n "${snap}" ]] || exit 1
        holdf="${STATE}/holds/${snap//\//_}"
        if [[ -f "${holdf}" ]]; then
            tag="$(<"${holdf}")"
            if [[ -n "${hflag}" ]]; then
                printf '%s\t%s\t-\n' "${snap}" "${tag}"
            else
                printf '%s  %s  -\n' "${snap}" "${tag}"
            fi
        fi
        exit 0
        ;;
    *)
        echo "hold stub zfs: unsupported subcommand ${sub}" >&2
        exit 1
        ;;
esac
HOLDSTUB
chmod +x "${HOLD_BIN}/zfs"

write_hold_env() {
    local origin="$1"
    local deny="$2"
    shift 2
    printf 'ORIGIN=%q\nHOLD_DENY=%q\n' "${origin}" "${deny}" >"${HOLD_STATE}/env"
    : >"${HOLD_STATE}/snaps"
    local s
    for s in "$@"; do
        printf '%s\n' "${s}" >>"${HOLD_STATE}/snaps"
    done
}

rm -rf "${HOLD_STATE}/holds"
write_hold_env tank/ai "" \
    tank/ai@autosnap_h_hourly tank/ai@autosnap_m_monthly
HOLD_OUT=""
HOLD_RC=0
HOLD_OUT="$(env HOLD_STATE="${HOLD_STATE}" PATH="${HOLD_BIN}:${PATH}" "${HOLD}" tank/ai 2>&1)" || HOLD_RC=$?
if [[ "${HOLD_RC}" -ne 0 ]]; then
    fail "hold monthlies: expected success, rc=${HOLD_RC}: ${HOLD_OUT}"
elif ! grep -q "hold OK: 1 monthly" <<<"${HOLD_OUT}"; then
    fail "hold monthlies missing one-monthly OK: ${HOLD_OUT}"
elif [[ ! -f "${HOLD_STATE}/holds/tank_ai@autosnap_m_monthly" ]]; then
    fail "hold monthlies did not tag the monthly"
elif [[ -f "${HOLD_STATE}/holds/tank_ai@autosnap_h_hourly" ]]; then
    fail "hold monthlies tagged an hourly snapshot"
else
    pass "hold monthlies tags only *_monthly"
fi

HOLD_OUT=""
HOLD_RC=0
HOLD_OUT="$(env HOLD_STATE="${HOLD_STATE}" PATH="${HOLD_BIN}:${PATH}" "${HOLD}" tank/ai 2>&1)" || HOLD_RC=$?
if [[ "${HOLD_RC}" -ne 0 ]]; then
    fail "hold already-held: expected success, rc=${HOLD_RC}: ${HOLD_OUT}"
elif ! grep -q "already modelfs-dr" <<<"${HOLD_OUT}"; then
    fail "hold already-held missing already line: ${HOLD_OUT}"
else
    pass "hold already-held is success"
fi

rm -rf "${HOLD_STATE}/holds"
write_hold_env tank/ai "" tank/ai@autosnap_h_hourly
HOLD_OUT=""
HOLD_RC=0
HOLD_OUT="$(env HOLD_STATE="${HOLD_STATE}" PATH="${HOLD_BIN}:${PATH}" "${HOLD}" tank/ai 2>&1)" || HOLD_RC=$?
if [[ "${HOLD_RC}" -ne 0 ]]; then
    fail "hold no-monthlies: expected success, rc=${HOLD_RC}: ${HOLD_OUT}"
elif ! grep -q "hold OK: 0 monthly" <<<"${HOLD_OUT}"; then
    fail "hold no-monthlies missing zero OK: ${HOLD_OUT}"
else
    pass "hold no-monthlies is success"
fi

rm -rf "${HOLD_STATE}/holds"
write_hold_env tank/ai ""
HOLD_OUT=""
HOLD_RC=0
HOLD_OUT="$(env HOLD_STATE="${HOLD_STATE}" PATH="${HOLD_BIN}:${PATH}" "${HOLD}" tank/ai 2>&1)" || HOLD_RC=$?
if [[ "${HOLD_RC}" -eq 0 ]]; then
    fail "hold no-snapshots: expected failure: ${HOLD_OUT}"
elif ! grep -q "no snapshots" <<<"${HOLD_OUT}"; then
    fail "hold no-snapshots missing message: ${HOLD_OUT}"
else
    pass "hold no-snapshots is an alarm"
fi

rm -rf "${HOLD_STATE}/holds"
write_hold_env tank/ai tank/ai@autosnap_m_monthly \
    tank/ai@autosnap_m_monthly
HOLD_OUT=""
HOLD_RC=0
HOLD_OUT="$(env HOLD_STATE="${HOLD_STATE}" PATH="${HOLD_BIN}:${PATH}" "${HOLD}" tank/ai 2>&1)" || HOLD_RC=$?
if [[ "${HOLD_RC}" -eq 0 ]]; then
    fail "hold denied: expected failure: ${HOLD_OUT}"
elif ! grep -q "cannot hold" <<<"${HOLD_OUT}"; then
    fail "hold denied missing cannot hold: ${HOLD_OUT}"
else
    pass "hold denied is an alarm"
fi

rm -rf "${HOLD_STATE}/holds"
write_hold_env tank/ai "" \
    tank/ai@autosnap_m_monthly tank/ai/gguf@autosnap_m_monthly
HOLD_OUT=""
HOLD_RC=0
HOLD_OUT="$(env HOLD_STATE="${HOLD_STATE}" PATH="${HOLD_BIN}:${PATH}" "${HOLD}" tank/ai 2>&1)" || HOLD_RC=$?
if [[ "${HOLD_RC}" -ne 0 ]]; then
    fail "hold child monthlies: expected success, rc=${HOLD_RC}: ${HOLD_OUT}"
elif ! grep -q "hold OK: 2 monthly" <<<"${HOLD_OUT}"; then
    fail "hold child monthlies missing two-monthly OK: ${HOLD_OUT}"
elif [[ ! -f "${HOLD_STATE}/holds/tank_ai@autosnap_m_monthly" ]]; then
    fail "hold child monthlies did not tag the parent monthly"
elif [[ ! -f "${HOLD_STATE}/holds/tank_ai_gguf@autosnap_m_monthly" ]]; then
    fail "hold child monthlies did not tag the child monthly"
else
    pass "hold monthlies tags child dataset monthlies"
fi

HOLD_OUT=""
HOLD_RC=0
HOLD_OUT="$(env HOLD_STATE="${HOLD_STATE}" PATH="${HOLD_BIN}:${PATH}" "${HOLD}" tank/missing 2>&1)" || HOLD_RC=$?
if [[ "${HOLD_RC}" -eq 0 ]]; then
    fail "hold missing dataset: expected failure: ${HOLD_OUT}"
elif ! grep -q "does not exist" <<<"${HOLD_OUT}"; then
    fail "hold missing dataset missing message: ${HOLD_OUT}"
else
    pass "hold missing dataset is an alarm"
fi

# --- check_drill_log.sh: the daily alarm for a missed monthly drill
CHECK_LOG="${SCRIPTS_DIR}/check_drill_log.sh"
expect_check() {
    local name="$1"
    local want_rc="$2"
    local needle="$3"
    shift 3
    local out rc
    rc=0
    out="$(env "$@" "${CHECK_LOG}" 2>&1)" || rc=$?
    if [[ "${rc}" -ne "${want_rc}" ]]; then
        fail "${name}: expected rc=${want_rc}, got ${rc}: ${out}"
        return 0
    fi
    if ! grep -q "${needle}" <<<"${out}"; then
        fail "${name}: expected '${needle}' in: ${out}"
        return 0
    fi
    pass "${name}"
}

expect_check "missing drill log is an alarm" 1 "is missing" \
    MF_DRILL_LOG="${TEMP}/no-such-drill.log"

: >"${TEMP}/empty-drill.log"
expect_check "empty drill log is an alarm" 1 "is empty" \
    MF_DRILL_LOG="${TEMP}/empty-drill.log"

echo "not-a-stamp tank/ai@x ok" >"${TEMP}/bad-stamp.log"
expect_check "non-UTC stamp is an alarm" 1 "no drill record" \
    MF_DRILL_LOG="${TEMP}/bad-stamp.log"

# Epoch seconds, not `date -d '+2 hours'`. A leading sign is a zone offset
# (`+2` is UTC+02), so under a non-UTC TZ the "future" stamp lands in the
# past and the alarm never fires. A relative item (`now - 40 days`) is
# calendar arithmetic in the host zone and `date` rejects it outright when
# the result falls in a spring-forward gap (America/New_York 2026-03-08
# 02:00-03:00 never exists). @epoch is one UTC instant in every zone.
NOW_EPOCH="$(date -u +%s)"
FUTURE_STAMP="$(date -u -d "@$((NOW_EPOCH + 2 * 3600))" +%Y-%m-%dT%H:%M:%SZ)"
echo "${FUTURE_STAMP} tank/ai@x ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/m.gguf replica=unchecked" \
    >"${TEMP}/future-drill.log"
expect_check "future drill log stamp is an alarm" 1 "in the future" \
    MF_DRILL_LOG="${TEMP}/future-drill.log"

STALE_STAMP="$(date -u -d "@$((NOW_EPOCH - 40 * 86400))" +%Y-%m-%dT%H:%M:%SZ)"
echo "${STALE_STAMP} tank/ai@x ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/m.gguf replica=unchecked" \
    >"${TEMP}/stale-drill.log"
expect_check "stale drill log is an alarm" 1 "has not succeeded recently" \
    MF_DRILL_LOG="${TEMP}/stale-drill.log"

FRESH_STAMP="$(date -u -d "@$((NOW_EPOCH - 3600))" +%Y-%m-%dT%H:%M:%SZ)"
echo "${FRESH_STAMP} tank/ai@x ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/m.gguf replica=unchecked" \
    >"${TEMP}/fresh-drill.log"
expect_check "fresh drill log is ok" 0 "drill-log OK" \
    MF_DRILL_LOG="${TEMP}/fresh-drill.log"

# The installer used to append backup_config's output to this same file.
# That output ends in prose, so a checker that ages the last non-empty
# line pages every day after a capture even though the drill record
# above it is fresh, and an operator who then truncates the log to stop
# the pages deletes the only evidence the drill ran.
{
    echo "${STALE_STAMP} tank/ai@old ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/old.gguf replica=unchecked"
    echo "${FRESH_STAMP} tank/ai@x ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/m.gguf replica=unchecked"
    echo "syncoid-models.service timer=syncoid-models.timer (enabled)"
    echo "capture this beside the drill log; the values it prints are the ones a rebuilt host needs"
} >"${TEMP}/captured-drill.log"
expect_check "prose after a fresh drill record is still ok" 0 "drill-log OK" \
    MF_DRILL_LOG="${TEMP}/captured-drill.log"

# The opposite direction: a note written after a stale record must not
# hide it. Only a line that is itself a drill record resets the age.
{
    echo "${STALE_STAMP} tank/ai@old ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/old.gguf replica=unchecked"
    echo "${FRESH_STAMP} note: operator inspected the log, no drill ran"
} >"${TEMP}/note-after-stale.log"
expect_check "a fresh non-record cannot hide a stale drill record" 1 "has not succeeded recently" \
    MF_DRILL_LOG="${TEMP}/note-after-stale.log"

# Newest means the greatest stamp, not the last line: a clock step back
# during an append leaves a fresh record above an older one, and
# last-line aging alarms on a drill that ran an hour ago.
{
    echo "${FRESH_STAMP} tank/ai@x ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/m.gguf replica=unchecked"
    echo "${STALE_STAMP} tank/ai@old ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/old.gguf replica=unchecked"
} >"${TEMP}/out-of-order-drill.log"
expect_check "a stale record after a fresh one is still ok" 0 "drill-log OK" \
    MF_DRILL_LOG="${TEMP}/out-of-order-drill.log"

expect_check "bad MF_DRILL_LOG_MAX_AGE is an alarm" 1 "whole number of seconds" \
    MF_DRILL_LOG="${TEMP}/fresh-drill.log" MF_DRILL_LOG_MAX_AGE="30d"

# Leading zeros are decimal seconds, not octal. 08 used to abort inside
# [[ -gt ]] ("value too great for base"). 0120 octal is 80, so a 90s-old
# log would fail that limit; decimal 120 keeps it fresh.
NINETY_STAMP="$(date -u -d "@$((NOW_EPOCH - 90))" +%Y-%m-%dT%H:%M:%SZ)"
echo "${NINETY_STAMP} tank/ai@x ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/m.gguf replica=unchecked" \
    >"${TEMP}/ninety-drill.log"
expect_check "padded MF_DRILL_LOG_MAX_AGE=08 is decimal not an octal abort" 1 "has not succeeded recently" \
    MF_DRILL_LOG="${TEMP}/ninety-drill.log" MF_DRILL_LOG_MAX_AGE="08"
expect_check "padded MF_DRILL_LOG_MAX_AGE=0120 is 120 seconds, not octal 80" 0 "drill-log OK" \
    MF_DRILL_LOG="${TEMP}/ninety-drill.log" MF_DRILL_LOG_MAX_AGE="0120"
expect_check "overlong MF_DRILL_LOG_MAX_AGE is an alarm" 1 "whole number of seconds" \
    MF_DRILL_LOG="${TEMP}/fresh-drill.log" MF_DRILL_LOG_MAX_AGE="12345678901"

# 02:30 America/Los_Angeles on 2026-03-08 does not exist (spring-forward).
# GNU date without a Z suffix rejects that wall time under that TZ. A UTC
# stamp with Z must still parse. Max age is ~31 y so the fixture cannot
# go stale.
echo "2026-03-08T02:30:00Z tank/ai@x ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/m.gguf replica=unchecked" \
    >"${TEMP}/dst-gap-drill.log"
expect_check "spring-forward UTC stamp ages under America/Los_Angeles" 0 "drill-log OK" \
    TZ=America/Los_Angeles MF_DRILL_LOG="${TEMP}/dst-gap-drill.log" MF_DRILL_LOG_MAX_AGE="999999999"

# Fall-back 01:30 America/Los_Angeles occurs twice (PDT then PST). A Z
# stamp is one instant; GNU date under that TZ must not pick the other
# 01:30 and disagree with UTC age. 2025-11-02T09:30:00Z is the second
# 01:30 (PST).
echo "2025-11-02T09:30:00Z tank/ai@x ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/m.gguf replica=unchecked" \
    >"${TEMP}/dst-fold-drill.log"
expect_check "fall-back UTC stamp ages under America/Los_Angeles" 0 "drill-log OK" \
    TZ=America/Los_Angeles MF_DRILL_LOG="${TEMP}/dst-fold-drill.log" MF_DRILL_LOG_MAX_AGE="999999999"

# A bare stamp-plus-" ok " note is not a drill record: anyone who can
# append to the log (or a stray script) must not silence the monthly
# alarm for 35 days without restoring anything. The drill record
# carries the snapshot and its measured fields; a note without them is
# skipped, and a file holding only notes has no record at all.
echo "${FRESH_STAMP} snapshot checked ok" >"${TEMP}/bare-ok-drill.log"
expect_check "a bare stamp ok note is not a drill record" 1 "no drill record" \
    MF_DRILL_LOG="${TEMP}/bare-ok-drill.log"
{
    echo "${STALE_STAMP} tank/ai@old ok snap_age_s=1 clone_s=0.1 drift=0 sample=/gguf/old.gguf replica=unchecked"
    echo "${FRESH_STAMP} note ok"
} >"${TEMP}/bare-ok-after-stale.log"
expect_check "a fresh bare ok note cannot hide a stale drill record" 1 "has not succeeded recently" \
    MF_DRILL_LOG="${TEMP}/bare-ok-after-stale.log"

# --- install_nas_backup.sh: dry-run writes nothing; --install lands files under dest
INSTALLER="${SCRIPTS_DIR}/install_nas_backup.sh"
DRY_OUT=""
DRY_RC=0
DRY_OUT="$("${INSTALLER}" 2>&1)" || DRY_RC=$?
if [[ "${DRY_RC}" -ne 0 ]]; then
    fail "installer dry-run: expected success, rc=${DRY_RC}: ${DRY_OUT}"
elif ! grep -q "would copy" <<<"${DRY_OUT}"; then
    fail "installer dry-run missing 'would copy': ${DRY_OUT}"
elif ! grep -q "etc/sanoid/sanoid.conf" <<<"${DRY_OUT}"; then
    fail "installer dry-run missing sanoid.conf: ${DRY_OUT}"
elif ! grep -q "modelfs-snap-age.timer" <<<"${DRY_OUT}"; then
    fail "installer dry-run missing snap-age timer: ${DRY_OUT}"
elif ! grep -q "modelfs-hold-monthlies" <<<"${DRY_OUT}"; then
    fail "installer dry-run missing hold_monthlies: ${DRY_OUT}"
elif ! grep -q "modelfs-pool-restore" <<<"${DRY_OUT}"; then
    fail "installer dry-run missing pool-restore: ${DRY_OUT}"
elif ! grep -q "modelfs-point-restore" <<<"${DRY_OUT}"; then
    fail "installer dry-run missing point-restore: ${DRY_OUT}"
elif ! grep -q "modelfs-check-offsite" <<<"${DRY_OUT}"; then
    fail "installer dry-run missing check-offsite: ${DRY_OUT}"
elif ! grep -q "modelfs-offsite-age.timer" <<<"${DRY_OUT}"; then
    fail "installer dry-run missing offsite-age timer: ${DRY_OUT}"
elif grep -qE '^[[:space:]]+systemctl edit --full' <<<"${DRY_OUT}"; then
    fail "installer next steps use systemctl edit --full (overwritten by --install): ${DRY_OUT}"
elif ! grep -q "systemctl edit syncoid-models.service" <<<"${DRY_OUT}"; then
    fail "installer next steps missing drop-in edit for syncoid source: ${DRY_OUT}"
elif ! grep -q "systemctl edit modelfs-offsite-age.service" <<<"${DRY_OUT}"; then
    fail "installer next steps missing drop-in edit for offsite dataset: ${DRY_OUT}"
elif ! grep -q "modelfs-backup-config | tee -a /var/log/modelfs-backup-config.log" <<<"${DRY_OUT}"; then
    fail "installer next steps append the backup-config capture to the drill log: ${DRY_OUT}"
elif grep -q "tee -a /var/log/modelfs-drill.log" <<<"${DRY_OUT}"; then
    fail "installer next steps still append to the drill log (check_drill_log.sh ages that file): ${DRY_OUT}"
else
    pass "installer dry-run lists the NAS units"
fi

INSTALL_SOURCE="${TEMP}/nas-source"
mkdir -p "${INSTALL_SOURCE}/scripts" "${INSTALL_SOURCE}/docs"
cp "${ROOT_DIR}/build.zig.zon" "${INSTALL_SOURCE}/"
cp "${ROOT_DIR}/docs/recovery.md" "${INSTALL_SOURCE}/docs/"
cp -R "${SCRIPTS_DIR}/nas" "${INSTALL_SOURCE}/scripts/"
cp "${INSTALLER}" "${SCRIPTS_DIR}/lib.sh" \
    "${SCRIPTS_DIR}/dr_restore_drill.sh" "${SCRIPTS_DIR}/check_drill_log.sh" \
    "${SCRIPTS_DIR}/hold_monthlies.sh" "${SCRIPTS_DIR}/dr_pool_restore.sh" \
    "${SCRIPTS_DIR}/dr_point_restore.sh" \
    "${SCRIPTS_DIR}/check_offsite.sh" "${SCRIPTS_DIR}/backup_config.sh" \
    "${INSTALL_SOURCE}/scripts/"
chmod -R 0777 "${INSTALL_SOURCE}"
INSTALL_DEST="${TEMP}/nas-root"
INSTALL_OUT=""
INSTALL_RC=0
INSTALL_OUT="$(umask 0077; MF_NAS_DEST="${INSTALL_DEST}" \
    "${INSTALL_SOURCE}/scripts/install_nas_backup.sh" --install 2>&1)" || INSTALL_RC=$?
if [[ "${INSTALL_RC}" -ne 0 ]]; then
    fail "installer --install: expected success, rc=${INSTALL_RC}: ${INSTALL_OUT}"
else
    missing=""
    for rel in \
        etc/sanoid/sanoid.conf \
        etc/systemd/system/notify-admin@.service \
        etc/systemd/system/sanoid.service.d/fail.conf \
        etc/systemd/system/sanoid.service.d/tz.conf \
        etc/systemd/system/sanoid-prune.service.d/fail.conf \
        etc/systemd/system/syncoid-models.service \
        etc/systemd/system/syncoid-models.timer \
        etc/systemd/system/modelfs-drill.service \
        etc/systemd/system/modelfs-drill.timer \
        etc/systemd/system/modelfs-drill-log.service \
        etc/systemd/system/modelfs-drill-log.timer \
        etc/systemd/system/modelfs-snap-age.service \
        etc/systemd/system/modelfs-snap-age.timer \
        etc/systemd/system/modelfs-offsite-age.service \
        etc/systemd/system/modelfs-offsite-age.timer \
        usr/local/sbin/modelfs-restore-drill \
        usr/local/sbin/modelfs-check-drill-log \
        usr/local/sbin/modelfs-hold-monthlies \
        usr/local/sbin/modelfs-pool-restore \
        usr/local/sbin/modelfs-point-restore \
        usr/local/sbin/modelfs-check-offsite \
        usr/local/sbin/modelfs-backup-config \
        usr/local/share/doc/modelfs/recovery.md; do
        if [[ ! -f "${INSTALL_DEST}/${rel}" ]]; then
            missing="${missing} ${rel}"
        else
            expected_mode=644
            if [[ "${rel}" == usr/local/sbin/* ]]; then
                expected_mode=755
            fi
            expected_group="$(id -g)"
            if [[ "${EUID}" -eq 0 ]]; then
                expected_group=0
            fi
            metadata="$(stat -c '%u:%g:%a' "${INSTALL_DEST}/${rel}")"
            if [[ "${metadata}" != "${EUID}:${expected_group}:${expected_mode}" ]]; then
                fail "installer unsafe ownership or mode for ${rel}: ${metadata}"
            fi
        fi
    done
    if [[ -n "${missing}" ]]; then
        fail "installer --install missing:${missing}"
    elif [[ -n "$(find "${INSTALL_DEST}" -type d ! -perm 0755 -print -quit || true)" ]]; then
        # The --install above ran under `umask 0077`, which sudo preserves.
        # Directories must carry 0755 explicitly rather than inheriting it,
        # or a restrictive operator umask leaves the unit directories 0700.
        fail "installer --install created a directory without mode 0755 under umask 0077"
    elif [[ ! -x "${INSTALL_DEST}/usr/local/sbin/modelfs-restore-drill" ]]; then
        fail "installer --install drill wrapper is not executable"
    elif ! grep -q "OnFailure=notify-admin@%n.service" \
        "${INSTALL_DEST}/etc/systemd/system/sanoid.service.d/fail.conf"; then
        fail "installer --install sanoid drop-in lost OnFailure"
    elif ! grep -q "^Environment=TZ=UTC$" \
        "${INSTALL_DEST}/etc/systemd/system/sanoid.service.d/tz.conf"; then
        # sanoid names its hourly/daily/monthly snapshots off the host TZ, so
        # a DST host loses an hour of the claimed RPO every spring. Without
        # this drop-in the shipped 1 h RPO holds only when the NAS happens to
        # run UTC, which sanoid.conf cannot pin on its own.
        fail "installer --install sanoid tz drop-in lost Environment=TZ=UTC"
    elif grep -q "OnFailure" "${INSTALL_DEST}/etc/systemd/system/modelfs-drill.timer"; then
        fail "installer --install put OnFailure on the drill timer (belongs on the service)"
    elif grep -q "OnFailure" "${INSTALL_DEST}/etc/systemd/system/modelfs-snap-age.timer"; then
        fail "installer --install put OnFailure on the snap-age timer (belongs on the service)"
    elif ! grep -q "^TimeoutStartSec=24h$" \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        # Finite, not infinity: a wedged pull must fail the unit and
        # fire OnFailure= rather than hang forever (24 h is drop-in
        # overridable for larger initial pulls).
        fail "installer --install syncoid unit lost its finite TimeoutStartSec bound"
    elif ! grep -q "BatchMode=yes" \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid unit lost SSH BatchMode"
    elif ! grep -q "^Environment=MF_SYNCOID_SRC=nas:tank/ai$" \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid unit lost MF_SYNCOID_SRC default"
    elif ! grep -Fq "\${MF_SYNCOID_SRC}" \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid ExecStart lost \${MF_SYNCOID_SRC}"
    elif grep -qE '^ExecStart=.*nas:tank/ai' \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid ExecStart still hardcodes nas:tank/ai"
    elif grep -qE '^ProtectHome=yes' \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid unit gained ProtectHome=yes (breaks /root/.ssh)"
    elif ! grep -qE '^ProtectSystem=strict$' \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid unit is not sandboxed with ProtectSystem=strict"
    elif ! grep -qE '^NoNewPrivileges=yes$' \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid unit is missing NoNewPrivileges=yes"
    elif ! grep -q "Requires=zfs-import.target" \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid unit lost Requires=zfs-import.target"
    elif ! grep -q "Requires=zfs-import.target" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-drill.service"; then
        fail "installer --install drill unit lost Requires=zfs-import.target"
    elif ! grep -q "ProtectSystem=strict" \
        "${INSTALL_DEST}/etc/systemd/system/notify-admin@.service"; then
        fail "installer --install notify-admin unit lost ProtectSystem=strict"
    elif ! grep -q "RandomizedDelaySec=5min" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-drill-log.timer"; then
        fail "installer --install drill-log timer lost RandomizedDelaySec"
    elif ! grep -q "OnUnitActiveSec=1h" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-snap-age.timer"; then
        fail "installer --install snap-age timer lost elapsed-time hourly cadence"
    elif grep -q "^OnCalendar=" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-snap-age.timer"; then
        fail "installer --install snap-age timer is calendar hourly (DST can skip or double a local hour)"
    elif ! grep -q "OnUnitActiveSec=1d" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-drill-log.timer"; then
        fail "installer --install drill-log timer lost elapsed-time daily cadence"
    elif grep -q "^OnCalendar=" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-drill-log.timer"; then
        fail "installer --install drill-log timer is calendar daily (host TZ / DST)"
    elif ! grep -q "OnUnitActiveSec=7d" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-offsite-age.timer"; then
        fail "installer --install offsite-age timer lost elapsed-time weekly cadence"
    elif grep -q "^OnCalendar=" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-offsite-age.timer"; then
        fail "installer --install offsite-age timer is calendar weekly (host TZ / DST)"
    elif ! grep -q "OnCalendar=daily UTC" \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.timer"; then
        fail "installer --install syncoid timer is not daily UTC"
    elif ! grep -q "OnCalendar=monthly UTC" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-drill.timer"; then
        fail "installer --install drill timer is not monthly UTC"
    elif ! grep -q "modelfs-hold-monthlies" \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid unit lost hold ExecStartPost"
    elif ! grep -q -- "--age-only" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-snap-age.service"; then
        fail "installer --install snap-age unit lost --age-only"
    elif ! grep -Fq "\${MF_DRILL_DATASET}" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-snap-age.service"; then
        fail "installer --install snap-age ExecStart lost \${MF_DRILL_DATASET}"
    elif ! grep -q "ProtectSystem=strict" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-snap-age.service"; then
        fail "installer --install snap-age unit lost ProtectSystem=strict"
    elif ! grep -q "ProtectSystem=strict" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-drill-log.service"; then
        fail "installer --install drill-log unit lost ProtectSystem=strict"
    elif [[ ! -x "${INSTALL_DEST}/usr/local/sbin/modelfs-hold-monthlies" ]]; then
        fail "installer --install hold wrapper is not executable"
    elif ! grep -q "recursive = yes" "${INSTALL_DEST}/etc/sanoid/sanoid.conf"; then
        fail "installer --install sanoid.conf lost recursive = yes"
    elif [[ ! -x "${INSTALL_DEST}/usr/local/sbin/modelfs-point-restore" ]]; then
        fail "installer --install point-restore wrapper is not executable"
    elif [[ ! -x "${INSTALL_DEST}/usr/local/sbin/modelfs-pool-restore" ]]; then
        fail "installer --install pool-restore wrapper is not executable"
    elif [[ ! -x "${INSTALL_DEST}/usr/local/sbin/modelfs-point-restore" ]]; then
        fail "installer --install point-restore wrapper is not executable"
    elif [[ ! -x "${INSTALL_DEST}/usr/local/sbin/modelfs-check-offsite" ]]; then
        fail "installer --install offsite wrapper is not executable"
    elif grep -q "OnFailure" "${INSTALL_DEST}/etc/systemd/system/modelfs-offsite-age.timer"; then
        fail "installer --install put OnFailure on the offsite-age timer (belongs on the service)"
    elif ! grep -q "OnFailure=notify-admin@%n.service" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-offsite-age.service"; then
        fail "installer --install offsite-age service lost OnFailure"
    elif ! grep -q "Requires=zfs-import.target" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-offsite-age.service"; then
        fail "installer --install offsite-age unit lost Requires=zfs-import.target"
    elif ! grep -q -- "--recursive" \
        "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
        fail "installer --install syncoid unit lost --recursive"
    elif ! grep -q "ProtectSystem=strict" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-offsite-age.service"; then
        fail "installer --install offsite-age unit lost ProtectSystem=strict"
    elif ! grep -Fq "\${MF_DRILL_DATASET}" \
        "${INSTALL_DEST}/etc/systemd/system/modelfs-drill.service"; then
        fail "installer --install drill ExecStart lost \${MF_DRILL_DATASET}"
    else
        nas_list="${TEMP}/nas-files"
        if ! find "${SCRIPTS_DIR}/nas" -type f >"${nas_list}.raw"; then
            fail "find scripts/nas failed"
        elif ! sort -o "${nas_list}" "${nas_list}.raw"; then
            fail "sort of nas files failed"
        else
            rm -f "${nas_list}.raw"
            forgotten=""
            while IFS= read -r src; do
                [[ -n "${src}" ]] || continue
                rel="${src#"${SCRIPTS_DIR}"/nas/}"
                if ! grep -Fq "${rel}" "${INSTALLER}"; then
                    forgotten="${forgotten} ${rel}"
                fi
            done <"${nas_list}"
            if [[ -n "${forgotten}" ]]; then
                fail "install_nas_backup.sh does not copy:${forgotten}"
            else
                pass "installer --install lands units, wrappers, and the service OnFailure"
            fi
        fi
    fi
fi

# A drop-in override must survive a second --install (`systemctl edit`,
# not --full). The unit file is refreshed; override.conf is not.
OVERRIDE_DIR="${INSTALL_DEST}/etc/systemd/system/syncoid-models.service.d"
mkdir -p "${OVERRIDE_DIR}"
printf '%s\n' '[Service]' 'Environment=MF_SYNCOID_SRC=replica@nas:tank/ai' \
    >"${OVERRIDE_DIR}/override.conf"
SANOID_EXPECTED="${TEMP}/sanoid.expected"
printf '%s\n' '[tank/site-models]' 'recursive = yes' 'daily = 90' \
    >"${SANOID_EXPECTED}"
cp "${SANOID_EXPECTED}" "${INSTALL_DEST}/etc/sanoid/sanoid.conf"
rm "${INSTALL_DEST}/usr/local/sbin/modelfs-check-offsite"
REINSTALL_OUT=""
REINSTALL_RC=0
REINSTALL_OUT="$(MF_NAS_DEST="${INSTALL_DEST}" "${INSTALLER}" --install 2>&1)" || REINSTALL_RC=$?
if [[ "${REINSTALL_RC}" -ne 0 ]]; then
    fail "installer second --install: expected success, rc=${REINSTALL_RC}: ${REINSTALL_OUT}"
elif [[ ! -f "${OVERRIDE_DIR}/override.conf" ]]; then
    fail "installer --install removed syncoid drop-in override.conf"
elif ! grep -q "Environment=MF_SYNCOID_SRC=replica@nas:tank/ai" \
    "${OVERRIDE_DIR}/override.conf"; then
    fail "installer --install clobbered syncoid drop-in override.conf"
elif ! grep -q "BatchMode=yes" \
    "${INSTALL_DEST}/etc/systemd/system/syncoid-models.service"; then
    fail "installer second --install lost syncoid BatchMode"
else
    pass "installer --install leaves a syncoid drop-in override in place"
fi
if ! cmp -s "${SANOID_EXPECTED}" "${INSTALL_DEST}/etc/sanoid/sanoid.conf"; then
    fail "installer second --install clobbered the site snapshot policy"
elif ! cmp -s "${SCRIPTS_DIR}/check_offsite.sh" "${INSTALL_DEST}/usr/local/sbin/modelfs-check-offsite"; then
    fail "installer second --install did not restore the missing wrapper"
else
    pass "installer --install preserves the snapshot policy and repairs missing files"
fi

INTERRUPTED_DEST="${TEMP}/interrupted-root"
COPY_FAIL_BIN="${TEMP}/copy-fail-bin"
mkdir -p "${COPY_FAIL_BIN}"
cat >"${COPY_FAIL_BIN}/install" <<'COPYFAIL'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' '[tank/ai]' >"${@: -1}"
exit 1
COPYFAIL
chmod +x "${COPY_FAIL_BIN}/install"
INTERRUPTED_RC=0
INTERRUPTED_OUT="$(PATH="${COPY_FAIL_BIN}:${PATH}" MF_NAS_DEST="${INTERRUPTED_DEST}" \
    "${INSTALLER}" --install 2>&1)" || INTERRUPTED_RC=$?
if [[ "${INTERRUPTED_RC}" -eq 0 ]]; then
    fail "installer accepted a failed policy copy: ${INTERRUPTED_OUT}"
elif [[ -e "${INTERRUPTED_DEST}/etc/sanoid/sanoid.conf" ]]; then
    fail "installer published an incomplete snapshot policy"
else
    # The directory may not exist at all: the fixture stubs `install` out,
    # and `install -d -m 0755` is the installer's first external call, so
    # the failure can land before the directory is created. A missing
    # directory trivially holds no leftover temporary, which is what this
    # leg asserts; an existing-but-empty one says the same thing.
    INTERRUPTED_LEFTOVERS="$(find "${INTERRUPTED_DEST}/etc/sanoid" -mindepth 1 -print -quit 2>/dev/null || true)"
    if [[ -n "${INTERRUPTED_LEFTOVERS}" ]]; then
        fail "installer left a temporary policy after copy failure"
    else
        pass "installer failed policy copy leaves no published or temporary file"
    fi
fi
RETRY_RC=0
RETRY_OUT="$(MF_NAS_DEST="${INTERRUPTED_DEST}" "${INSTALLER}" --install 2>&1)" || RETRY_RC=$?
if [[ "${RETRY_RC}" -ne 0 ]]; then
    fail "installer retry after copy failure: rc=${RETRY_RC}: ${RETRY_OUT}"
elif ! cmp -s "${SCRIPTS_DIR}/nas/sanoid.conf" "${INTERRUPTED_DEST}/etc/sanoid/sanoid.conf"; then
    fail "installer retry preserved an incomplete snapshot policy"
elif ! cmp -s "${SCRIPTS_DIR}/check_offsite.sh" "${INTERRUPTED_DEST}/usr/local/sbin/modelfs-check-offsite"; then
    fail "installer retry did not finish installing wrappers"
else
    pass "installer retry after copy failure installs the complete policy and wrappers"
fi

# --- check_offsite.sh: site-loss copy freshness
# Re-baseline NOW. check_offsite.sh ages the stub's snapshot against the wall
# clock at the moment it runs, so a creation stamp taken at the top of this
# suite is already older by however long the preceding fixtures took. The
# MF_OFFSITE_MAX_AGE=0120 case below has only 30 s between its 90 s-old stamp
# and its 120 s limit, so reusing the top-of-suite NOW made that case fail on
# any suite slower than half a minute.
OFFSITE_NOW="$(date -u +%s)"
OFFSITE="${SCRIPTS_DIR}/check_offsite.sh"
OFFSITE_BIN="${TEMP}/offsitebin"
OFFSITE_STATE="${TEMP}/offsitestub"
mkdir -p "${OFFSITE_BIN}" "${OFFSITE_STATE}"
# Mountpoint fixtures for the payload check: one holding a real file, one
# holding only leases and the snapdir, and one that does not exist at all
# (an offsite dataset nobody imported).
OFFSITE_PAYLOAD="${OFFSITE_STATE}/payload"
mkdir -p "${OFFSITE_PAYLOAD}/gguf"
printf 'weights\n' >"${OFFSITE_PAYLOAD}/gguf/model.gguf"
OFFSITE_LEASES_ONLY="${OFFSITE_STATE}/leases-only"
mkdir -p "${OFFSITE_LEASES_ONLY}/.cluster" "${OFFSITE_LEASES_ONLY}/.zfs/snapshot"
printf '{}\n' >"${OFFSITE_LEASES_ONLY}/.cluster/lease.json"
cat >"${OFFSITE_BIN}/zfs" <<'OFFSTUB'
#!/usr/bin/env bash
set -euo pipefail
STATE="${OFFSITE_STATE:?}"
read_state() {
    # shellcheck source=/dev/null
    source "${STATE}/env"
}
sub="$1"
shift
case "${sub}" in
    get)
        # `zfs get -H -o value mounted <ds>`: the mounted property, which
        # is what says the copy can be read, and is set independently of
        # the mountpoint property the list branch answers.
        read_state
        dataset=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H | -p)
                    shift
                    ;;
                -o)
                    shift 2
                    ;;
                *)
                    dataset="$1"
                    shift
                    ;;
            esac
        done
        if [[ "${dataset}" == "${ORIGIN}" ]]; then
            printf '%s\n' "${MOUNTED:-yes}"
            exit 0
        fi
        exit 1
        ;;
    list)
        read_state
        t=""
        fields=""
        dataset=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H | -p)
                    shift
                    ;;
                -o)
                    fields="${2-}"
                    shift 2
                    ;;
                -s)
                    shift 2
                    ;;
                -t)
                    t="${2-}"
                    shift 2
                    ;;
                *)
                    dataset="$1"
                    shift
                    ;;
            esac
        done
        if [[ "${t}" == "snapshot" ]]; then
            if [[ "${dataset}" == "${ORIGIN}" && -n "${SNAP_NAME:-}" ]]; then
                printf '%s\t%s\n' "${SNAP_NAME}" "${SNAP_CREATION}"
            fi
            exit 0
        fi
        if [[ "${dataset}" == "${ORIGIN}" ]]; then
            if [[ "${fields}" == "mountpoint" ]]; then
                printf '%s\n' "${MOUNTPOINT:-}"
            else
                printf '%s\n' "${ORIGIN}"
            fi
            exit 0
        fi
        exit 1
        ;;
    *)
        echo "offsite stub zfs: unsupported subcommand ${sub}" >&2
        exit 1
        ;;
esac
OFFSTUB
chmod +x "${OFFSITE_BIN}/zfs"

write_offsite_env() {
    printf 'ORIGIN=%q\nSNAP_NAME=%q\nSNAP_CREATION=%q\nMOUNTPOINT=%q\nMOUNTED=%q\n' \
        "$1" "$2" "$3" "${4:-${OFFSITE_PAYLOAD}}" "${5:-yes}" >"${OFFSITE_STATE}/env"
}

expect_offsite() {
    local name="$1"
    local want_rc="$2"
    local needle="$3"
    shift 3
    local out rc
    rc=0
    out="$(env OFFSITE_STATE="${OFFSITE_STATE}" PATH="${OFFSITE_BIN}:${PATH}" "$@" 2>&1)" || rc=$?
    if [[ "${rc}" -ne "${want_rc}" ]]; then
        fail "${name}: expected rc=${want_rc}, got ${rc}: ${out}"
        return 0
    fi
    if ! grep -q "${needle}" <<<"${out}"; then
        fail "${name}: expected '${needle}' in: ${out}"
        return 0
    fi
    pass "${name}"
}

expect_offsite "offsite with no dataset is an alarm" 1 "dataset required" \
    "${OFFSITE}"

OFFSITE_FRESH=$((OFFSITE_NOW - 60))
write_offsite_env tank/ai-offsite tank/ai-offsite@autosnap_ok "${OFFSITE_FRESH}"
expect_offsite "missing offsite dataset is an alarm" 1 "does not exist" \
    "${OFFSITE}" tank/ai

write_offsite_env tank/ai-offsite "" "${OFFSITE_FRESH}"
expect_offsite "offsite with no snapshots is an alarm" 1 "has no snapshots" \
    "${OFFSITE}" tank/ai-offsite

OFFSITE_STALE=$((OFFSITE_NOW - 800000))
write_offsite_env tank/ai-offsite tank/ai-offsite@old "${OFFSITE_STALE}"
expect_offsite "stale offsite snapshot is an alarm" 1 "past the" \
    "${OFFSITE}" tank/ai-offsite

write_offsite_env tank/ai-offsite tank/ai-offsite@future "$((OFFSITE_NOW + 3600))"
expect_offsite "future offsite snapshot is an alarm" 1 "in the future" \
    "${OFFSITE}" tank/ai-offsite

write_offsite_env tank/ai-offsite tank/ai-offsite@ok "${OFFSITE_FRESH}"
expect_offsite "fresh offsite snapshot is ok" 0 "offsite OK" \
    "${OFFSITE}" tank/ai-offsite

expect_offsite "padded MF_OFFSITE_MAX_AGE=08 is decimal not an octal abort" 1 "past the" \
    MF_OFFSITE_MAX_AGE=08 "${OFFSITE}" tank/ai-offsite
expect_offsite "MF_OFFSITE_DATASET names the copy when no operand" 0 "offsite OK" \
    MF_OFFSITE_DATASET=tank/ai-offsite "${OFFSITE}"
expect_offsite "bad MF_OFFSITE_MAX_AGE is an alarm" 1 "whole number of seconds" \
    MF_OFFSITE_MAX_AGE="8d" "${OFFSITE}" tank/ai-offsite
expect_offsite "overlong MF_OFFSITE_MAX_AGE is an alarm" 1 "whole number of seconds" \
    MF_OFFSITE_MAX_AGE="12345678901" "${OFFSITE}" tank/ai-offsite

# A 90s-old snap is stale under decimal 08 and fresh under decimal 0120
# (octal 0120 is 80, which would fail). Off OFFSITE_NOW, so the 30 s of slack
# between this stamp and the 120 s limit is real slack and not suite runtime.
NINETY_CTIME=$((OFFSITE_NOW - 90))
write_offsite_env tank/ai-offsite tank/ai-offsite@ok "${NINETY_CTIME}"
expect_offsite "padded MF_OFFSITE_MAX_AGE=0120 is 120 seconds, not octal 80" 0 "offsite OK" \
    MF_OFFSITE_MAX_AGE=0120 "${OFFSITE}" tank/ai-offsite

# Freshness is not a restore point: a rotation that lands a snapshot of an
# empty or unimported copy is as fresh as a good one.
write_offsite_env tank/ai-offsite tank/ai-offsite@empty "${OFFSITE_FRESH}" "${OFFSITE_LEASES_ONLY}"
expect_offsite "fresh but empty offsite copy is an alarm" 1 "holds no files" \
    "${OFFSITE}" tank/ai-offsite

write_offsite_env tank/ai-offsite tank/ai-offsite@unmounted "${OFFSITE_FRESH}" "-"
expect_offsite "unmounted offsite copy is an alarm" 1 "is not mounted" \
    "${OFFSITE}" tank/ai-offsite

# Mountpoint property set but the filesystem never mounted: the pool was
# imported and nothing mounted it, so the path holds host content, not the
# copy. Reading the mountpoint property alone called this offsite OK.
write_offsite_env tank/ai-offsite tank/ai-offsite@notmounted "${OFFSITE_FRESH}" \
    "${OFFSITE_PAYLOAD}" "no"
expect_offsite "imported but not mounted offsite copy is an alarm" 1 "is not mounted" \
    "${OFFSITE}" tank/ai-offsite

write_offsite_env tank/ai-offsite tank/ai-offsite@gone "${OFFSITE_FRESH}" \
    "${OFFSITE_STATE}/not-imported"
expect_offsite "offsite mountpoint missing from disk is an alarm" 1 "not a directory" \
    "${OFFSITE}" tank/ai-offsite

write_offsite_env tank/ai-offsite tank/ai-offsite@ok "${OFFSITE_FRESH}" "${OFFSITE_PAYLOAD}"
expect_offsite "fresh offsite copy holding files is ok" 0 "offsite OK" \
    "${OFFSITE}" tank/ai-offsite

# --- dr_point_restore.sh: procedure B copy-back
# A stub zfs that records every call. Clone copies the fixture snapshot
# tree to the requested mountpoint, so cp/cmp/sync run on real bytes.
POINT="${SCRIPTS_DIR}/dr_point_restore.sh"
POINT_BIN="${TEMP}/pointbin"
POINT_STATE="${TEMP}/pointstub"
POINT_SNAP_TREE="${TEMP}/point-snap"
POINT_LIVE_TREE="${TEMP}/point-live"
mkdir -p "${POINT_BIN}" "${POINT_STATE}" "${POINT_SNAP_TREE}/gguf" "${POINT_LIVE_TREE}/gguf"
printf 'good weights\n' >"${POINT_SNAP_TREE}/gguf/model.gguf"
printf 'corrupt weights\n' >"${POINT_LIVE_TREE}/gguf/model.gguf"
printf 'untouched\n' >"${POINT_LIVE_TREE}/gguf/other.gguf"
printf 'good other\n' >"${POINT_SNAP_TREE}/gguf/other.gguf"
cat >"${POINT_BIN}/zfs" <<'POINTSTUB'
#!/usr/bin/env bash
set -euo pipefail
STATE="${POINT_STATE:?}"
# shellcheck source=/dev/null
source "${STATE}/env"
printf 'zfs %s\n' "$*" >>"${STATE}/commands.log"
sub="$1"
shift
case "${sub}" in
    list)
        t=""
        fields=""
        dataset=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H | -p)
                    shift
                    ;;
                -o)
                    fields="${2-}"
                    shift 2
                    ;;
                -t)
                    t="${2-}"
                    shift 2
                    ;;
                *)
                    dataset="$1"
                    shift
                    ;;
            esac
        done
        [[ "${t}" == "snapshot" ]] || exit 1
        [[ "${dataset}" == "${SNAPSHOT_NAME}" ]] || exit 1
        printf '%s\n' "${SNAPSHOT_NAME}"
        ;;
    snapshot)
        # Simulate a snapshot already taken in the same wall-clock second:
        # zfs refuses a duplicate snapshot name, which is how a rerun of
        # dr_point_restore.sh inside one second used to fail hard at the
        # preserve step.
        dest=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -r | -p | -H | -s)
                    shift
                    ;;
                -*)
                    shift
                    ;;
                *)
                    dest="$1"
                    shift
                    ;;
            esac
        done
        if [[ -f "${STATE}/existing-snaps" ]] && grep -Fxq "${dest}" "${STATE}/existing-snaps"; then
            echo "cannot create snapshot ${dest} (already exists)" >&2
            exit 1
        fi
        printf '%s\n' "${dest}" >>"${STATE}/existing-snaps"
        exit 0
        ;;
    clone)
        mp=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -o)
                    case "${2-}" in
                        mountpoint=*) mp="${2#mountpoint=}" ;;
                    esac
                    shift 2
                    ;;
                *)
                    shift
                    ;;
            esac
        done
        [[ -n "${mp}" ]] || exit 1
        cp -a "${SNAPSHOT_TREE}/." "${mp}/"
        ;;
    *)
        echo "point stub zfs: unsupported subcommand ${sub}" >&2
        exit 1
        ;;
esac
POINTSTUB
chmod +x "${POINT_BIN}/zfs"

POINT_SNAP="tank/ai@known-good"
printf 'SNAPSHOT_NAME=%q\nSNAPSHOT_TREE=%q\n' "${POINT_SNAP}" "${POINT_SNAP_TREE}" >"${POINT_STATE}/env"

expect_point() {
    local name="$1"
    local want_rc="$2"
    local needle="$3"
    shift 3
    local out rc
    rc=0
    out="$(env PATH="${POINT_BIN}:${PATH}" POINT_STATE="${POINT_STATE}" "$@" 2>&1)" || rc=$?
    if [[ "${rc}" -ne "${want_rc}" ]]; then
        fail "${name}: expected rc=${want_rc}, got ${rc}: ${out}"
        return 0
    fi
    if ! grep -q "${needle}" <<<"${out}"; then
        fail "${name}: expected '${needle}' in: ${out}"
        return 0
    fi
    pass "${name}"
}

# run_point NAME RC NEEDLE [extra script args...]
run_point() {
    local name="$1"
    local want_rc="$2"
    local needle="$3"
    shift 3
    local clone_mp="${TEMP}/recover"
    local live="${POINT_LIVE_TREE}"
    rm -rf "${clone_mp}"
    printf 'corrupt weights\n' >"${live}/gguf/model.gguf"
    : >"${POINT_STATE}/commands.log"
    expect_point "${name}" "${want_rc}" "${needle}" "${POINT}" --live "${live}" \
        --clone-mp "${clone_mp}" "${POINT_SNAP}" --copy gguf/model.gguf "$@"
}

expect_point "point restore with no snapshot named is an alarm" 1 "snapshot name is required" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" --copy gguf/model.gguf --execute
expect_point "point restore with no --copy path is an alarm" 1 "nothing to restore" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" "${POINT_SNAP}" --execute
run_point "point restore of an absolute path is an alarm" 1 "is absolute" --execute --copy /etc/passwd
run_point "point restore escaping the dataset root is an alarm" 1 "escapes the dataset root" --execute --copy ../escape.gguf
run_point "point restore of a missing file is an alarm" 1 "not a file in" --execute --copy gguf/gone.gguf
expect_point "point restore from a foreign dataset is an alarm" 1 "is not of" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" \
    "tank/other@known-good" --copy gguf/model.gguf --execute
expect_point "point restore cloning inside the live export is an alarm" 1 "is the live export" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${POINT_LIVE_TREE}/recover" \
    "${POINT_SNAP}" --copy gguf/model.gguf --execute
run_point "point restore dry run prints the plan" 0 "dry run"
POINT_DRY_LOG="$(cat "${POINT_STATE}/commands.log")"
if grep -qv '^zfs list' <<<"${POINT_DRY_LOG}"; then
    fail "point restore dry run touched the pool: ${POINT_DRY_LOG}"
else
    pass "point restore dry run only listed"
fi

run_point "point restore copies back and verifies" 0 "restored gguf/model.gguf" --execute
if ! cmp -s "${POINT_SNAP_TREE}/gguf/model.gguf" "${POINT_LIVE_TREE}/gguf/model.gguf"; then
    fail "point restore did not replace the corrupt live file"
else
    pass "point restore replaced the corrupt live file"
fi
# The copy-back is scoped to --copy: other.gguf holds "untouched" live and
# "good other" in the snapshot, so a blanket overwrite would replace it.
# Both branches used to pass, which asserted nothing about a procedure whose
# whole point is a narrow copy.
if [[ "$(<"${POINT_LIVE_TREE}/gguf/other.gguf")" == "untouched" ]] \
    && ! cmp -s "${POINT_SNAP_TREE}/gguf/other.gguf" "${POINT_LIVE_TREE}/gguf/other.gguf"; then
    pass "point restore left paths outside --copy alone"
else
    fail "point restore overwrote a path outside --copy: $(cat "${POINT_LIVE_TREE}/gguf/other.gguf" 2>/dev/null || true)"
fi
POINT_LOG="$(cat "${POINT_STATE}/commands.log")"
POINT_SNAP_LINE="$(grep -n 'zfs snapshot' <<<"${POINT_LOG}" | head -1 | cut -d: -f1 || true)"
POINT_CLONE_LINE="$(grep -n 'zfs clone' <<<"${POINT_LOG}" | head -1 | cut -d: -f1 || true)"
if [[ -z "${POINT_SNAP_LINE}" || -z "${POINT_CLONE_LINE}" || "${POINT_SNAP_LINE}" -gt "${POINT_CLONE_LINE}" ]]; then
    fail "point restore cloned before preserving the pre-restore state: ${POINT_LOG}"
elif ! grep -q 'zfs clone -o mountpoint=' <<<"${POINT_LOG}" || ! grep -q 'readonly=on' <<<"${POINT_LOG}"; then
    fail "point restore clone is not an explicit readonly, unshared clone: ${POINT_LOG}"
else
    pass "point restore preserved the pre-restore state before cloning, readonly"
fi

# Rerun within the same wall-clock second must not collide on the
# pre-restore snapshot name: the stub records every snapshot taken, so
# a second --execute in the same second fails unless the name carries
# a per-run disambiguator.
POINT_SEED_TS="$(date -u +%s)"
POINT_DATE_BIN="${TEMP}/pointdatebin"
mkdir -p "${POINT_DATE_BIN}"
cat >"${POINT_DATE_BIN}/date" <<'DATESTUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "${POINT_SEED_TS:?}"
DATESTUB
chmod +x "${POINT_DATE_BIN}/date"
: >"${POINT_STATE}/existing-snaps"
POINT_CLONE_MP="${TEMP}/recover"
POINT_LIVE="${POINT_LIVE_TREE}"
rm -rf "${POINT_CLONE_MP}"
env PATH="${POINT_DATE_BIN}:${POINT_BIN}:${PATH}" POINT_STATE="${POINT_STATE}" POINT_SEED_TS="${POINT_SEED_TS}" \
    "${POINT}" --live "${POINT_LIVE}" --clone-mp "${POINT_CLONE_MP}" \
    "${POINT_SNAP}" --copy gguf/model.gguf --execute >/dev/null 2>&1
POINT_FIRST_RC=$?
rm -rf "${POINT_CLONE_MP}"
env PATH="${POINT_DATE_BIN}:${POINT_BIN}:${PATH}" POINT_STATE="${POINT_STATE}" POINT_SEED_TS="${POINT_SEED_TS}" \
    "${POINT}" --live "${POINT_LIVE}" --clone-mp "${POINT_CLONE_MP}" \
    "${POINT_SNAP}" --copy gguf/model.gguf --execute >/dev/null 2>&1
POINT_SECOND_RC=$?
if [[ "${POINT_FIRST_RC}" -eq 0 && "${POINT_SECOND_RC}" -eq 0 ]]; then
    pass "point restore rerun within the same second does not collide on its preserve snapshot"
else
    fail "point restore rerun within the same second collided on its preserve snapshot (first=${POINT_FIRST_RC} second=${POINT_SECOND_RC})"
fi

# An existing clone dataset or mountpoint is someone else's restore
# point; reusing it restores whatever it was cloned from.
mkdir -p "${TEMP}/recover"
expect_point "point restore onto an existing clone mountpoint is an alarm" 1 "already exists" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" \
    "${POINT_SNAP}" --copy gguf/model.gguf --execute
rm -rf "${TEMP}/recover"

# A concurrent second restore (operator double-run) must refuse on the
# run lock instead of snapshotting and cloning a second time against
# the same fixed names. The holder here is this test process on the
# lock the script derives from the clone mountpoint's parent.
(
    exec 8>"${TEMP}/.modelfs-point-restore.lock"
    flock -n 8
    expect_point "concurrent point restore refuses on the run lock" 1 "already running" \
        "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" \
        "${POINT_SNAP}" --copy gguf/model.gguf --execute
)

# Symlink copy paths are refused before any copy runs: a snapshot
# (or live tree) holding a symlink at the copy path or above it would
# otherwise make cp -a follow it out of its tree. Each case also
# plants a later --copy that alone would succeed, so a partial
# restore before the refusal is visible wherever the refusal sits in
# the list. Clean up every link planted here before the next case.
POINT_VICTIM="${TEMP}/point-victim"
mkdir -p "${POINT_VICTIM}"
printf 'victim\n' >"${POINT_VICTIM}/target"
printf 'corrupt weights\n' >"${POINT_LIVE_TREE}/gguf/model.gguf"
rm -f "${POINT_SNAP_TREE}/gguf/model.gguf"
ln -s "../../../point-victim/target" "${POINT_SNAP_TREE}/gguf/model.gguf"
rm -rf "${TEMP}/recover"
expect_point "point restore of a snapshot symlink is an alarm" 1 "is a symlink in" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" \
    "${POINT_SNAP}" --copy gguf/model.gguf --copy gguf/other.gguf --execute
if [[ "$(<"${POINT_LIVE_TREE}/gguf/other.gguf")" == "untouched" ]]; then
    pass "snapshot-symlink refusal copied nothing"
else
    fail "snapshot-symlink refusal still copied a later path"
fi
rm -f "${POINT_SNAP_TREE}/gguf/model.gguf"
printf 'good weights\n' >"${POINT_SNAP_TREE}/gguf/model.gguf"
rm -f "${POINT_LIVE_TREE}/gguf/model.gguf"
ln -s "../../../point-victim/target" "${POINT_LIVE_TREE}/gguf/model.gguf"
rm -rf "${TEMP}/recover"
expect_point "point restore onto a live symlink is an alarm" 1 "is a symlink in the live export" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" \
    "${POINT_SNAP}" --copy gguf/model.gguf --copy gguf/other.gguf --execute
if [[ "$(<"${POINT_VICTIM}/target")" == "victim" && "$(<"${POINT_LIVE_TREE}/gguf/other.gguf")" == "untouched" ]]; then
    pass "live-symlink refusal left the target and later paths alone"
else
    fail "live-symlink refusal overwrote its target or a later path"
fi
rm -f "${POINT_LIVE_TREE}/gguf/model.gguf"
printf 'corrupt weights\n' >"${POINT_LIVE_TREE}/gguf/model.gguf"
rm -rf "${POINT_SNAP_TREE}/gguf" "${TEMP}/recover"
mkdir -p "${POINT_SNAP_TREE}/realdir"
printf 'snapdir file\n' >"${POINT_SNAP_TREE}/realdir/model.gguf"
ln -s realdir "${POINT_SNAP_TREE}/gguf"
printf 'snap other\n' >"${POINT_SNAP_TREE}/realdir/other.gguf"
expect_point "point restore through a snapshot dir symlink is an alarm" 1 "directory component" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" \
    "${POINT_SNAP}" --copy gguf/other.gguf --copy gguf/model.gguf --execute
if [[ "$(<"${POINT_LIVE_TREE}/gguf/other.gguf")" == "untouched" ]]; then
    pass "snapshot dir-symlink refusal copied nothing"
else
    fail "snapshot dir-symlink refusal still copied a path"
fi
rm -f "${POINT_SNAP_TREE}/gguf"
mkdir -p "${POINT_SNAP_TREE}/gguf"
printf 'good weights\n' >"${POINT_SNAP_TREE}/gguf/model.gguf"
mkdir -p "${POINT_LIVE_TREE}/realdir"
printf 'live dir file\n' >"${POINT_LIVE_TREE}/realdir/model.gguf"
rm -rf "${POINT_LIVE_TREE}/gguf" "${TEMP}/recover"
ln -s realdir "${POINT_LIVE_TREE}/gguf"
expect_point "point restore through a live dir symlink is an alarm" 1 "directory component" \
    "${POINT}" --live "${POINT_LIVE_TREE}" --clone-mp "${TEMP}/recover" \
    "${POINT_SNAP}" --copy gguf/model.gguf --execute
if [[ "$(<"${POINT_LIVE_TREE}/realdir/model.gguf")" == "live dir file" ]]; then
    pass "live dir-symlink refusal left the pointed-at file alone"
else
    fail "live dir-symlink refusal overwrote the pointed-at file"
fi
rm -f "${POINT_LIVE_TREE}/gguf"
mkdir -p "${POINT_LIVE_TREE}/gguf"
printf 'corrupt weights\n' >"${POINT_LIVE_TREE}/gguf/model.gguf"
printf 'untouched\n' >"${POINT_LIVE_TREE}/gguf/other.gguf"
rm -rf "${POINT_LIVE_TREE}/realdir" "${TEMP}/recover"
run_point "point restore copies back again after symlink fixtures are removed" 0 "restored gguf/model.gguf" --execute

# --- dr_pool_restore.sh: procedure C as a dry-run-default command
RESTORE="${SCRIPTS_DIR}/dr_pool_restore.sh"
RESTORE_BIN="${TEMP}/restorebin"
RESTORE_STATE="${TEMP}/restorestub"
mkdir -p "${RESTORE_BIN}" "${RESTORE_STATE}"
# Payload the post-restore verification scans: a real file outside
# .cluster/.zfs at the mountpoint the stub reports. RESTORE_PAYLOAD_MP
# is the knob write_restore_env sets to point the stub mountpoint at a
# tree that holds (or, for the empty cases, holds none of) the payload.
RESTORE_PAYLOAD="${TEMP}/restore-payload"
mkdir -p "${RESTORE_PAYLOAD}/gguf"
printf 'restored weights\n' >"${RESTORE_PAYLOAD}/gguf/model.gguf"
RESTORE_EMPTY_PAYLOAD="${TEMP}/restore-empty"
mkdir -p "${RESTORE_EMPTY_PAYLOAD}/.cluster" "${RESTORE_EMPTY_PAYLOAD}/.zfs/snapshot"
printf '{}\n' >"${RESTORE_EMPTY_PAYLOAD}/.cluster/lease.json"
# shellcheck disable=SC2034 # read by the stub zfs/syncoid through the env file
RESTORE_PAYLOAD_MP="${RESTORE_PAYLOAD}"
cat >"${RESTORE_BIN}/zfs" <<'RESTUB'
#!/usr/bin/env bash
set -euo pipefail
STATE="${RESTORE_STATE:?}"
read_state() {
    # shellcheck source=/dev/null
    source "${STATE}/env"
    if [[ -f "${STATE}/runtime" ]]; then
        # shellcheck source=/dev/null
        source "${STATE}/runtime"
    fi
}
sub="$1"
shift
printf 'zfs %s %s\n' "${sub}" "$*" >>"${STATE}/commands.log"
case "${sub}" in
    list)
        read_state
        t=""
        dataset=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H | -p | -r)
                    shift
                    ;;
                -o | -s)
                    shift 2
                    ;;
                -t)
                    t="${2-}"
                    shift 2
                    ;;
                *)
                    dataset="$1"
                    shift
                    ;;
            esac
        done
        if [[ "${t}" == "snapshot" ]]; then
            if [[ "${dataset}" == "${LOCAL_FROM:-}" && -n "${LOCAL_SNAP:-}" ]]; then
                printf '%s\t%s\n' "${LOCAL_SNAP}" "${LOCAL_CREATION}"
                exit 0
            fi
            if [[ "${dataset}" == "${DEST:-}" && "${DEST_EXISTS:-0}" == "1" ]]; then
                printf '%s\n' "${DEST}@autosnap_m_monthly"
                exit 0
            fi
            exit 0
        fi
        if [[ "${dataset}" == "${DEST:-}" && "${DEST_EXISTS:-0}" == "1" ]]; then
            printf '%s\n' "${DEST}"
            exit 0
        fi
        if [[ -n "${LOCAL_FROM:-}" && "${dataset}" == "${LOCAL_FROM}" ]]; then
            printf '%s\n' "${LOCAL_FROM}"
            exit 0
        fi
        # Exact snapshot name: the restore skips recv -F only when this
        # answers. runtime keeps the snap across zfs set; a fresh env does not.
        if [[ -n "${DEST_RECV_SNAP:-}" && "${dataset}" == "${DEST_RECV_SNAP}" ]]; then
            printf '%s\n' "${dataset}"
            exit 0
        fi
        exit 1
        ;;
    get)
        read_state
        prop=""
        dataset=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -H | -p)
                    shift
                    ;;
                -o)
                    shift 2
                    ;;
                *)
                    if [[ -z "${prop}" ]]; then
                        prop="$1"
                    else
                        dataset="$1"
                    fi
                    shift
                    ;;
            esac
        done
        case "${prop}" in
            mounted)
                if [[ "${dataset}" == "${DEST:-}" ]]; then
                    printf '%s\n' "${DEST_MOUNTED_AFTER:-${DEST_MOUNTED:-no}}"
                    exit 0
                fi
                exit 1
                ;;
            mountpoint)
                if [[ "${dataset}" == "${DEST:-}" ]]; then
                    printf '%s\n' "${DEST_MP:-${RESTORE_PAYLOAD_MP}}"
                    exit 0
                fi
                exit 1
                ;;
            *)
                echo "restore stub zfs: unsupported property ${prop}" >&2
                exit 1
                ;;
        esac
        ;;
    send)
        echo SEND_STREAM
        exit 0
        ;;
    recv)
        cat >/dev/null
        read_state
        dest=""
        for arg in "$@"; do
            case "${arg}" in
                -*) ;;
                *) dest="${arg}" ;;
            esac
        done
        snap=""
        if [[ -n "${LOCAL_SNAP:-}" && -n "${dest}" ]]; then
            snap="${dest}@${LOCAL_SNAP#*@}"
        fi
        printf 'DEST_EXISTS=1\nDEST_MOUNTED=yes\nDEST_MP=%q\nDEST_RECV_SNAP=%q\n' "${RESTORE_PAYLOAD_MP}" "${snap}" >"${STATE}/runtime"
        exit 0
        ;;
    set)
        mp=""
        nfs=""
        dest=""
        for arg in "$@"; do
            case "${arg}" in
                mountpoint=*)
                    mp="${arg#mountpoint=}"
                    ;;
                sharenfs=*)
                    nfs="${arg#sharenfs=}"
                    ;;
                *=*)
                    ;;
                *)
                    dest="${arg}"
                    ;;
            esac
        done
        read_state
        printf 'DEST_EXISTS=1\nDEST_MOUNTED=%q\nDEST_MP=%q\nDEST_RECV_SNAP=%q\n' "${DEST_MOUNTED_AFTER:-yes}" "${mp:-${RESTORE_PAYLOAD_MP}}" "${DEST_RECV_SNAP:-}" >"${STATE}/runtime"
        printf 'zfs set dest=%s mp=%s nfs=%s\n' "${dest}" "${mp}" "${nfs}" >>"${STATE}/set.log"
        exit 0
        ;;
    hold)
        printf 'hold %s\n' "$*" >>"${STATE}/hold.log"
        exit 0
        ;;
    holds)
        exit 0
        ;;
    *)
        echo "restore stub zfs: unsupported subcommand ${sub}" >&2
        exit 1
        ;;
esac
RESTUB
chmod +x "${RESTORE_BIN}/zfs"
cat >"${RESTORE_BIN}/syncoid" <<'SYNSTUB'
#!/usr/bin/env bash
set -euo pipefail
STATE="${RESTORE_STATE:?}"
# shellcheck source=/dev/null
source "${STATE}/env"
printf '%s\n' "$*" >"${STATE}/syncoid.args"
printf 'DEST_EXISTS=1\nDEST_MOUNTED=yes\nDEST_MP=%q\nDEST_MOUNTED_AFTER=${RESTORE_MOUNTED_AFTER:-yes}\n' "${RESTORE_PAYLOAD_MP}" >"${STATE}/runtime"
exit 0
SYNSTUB
chmod +x "${RESTORE_BIN}/syncoid"

write_restore_env() {
    cat >"${RESTORE_STATE}/env" <<EOF
DEST=$(printf '%q' "$1")
DEST_EXISTS=$(printf '%q' "$2")
DEST_MOUNTED=$(printf '%q' "$3")
DEST_MP=$(printf '%q' "$4")
LOCAL_FROM=$(printf '%q' "${5-}")
LOCAL_SNAP=$(printf '%q' "${6-}")
LOCAL_CREATION=$(printf '%q' "${7-}")
RESTORE_PAYLOAD_MP=$(printf '%q' "${8-${RESTORE_PAYLOAD}}")
RESTORE_MOUNTED_AFTER=$(printf '%q' "${9-yes}")
EOF
    rm -f "${RESTORE_STATE}/runtime" "${RESTORE_STATE}/commands.log" \
        "${RESTORE_STATE}/syncoid.args" "${RESTORE_STATE}/set.log" \
        "${RESTORE_STATE}/hold.log"
}

expect_restore() {
    local name="$1"
    local want_rc="$2"
    local needle="$3"
    shift 3
    local out rc
    rc=0
    out="$(env RESTORE_STATE="${RESTORE_STATE}" MF_RESTORE_MOUNTPOINT="${RESTORE_PAYLOAD}" PATH="${RESTORE_BIN}:${PATH}" "$@" 2>&1)" || rc=$?
    if [[ "${rc}" -ne "${want_rc}" ]]; then
        fail "${name}: expected rc=${want_rc}, got ${rc}: ${out}"
        return 0
    fi
    if ! grep -q "${needle}" <<<"${out}"; then
        fail "${name}: expected '${needle}' in: ${out}"
        return 0
    fi
    pass "${name}"
}

write_restore_env tank/ai 0 no "${RESTORE_PAYLOAD}"
expect_restore "pool restore dry-run --from prints the plan" 0 "without --execute" \
    "${RESTORE}" --from replica-host:tank/ai
expect_restore "pool restore dry-run --from names recursive syncoid" 0 "syncoid --recursive" \
    "${RESTORE}" --from replica-host:tank/ai
if [[ -f "${RESTORE_STATE}/syncoid.args" ]]; then
    fail "pool restore dry-run invoked syncoid"
else
    pass "pool restore dry-run did not invoke syncoid"
fi

expect_restore "pool restore with no source is an alarm" 1 "replica source required" \
    "${RESTORE}" tank/ai

expect_restore "pool restore with both sources is an alarm" 1 "only one of" \
    "${RESTORE}" --from replica-host:tank/ai --local-from tank/ai-backup

expect_restore "pool restore dest must be nested" 1 "must be nested" \
    "${RESTORE}" --from replica-host:tank/ai models

write_restore_env tank/ai 1 yes "${RESTORE_PAYLOAD}"
expect_restore "pool restore refuses a mounted dest" 1 "is mounted" \
    "${RESTORE}" --from replica-host:tank/ai

expect_restore "pool restore dry-run --force on mounted dest prints the plan" 0 "without --execute" \
    "${RESTORE}" --force --from replica-host:tank/ai

write_restore_env tank/ai 0 no "${RESTORE_PAYLOAD}" \
    tank/ai-backup tank/ai-backup@autosnap_ok "${FRESH}"
expect_restore "pool restore dry-run --local-from names the newest snap" 0 "zfs send -R tank/ai-backup@autosnap_ok" \
    "${RESTORE}" --local-from tank/ai-backup

write_restore_env tank/ai 0 no "${RESTORE_PAYLOAD}" tank/ai-backup "" "${FRESH}"
expect_restore "pool restore --local-from with no snapshots is an alarm" 1 "has no snapshots" \
    "${RESTORE}" --local-from tank/ai-backup

write_restore_env tank/ai 0 no "${RESTORE_PAYLOAD}" tank/ai tank/ai@snap "${FRESH}"
expect_restore "pool restore --local-from DEST is an alarm" 1 "is DEST" \
    "${RESTORE}" --local-from tank/ai

for RESTORE_SOURCE in tank/ai/backup tank; do
    write_restore_env tank/ai 0 no "${RESTORE_PAYLOAD}" \
        "${RESTORE_SOURCE}" "${RESTORE_SOURCE}@autosnap_ok" "${FRESH}"
    OVERLAP_LOG="${TEMP}/overlap-restore.log"
    expect_restore "pool restore refuses overlapping source ${RESTORE_SOURCE} even with --force" 1 "overlaps destination" \
        MF_RESTORE_LOG="${OVERLAP_LOG}" "${RESTORE}" --execute --force --local-from "${RESTORE_SOURCE}"
    if [[ -e "${RESTORE_STATE}/commands.log" || -e "${RESTORE_STATE}/syncoid.args" || -e "${OVERLAP_LOG}" ]]; then
        fail "overlapping restore touched ZFS or the restore log"
    else
        pass "overlapping restore leaves the backup and destination untouched"
    fi
done

RLOG="${TEMP}/pool-restore.log"
write_restore_env tank/ai 0 no "${RESTORE_PAYLOAD}"
expect_restore "pool restore --execute --from pulls and sets properties" 0 "pool-restore OK" \
    MF_RESTORE_LOG="${RLOG}" "${RESTORE}" --execute --from replica-host:tank/ai
if [[ ! -f "${RESTORE_STATE}/syncoid.args" ]]; then
    fail "pool restore --execute --from did not invoke syncoid"
elif ! grep -q -- "--force-delete" "${RESTORE_STATE}/syncoid.args"; then
    fail "pool restore syncoid args: $(cat "${RESTORE_STATE}/syncoid.args" 2>/dev/null || true)"
elif ! grep -q -- "replica-host:tank/ai tank/ai" "${RESTORE_STATE}/syncoid.args"; then
    fail "pool restore syncoid lost source/dest: $(cat "${RESTORE_STATE}/syncoid.args" 2>/dev/null || true)"
elif ! grep -q -- "--recursive" "${RESTORE_STATE}/syncoid.args"; then
    fail "pool restore syncoid lost --recursive: $(cat "${RESTORE_STATE}/syncoid.args" 2>/dev/null || true)"
elif ! grep -q -- "BatchMode=yes" "${RESTORE_STATE}/syncoid.args"; then
    fail "pool restore syncoid lost SSH BatchMode: $(cat "${RESTORE_STATE}/syncoid.args" 2>/dev/null || true)"
elif [[ ! -f "${RESTORE_STATE}/set.log" ]]; then
    fail "pool restore --execute --from did not zfs set"
elif ! grep -q "mp=${RESTORE_PAYLOAD}" "${RESTORE_STATE}/set.log"; then
    fail "pool restore zfs set lost mountpoint: $(cat "${RESTORE_STATE}/set.log" 2>/dev/null || true)"
elif ! grep -qF "nfs=rw=192.168.0.77:192.168.0.211:192.168.0.212,sync,root_squash,no_subtree_check" "${RESTORE_STATE}/set.log"; then
    fail "pool restore lost the ZFS-controlled, restricted synchronous NFS policy"
elif [[ ! -f "${RESTORE_STATE}/hold.log" ]]; then
    fail "pool restore --execute --from did not hold monthlies"
elif [[ ! -f "${RLOG}" ]] || ! grep -q "recv_s=" "${RLOG}"; then
    fail "pool restore log missing recv_s: $(cat "${RLOG}" 2>/dev/null || true)"
elif ! grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z ' "${RLOG}"; then
    fail "pool restore log stamp is not UTC Z-form: $(cat "${RLOG}" 2>/dev/null || true)"
else
    pass "pool restore --execute --from recorded syncoid, properties, holds, and recv_s"
fi

# Same dest+source is one log line. A different source is a new restore
# even when an older line already contains this dest and another already
# contains this source: the RTO record is the pair, not either token.
# --force: the stub's recv left DEST mounted, which a real rerun on the
# replacement NAS also sees.
RLOG_LINES="$(wc -l <"${RLOG}" | tr -d ' ')"
expect_restore "pool restore rerun of the same source does not append" 0 "already recorded" \
    MF_RESTORE_LOG="${RLOG}" "${RESTORE}" --execute --force --from replica-host:tank/ai
RLOG_AFTER="$(wc -l <"${RLOG}" | tr -d ' ')"
if [[ "${RLOG_AFTER}" == "${RLOG_LINES}" ]]; then
    pass "pool restore same-source rerun left the log at one line"
else
    fail "pool restore same-source rerun appended: $(cat "${RLOG}" 2>/dev/null || true)"
fi
printf '%s\n' '2026-01-01T00:00:00Z tank/other ok recv_s=1.0 source=local:tank/ai-backup@autosnap_ok' \
    >>"${RLOG}"
write_restore_env tank/ai 1 yes "${RESTORE_PAYLOAD}" \
    tank/ai-backup tank/ai-backup@autosnap_ok "${FRESH}"
expect_restore "pool restore from a new local snapshot is a new log line" 0 "recorded in" \
    MF_RESTORE_LOG="${RLOG}" "${RESTORE}" --execute --force --local-from tank/ai-backup
RLOG_NEW="$(wc -l <"${RLOG}" | tr -d ' ')"
if [[ "${RLOG_NEW}" -eq $((RLOG_AFTER + 2)) ]]; then
    pass "pool restore recorded the new source instead of reusing a split match"
else
    fail "pool restore new source was dropped or double-logged: $(cat "${RLOG}" 2>/dev/null || true)"
fi

RLOG2="${TEMP}/pool-restore-local.log"
write_restore_env tank/ai 0 no "${RESTORE_PAYLOAD}" \
    tank/ai-backup tank/ai-backup@autosnap_ok "${FRESH}"
expect_restore "pool restore --execute --local-from send/recv" 0 "cache/modelfs" \
    MF_RESTORE_LOG="${RLOG2}" "${RESTORE}" --execute --local-from tank/ai-backup
if [[ -f "${RESTORE_STATE}/syncoid.args" ]]; then
    fail "pool restore --local-from invoked syncoid"
elif [[ ! -f "${RESTORE_STATE}/set.log" ]]; then
    fail "pool restore --local-from did not zfs set"
elif [[ ! -f "${RESTORE_STATE}/hold.log" ]]; then
    fail "pool restore --local-from did not hold monthlies"
elif ! grep -q "zfs send" "${RESTORE_STATE}/commands.log" || ! grep -q "zfs recv" "${RESTORE_STATE}/commands.log"; then
    fail "pool restore --local-from missing send/recv: $(cat "${RESTORE_STATE}/commands.log" 2>/dev/null || true)"
else
    pass "pool restore --execute --local-from used send/recv, held monthlies, and printed the cache wipe"
fi
# The recv above left DEST@autosnap_ok in the stub runtime. A second
# --execute must not zfs recv -F that snapshot again: -F would roll DEST
# back and drop snapshots taken after the first restore. --force because
# the stub's recv mounted DEST, which a real rerun also sees.
RECV_BEFORE="$(grep -c 'zfs recv' "${RESTORE_STATE}/commands.log" || true)"
expect_restore "pool restore --local-from rerun skips recv -F" 0 "already present" \
    MF_RESTORE_LOG="${RLOG2}" "${RESTORE}" --execute --force --local-from tank/ai-backup
RECV_AFTER="$(grep -c 'zfs recv' "${RESTORE_STATE}/commands.log" || true)"
if [[ "${RECV_AFTER}" == "${RECV_BEFORE}" ]]; then
    pass "pool restore --local-from rerun did not recv -F again"
else
    fail "pool restore --local-from rerun ran recv -F again (${RECV_BEFORE} -> ${RECV_AFTER})"
fi

# A recv that lands empty or unmounted must not be recorded as the
# RTO: the log line recovery.md cites would then claim a recovery
# that recovered nothing. The empty case points the stub mountpoint
# at a tree holding only leases; the unmounted case answers
# mounted=no after the pull. Neither may append a line or hold.
RLOG_EMPTY="${TEMP}/pool-restore-empty.log"
write_restore_env tank/ai 0 no "${RESTORE_EMPTY_PAYLOAD}"
rm -f "${RESTORE_STATE}/hold.log"
expect_restore "pool restore of an empty source is an alarm" 1 "holds no files" \
    MF_RESTORE_LOG="${RLOG_EMPTY}" MF_RESTORE_MOUNTPOINT="${RESTORE_EMPTY_PAYLOAD}" "${RESTORE}" --execute --from replica-host:tank/ai
if grep -q " ok recv_s=" "${RLOG_EMPTY}" 2>/dev/null || [[ -e "${RESTORE_STATE}/hold.log" ]]; then
    fail "empty pool restore logged success or held monthlies"
else
    pass "empty pool restore appends no log line and holds nothing"
fi
RLOG_UNMOUNTED="${TEMP}/pool-restore-unmounted.log"
write_restore_env tank/ai 0 no "${RESTORE_PAYLOAD}" "" "" "" "${RESTORE_PAYLOAD}" no
rm -f "${RESTORE_STATE}/hold.log"
expect_restore "pool restore left unmounted is an alarm" 1 "not mounted" \
    MF_RESTORE_LOG="${RLOG_UNMOUNTED}" "${RESTORE}" --execute --from replica-host:tank/ai
if grep -q " ok recv_s=" "${RLOG_UNMOUNTED}" 2>/dev/null || [[ -e "${RESTORE_STATE}/hold.log" ]]; then
    fail "unmounted pool restore logged success or held monthlies"
else
    pass "unmounted pool restore appends no log line and holds nothing"
fi

# --- backup_config.sh: the drop-in values a rebuilt host needs
# The dataset each backup points at lives in a systemd drop-in on the
# running host and nowhere else, so what is captured is what a replica or
# offsite host lost with its disk is rebuilt from. A unit that still
# carries the shipped placeholder must say so: the value parses as a
# dataset and the pull then names a host nobody chose.
BACKUP_CONFIG="${SCRIPTS_DIR}/backup_config.sh"
BC_TREE="${TEMP}/backup-config-root"
mkdir -p "${BC_TREE}/etc/systemd/system/syncoid-models.service.d" "${BC_TREE}/etc/sanoid"
cp "${SCRIPTS_DIR}/nas/syncoid-models.service" \
    "${BC_TREE}/etc/systemd/system/"
cp "${SCRIPTS_DIR}/nas/sanoid.conf" "${BC_TREE}/etc/sanoid/"
printf '%s\n' '[Service]' 'Environment=MF_SYNCOID_SRC=replica@nas:tank/ai' \
    >"${BC_TREE}/etc/systemd/system/syncoid-models.service.d/override.conf"
BC_RC=0
BC_OUT="$("${BACKUP_CONFIG}" "${BC_TREE}" 2>&1)" || BC_RC=$?
if [[ "${BC_RC}" -ne 0 ]]; then
    fail "backup config on a staged tree: rc=${BC_RC}: ${BC_OUT}"
elif ! grep -q "MF_SYNCOID_SRC=replica@nas:tank/ai" <<<"${BC_OUT}"; then
    fail "backup config did not report the drop-in override: ${BC_OUT}"
elif grep -q "MF_SYNCOID_SRC=nas:tank/ai$" <<<"${BC_OUT}"; then
    fail "backup config printed the unit-file placeholder over the drop-in: ${BC_OUT}"
elif grep -q PLACEHOLDER <<<"${BC_OUT}"; then
    fail "backup config flagged a drop-in value as the placeholder: ${BC_OUT}"
elif ! grep -q "hourly = 36" <<<"${BC_OUT}"; then
    fail "backup config did not report the snapshot retention policy: ${BC_OUT}"
else
    pass "backup config reports the effective drop-in values and the snapshot policy"
fi

# Without the drop-in the unit still carries the shipped placeholder, and
# that is the state a host sits in until an operator picks the SSH target.
rm "${BC_TREE}/etc/systemd/system/syncoid-models.service.d/override.conf"
BC_PH_RC=0
BC_PH_OUT="$("${BACKUP_CONFIG}" "${BC_TREE}" 2>&1)" || BC_PH_RC=$?
if [[ "${BC_PH_RC}" -ne 0 ]]; then
    fail "backup config without a drop-in: rc=${BC_PH_RC}: ${BC_PH_OUT}"
elif ! grep -q "PLACEHOLDER" <<<"${BC_PH_OUT}"; then
    fail "backup config did not flag the un-overridden syncoid source: ${BC_PH_OUT}"
else
    pass "backup config flags a syncoid source still at the shipped placeholder"
fi

# A chosen dataset whose value merely ends in the placeholder text
# (tank/ai-backup, the drill replica) is not the placeholder: only the
# exact shipped value is. Flagging a chosen value sends the operator to
# re-edit a drop-in that was already right.
mkdir -p "${BC_TREE}/etc/systemd/system/modelfs-drill.service.d"
cp "${SCRIPTS_DIR}/nas/modelfs-drill.service" "${BC_TREE}/etc/systemd/system/"
printf '%s\n' '[Service]' 'Environment=MF_DRILL_REPLICA=tank/ai-backup' \
    >"${BC_TREE}/etc/systemd/system/modelfs-drill.service.d/override.conf"
BC_SUFFIX_RC=0
BC_SUFFIX_OUT="$("${BACKUP_CONFIG}" "${BC_TREE}" 2>&1)" || BC_SUFFIX_RC=$?
if [[ "${BC_SUFFIX_RC}" -ne 0 ]]; then
    fail "backup config with a suffix-shaped dataset: rc=${BC_SUFFIX_RC}: ${BC_SUFFIX_OUT}"
elif grep -q "MF_DRILL_REPLICA=tank/ai-backup PLACEHOLDER" <<<"${BC_SUFFIX_OUT}"; then
    fail "backup config flagged a chosen dataset ending in the placeholder text: ${BC_SUFFIX_OUT}"
elif ! grep -q "MF_DRILL_REPLICA=tank/ai-backup" <<<"${BC_SUFFIX_OUT}"; then
    fail "backup config did not report the suffix-shaped dataset: ${BC_SUFFIX_OUT}"
else
    pass "backup config does not flag a chosen dataset that ends in the placeholder text"
fi

BC_MISSING_RC=0
BC_MISSING_OUT="$("${BACKUP_CONFIG}" "${TEMP}/no-such-root" 2>&1)" || BC_MISSING_RC=$?
if [[ "${BC_MISSING_RC}" -eq 0 ]]; then
    fail "backup config passed a tree with no units: ${BC_MISSING_OUT}"
else
    pass "backup config fails on a tree with no backup units"
fi

if [[ "${FAILS}" -ne 0 ]]; then
    echo "FAIL: ${FAILS} restore-drill stub test(s) failed" >&2
    exit 1
fi
echo "=== restore drill stub tests passed ==="
