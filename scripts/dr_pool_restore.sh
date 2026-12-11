#!/usr/bin/env bash
# Pool-loss restore (docs/recovery.md procedure C): pulls tank/ai onto DEST from
# the replica (syncoid or local zfs send|recv), sets operations.md export
# properties, and logs timed pool-loss RTO. Does not create the pool or wipe
# node caches (prints cache-wipe commands for other hosts). Dry-run by default;
# pass --execute to run (matching install_nas_backup.sh).
set -euo pipefail

die() {
    echo "pool-restore FAIL: $1" >&2
    exit 1
}

print_usage() {
    cat <<'EOF'
Usage: ./scripts/dr_pool_restore.sh [--execute] [--force] --from HOST:DATASET [DEST]
       ./scripts/dr_pool_restore.sh [--execute] [--force] --local-from DATASET [DEST]

Replay the pool-loss copy onto DEST (default tank/ai). This is
docs/recovery.md procedure C. Without --execute, print the plan and
write nothing.

--from HOST:DATASET     syncoid --recursive pull from the replica host
--local-from DATASET    zfs send -R newest snapshot | zfs recv -Fs DEST
                        (skipped when DEST@that snapshot already exists)
--force                 allow DEST that is currently mounted (otherwise refuse)
--execute               run the recv, set export properties, hold monthlies

Does not create the pool. Does not wipe node caches: after a successful
recv, hold monthlies on DEST (holds do not travel with zfs send) and
print the cache-wipe commands that must run before any client remounts.
Environment: MF_RESTORE_FROM, MF_RESTORE_LOCAL_FROM,
MF_RESTORE_MOUNTPOINT (default /export/ai), MF_RESTORE_SHARENFS
(default operations.md flags), MF_RESTORE_LOG (default
/var/log/modelfs-pool-restore.log).
EOF
}

EXECUTE=0
FORCE=0
FROM=""
LOCAL_FROM=""
DEST=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h | --help)
            print_usage
            exit 0
            ;;
        --execute)
            EXECUTE=1
            shift
            ;;
        --force)
            FORCE=1
            shift
            ;;
        --from)
            if [[ $# -lt 2 ]]; then
                print_usage >&2
                exit 2
            fi
            FROM="$2"
            shift 2
            ;;
        --local-from)
            if [[ $# -lt 2 ]]; then
                print_usage >&2
                exit 2
            fi
            LOCAL_FROM="$2"
            shift 2
            ;;
        --)
            shift
            break
            ;;
        -*)
            print_usage >&2
            exit 2
            ;;
        *)
            if [[ -n "${DEST}" ]]; then
                print_usage >&2
                exit 2
            fi
            DEST="$1"
            shift
            ;;
    esac
done
if [[ $# -gt 0 ]]; then
    print_usage >&2
    exit 2
fi

FROM="${FROM:-${MF_RESTORE_FROM:-}}"
LOCAL_FROM="${LOCAL_FROM:-${MF_RESTORE_LOCAL_FROM:-}}"
DEST="${DEST:-tank/ai}"
MOUNTPOINT="${MF_RESTORE_MOUNTPOINT:-/export/ai}"
SHARENFS="${MF_RESTORE_SHARENFS:-rw=192.168.0.77:192.168.0.211:192.168.0.212,sync,root_squash,no_subtree_check}"
LOG_FILE="${MF_RESTORE_LOG:-/var/log/modelfs-pool-restore.log}"

if [[ -n "${FROM}" && -n "${LOCAL_FROM}" ]]; then
    die "pass only one of --from or --local-from"
fi
if [[ -z "${FROM}" && -z "${LOCAL_FROM}" ]]; then
    die "replica source required: --from HOST:DATASET or --local-from DATASET (docs/recovery.md procedure C)"
fi

PARENT="${DEST%/*}"
if [[ "${PARENT}" == "${DEST}" || -z "${PARENT}" ]]; then
    die "destination must be nested (pool/data), got ${DEST}"
fi
# Reject leading '-' on DEST/FROM/LOCAL_FROM (CLI rejects flags, but MF_RESTORE_*
# env vars bypass it) so root zfs recv / syncoid --force-delete never parse them as options.
for v in "${DEST}" "${FROM}" "${LOCAL_FROM}"; do
    case "${v}" in
        -*) die "dataset arguments must not start with '-', got ${v}" ;;
        *) ;;
    esac
done

case "${MOUNTPOINT}" in
    none | legacy | '-' | '')
        die "MF_RESTORE_MOUNTPOINT '${MOUNTPOINT}' is not a usable path"
        ;;
    *)
        ;;
esac

if [[ -n "${LOCAL_FROM}" && ( "${LOCAL_FROM}" == "${DEST}/"* || "${DEST}" == "${LOCAL_FROM}/"* ) ]]; then
    die "local replica ${LOCAL_FROM} overlaps destination ${DEST}; restore into a separate dataset tree"
fi

command -v zfs >/dev/null 2>&1 || die "zfs not found; this restore runs on the replacement NAS"

# Procedure C targets a fresh pool; refuse mounted DEST without --force to avoid replacing live export.
if zfs list -H -o name "${DEST}" >/dev/null 2>&1; then
    DEST_MOUNTED="$(zfs get -H -o value mounted "${DEST}")" \
        || die "cannot read mounted property of ${DEST}"
    if [[ "${DEST_MOUNTED}" == "yes" && "${FORCE}" -eq 0 ]]; then
        die "destination ${DEST} is mounted; refusing to replace a live dataset (pass --force if this box is the replacement NAS)"
    fi
fi

# Require GNU find -quit for post-restore payload verification (matching check_offsite.sh).
if ! find / -maxdepth 0 -quit >/dev/null 2>&1; then
    die "GNU find is required for the post-restore payload check (need find -quit)"
fi

SOURCE_LABEL=""
SEND_SNAP=""
if [[ -n "${LOCAL_FROM}" ]]; then
    if [[ "${LOCAL_FROM}" == "${DEST}" ]]; then
        die "--local-from ${LOCAL_FROM} is DEST; that cannot rebuild a dead pool"
    fi
    zfs list -H -o name "${LOCAL_FROM}" >/dev/null 2>&1 \
        || die "local replica ${LOCAL_FROM} does not exist on this host"
    SNAP_LINE="$(zfs list -H -p -t snapshot -o name,creation -s creation "${LOCAL_FROM}" | tail -n 1)"
    SEND_SNAP="${SNAP_LINE%%$'\t'*}"
    if [[ -z "${SEND_SNAP}" ]]; then
        die "local replica ${LOCAL_FROM} has no snapshots: nothing to recv (docs/recovery.md section 3)"
    fi
    SOURCE_LABEL="local:${SEND_SNAP}"
else
    SOURCE_LABEL="syncoid:${FROM}"
fi

print_plan() {
    echo "pool-restore plan:"
    echo "  dest        ${DEST}"
    echo "  source      ${SOURCE_LABEL}"
    echo "  mountpoint  ${MOUNTPOINT}"
    echo "  sharenfs    ${SHARENFS}"
    if [[ -n "${LOCAL_FROM}" ]]; then
        echo "  recv        zfs send -R ${SEND_SNAP} | zfs recv -Fs ${DEST}"
    else
        echo "  recv        syncoid --recursive --no-privilege-elevation --force-delete --sshoption=BatchMode=yes --sshoption=StrictHostKeyChecking=yes --sshoption=ConnectTimeout=30 ${FROM} ${DEST}"
    fi
    echo "  then        zfs set mountpoint=${MOUNTPOINT} compression=lz4 recordsize=1M atime=off xattr=sa relatime=off sync=standard sharenfs=${SHARENFS} ${DEST}"
    echo "  then        hold monthlies on ${DEST}"
    echo "  log         ${LOG_FILE}"
    echo "without --execute this script writes nothing"
}

if [[ "${EXECUTE}" -eq 0 ]]; then
    print_plan
    exit 0
fi

: >>"${LOG_FILE}" || die "cannot write the restore log ${LOG_FILE}"

print_cache_wipe() {
    echo "next, BEFORE any client remounts (docs/recovery.md procedure C step 3):"
    echo "  rm -rf /var/cache/modelfs/*        # on every spark"
    echo "  rm -rf /var/cache/fscache/*        # on the desktop"
    echo "then remount clients (fstab from operations.md) and: modelfs status"
}

# Use CLOCK_BOOTTIME (/proc/uptime, not date +%s) so NTP steps cannot skew RTO
# while suspend time still counts per recovery.md.
T0="$(awk '{print $1}' /proc/uptime)"
if [[ -n "${LOCAL_FROM}" ]]; then
    # Skip `zfs recv -F` on rerun only when DEST@<snap> is the same snapshot
    # (otherwise -F rolls DEST back and wipes post-restore snapshots/holds).
    # Name match alone is not proof: a same-named snapshot from a different
    # replica stream would log `ok` over different data. On any guid read
    # failure or mismatch, fall through to recv -F, which is always safe.
    snap_short="${SEND_SNAP#*@}"
    dest_snap="${DEST}@${snap_short}"
    if [[ -z "${snap_short}" || "${snap_short}" == "${SEND_SNAP}" ]]; then
        die "local replica snapshot ${SEND_SNAP} has no short name"
    fi
    if zfs list -H -o name "${dest_snap}" >/dev/null 2>&1; then
        SRC_GUID="$(zfs get -H -o value guid "${SEND_SNAP}" 2>/dev/null || true)"
        DST_GUID="$(zfs get -H -o value guid "${dest_snap}" 2>/dev/null || true)"
        if [[ -n "${SRC_GUID}" && "${SRC_GUID}" == "${DST_GUID}" ]]; then
            echo "pool-restore: ${dest_snap} already present (guid match); skipping zfs recv -F"
        else
            echo "pool-restore: ${dest_snap} present but guid differs or unreadable; re-receiving with zfs recv -F"
            zfs send -R "${SEND_SNAP}" | zfs recv -Fs "${DEST}" \
                || die "zfs send/recv from ${SEND_SNAP} to ${DEST} failed"
        fi
    else
        zfs send -R "${SEND_SNAP}" | zfs recv -Fs "${DEST}" \
            || die "zfs send/recv from ${SEND_SNAP} to ${DEST} failed"
    fi
else
    command -v syncoid >/dev/null 2>&1 \
        || die "syncoid not found; install sanoid (docs/recovery.md section 3) or use --local-from"
    syncoid --recursive --no-privilege-elevation --force-delete \
        --sshoption=BatchMode=yes --sshoption=StrictHostKeyChecking=yes --sshoption=ConnectTimeout=30 \
        "${FROM}" "${DEST}" \
        || die "syncoid pull from ${FROM} to ${DEST} failed"
fi
T1="$(awk '{print $1}' /proc/uptime)"
ELAPSED="$(awk -v a="${T0}" -v b="${T1}" 'BEGIN { printf "%.1f", (b - a < 0) ? 0 : b - a }')"

# Apply operations.md NFS/pool properties after pull (overriding replica
# settings): sync=standard keeps acknowledged NFS writes durable even if the
# replica dataset carried sync=disabled/always.
zfs set "mountpoint=${MOUNTPOINT}" compression=lz4 recordsize=1M \
    atime=off xattr=sa relatime=off sync=standard \
    "sharenfs=${SHARENFS}" "${DEST}" \
    || die "zfs set of export properties on ${DEST} failed"

GOT_MP="$(zfs get -H -o value mountpoint "${DEST}")" \
    || die "cannot read mountpoint of ${DEST} after zfs set"
if [[ "${GOT_MP}" != "${MOUNTPOINT}" ]]; then
    die "destination ${DEST} mountpoint is ${GOT_MP}, expected ${MOUNTPOINT}"
fi

# Verify DEST is mounted (via `mounted`, not `mountpoint` which persists when
# unmounted) and non-empty before logging the recovery.md RTO record (matching
# check_offsite.sh).
GOT_MOUNTED="$(zfs get -H -o value mounted "${DEST}")" \
    || die "cannot read mount state of ${DEST} after zfs set"
if [[ "${GOT_MOUNTED}" != "yes" ]]; then
    die "restore left ${DEST} not mounted at ${MOUNTPOINT}: the recv landed but nothing can read it; mount or import it, then re-run"
fi
if [[ ! -d "${MOUNTPOINT}" ]]; then
    die "restore mountpoint ${MOUNTPOINT} for ${DEST} is not a directory; the recv landed but the export is not there"
fi
# Prune .cluster (10 s leases) and .zfs (snapdir) so a lease-only restore fails.
FIRST_FILE="$(find "${MOUNTPOINT}" \( -name .cluster -o -name .zfs \) -prune -o -type f -print -quit)" \
    || die "find failed under ${MOUNTPOINT} after the restore"
if [[ -z "${FIRST_FILE}" ]]; then
    die "restore of ${DEST} holds no files outside .cluster and .zfs at ${MOUNTPOINT}: the source was empty, so this restored nothing (docs/recovery.md sections 3 and 4D)"
fi

# Re-apply monthly holds on DEST (holds do not travel with zfs send/syncoid).
HOLD_BIN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -x "${HOLD_BIN}/hold_monthlies.sh" ]]; then
    HOLD_CMD="${HOLD_BIN}/hold_monthlies.sh"
elif [[ -x "${HOLD_BIN}/modelfs-hold-monthlies" ]]; then
    HOLD_CMD="${HOLD_BIN}/modelfs-hold-monthlies"
else
    die "hold_monthlies helper not found next to this script (${HOLD_BIN}); re-run install_nas_backup.sh"
fi
"${HOLD_CMD}" "${DEST}" \
    || die "recv succeeded but holding monthlies on ${DEST} failed (docs/recovery.md section 3)"

STAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
LOG_LINE="${STAMP} ${DEST} ok recv_s=${ELAPSED} source=${SOURCE_LABEL}"
# Deduplicate reruns by matching both DEST " ok " and trailing source= on the
# same line (stamp/recv_s vary per run; separate checks would suppress later
# restores from a different snapshot).
if awk -v dest="${DEST}" -v src="${SOURCE_LABEL}" '
    index($0, dest " ok ") {
        suffix = "source=" src
        if (length($0) >= length(suffix) && substr($0, length($0) - length(suffix) + 1) == suffix)
            found = 1
    }
    END { exit !found }
' "${LOG_FILE}"; then
    echo "pool-restore OK: ${DEST} from ${SOURCE_LABEL} in ${ELAPSED}s (already recorded in ${LOG_FILE})"
else
    echo "${LOG_LINE}" >>"${LOG_FILE}"
    echo "pool-restore OK: ${DEST} from ${SOURCE_LABEL} in ${ELAPSED}s (recorded in ${LOG_FILE})"
fi
print_cache_wipe
