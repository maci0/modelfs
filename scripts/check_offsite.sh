#!/usr/bin/env bash
# Freshness check for the site-loss copy of tank/ai. Local snaps and the replica
# alarm via modelfs-snap-age.timer / MF_DRILL_REPLICA, but rotated disks and
# hosted offsite boxes do not. Run on offsite disk import or from
# modelfs-offsite-age.timer on always-online offsite hosts.
set -euo pipefail

die() {
    echo "offsite FAIL: $1" >&2
    exit 1
}

print_usage() {
    cat <<'EOF'
Usage: ./scripts/check_offsite.sh [DATASET]

Fail if the site-loss copy DATASET (or any child dataset) is missing,
has no snapshots, is older than MF_OFFSITE_MAX_AGE seconds (default
691200 = 8 days, weekly rotation plus slack), is not mounted, holds
no files outside the .cluster lease dir and the .zfs snapdir, or any
*_monthly snapshot is not held under modelfs-dr (the offsite pull
must end with modelfs-hold-monthlies, as syncoid-models.service does
on the replica, or the receiving root deletes the copy with one
`zfs destroy -r`). DATASET
comes from the operand or MF_OFFSITE_DATASET; there is no live-NAS
default, because checking tank/ai on the NAS would bless production
snapshots as the offsite copy. Exit 0 means the copy is a usable
site-loss restore point.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    print_usage
    exit 0
fi
if [[ $# -gt 1 || ( $# -eq 1 && "$1" == -* ) ]]; then
    print_usage >&2
    exit 2
fi

DATASET="${1:-${MF_OFFSITE_DATASET:-}}"
if [[ -z "${DATASET}" ]]; then
    die "dataset required: pass DATASET or set MF_OFFSITE_DATASET (the offsite copy, not the live tank/ai on the NAS)"
fi

command -v zfs >/dev/null 2>&1 || die "zfs not found; this runs against an imported offsite copy"

MAX_AGE="${MF_OFFSITE_MAX_AGE:-691200}"
case "${MAX_AGE}" in
    '' | *[!0-9]*)
        die "MF_OFFSITE_MAX_AGE must be a whole number of seconds, got '${MAX_AGE}'"
        ;;
    *)
        ;;
esac
# 10# avoids bash octal parsing on leading zeros (08 errors, 010 == 8); 10 digits
# (~317 years) fits signed 64-bit $(( )).
if [[ "${#MAX_AGE}" -gt 10 ]]; then
    die "MF_OFFSITE_MAX_AGE must be a whole number of seconds, got '${MAX_AGE}'"
fi
MAX_AGE=$((10#${MAX_AGE}))

zfs list -H -o name "${DATASET}" >/dev/null 2>&1 \
    || die "offsite dataset ${DATASET} does not exist (site-loss copy missing or not imported; docs/recovery.md section 3)"

SNAP_LINE="$(zfs list -H -p -t snapshot -o name,creation -s creation "${DATASET}" | tail -n 1)" \
    || die "cannot list snapshots of ${DATASET} (docs/recovery.md section 3)"
SNAP="${SNAP_LINE%%$'\t'*}"
if [[ -z "${SNAP}" ]]; then
    die "offsite ${DATASET} has no snapshots: the rotation or hosted pull never landed a restore point (docs/recovery.md section 3)"
fi
SNAP_CTIME="${SNAP_LINE##*$'\t'}"
case "${SNAP_CTIME}" in
    '' | *[!0-9]*)
        die "offsite newest snapshot creation is not an epoch second: ${SNAP_LINE}"
        ;;
    *)
        ;;
esac
NOW="$(date -u +%s)"
SNAP_AGE=$((NOW - SNAP_CTIME))
if [[ "${SNAP_AGE}" -lt 0 ]]; then
    die "offsite newest snapshot ${SNAP} has creation ${SNAP_CTIME} in the future of now ${NOW}: host clock and ZFS disagree"
fi
if [[ "${SNAP_AGE}" -gt "${MAX_AGE}" ]]; then
    die "offsite newest snapshot ${SNAP} is ${SNAP_AGE}s old, past the ${MAX_AGE}s limit: the site-loss copy stopped keeping restore points inside the claimed RPO (docs/recovery.md sections 3 and 5)"
fi

# Child datasets (e.g. tank/ai/gguf via recursive syncoid) have independent
# snapshots; verify each has a fresh snapshot inside MAX_AGE.
CHILD_LIST="$(zfs list -H -o name -r -t filesystem "${DATASET}")" \
    || die "cannot list datasets under offsite ${DATASET}"
while IFS= read -r child; do
    [[ -n "${child}" ]] || continue
    [[ "${child}" == "${DATASET}" ]] && continue
    CHILD_LINE="$(zfs list -H -p -t snapshot -o name,creation -s creation "${child}" | tail -n 1)" \
        || die "cannot list snapshots of offsite child ${child} (docs/recovery.md section 3)"
    CHILD_SNAP="${CHILD_LINE%%$'\t'*}"
    if [[ -z "${CHILD_SNAP}" ]]; then
        die "offsite child dataset ${child} has no snapshots: the rotation or hosted pull never landed a restore point for it (docs/recovery.md section 3)"
    fi
    CHILD_CTIME="${CHILD_LINE##*$'\t'}"
    case "${CHILD_CTIME}" in
        '' | *[!0-9]*)
            die "offsite child ${child} newest snapshot creation is not an epoch second: ${CHILD_LINE}"
            ;;
        *)
            ;;
    esac
    NOW="$(date -u +%s)"
    CHILD_AGE=$((NOW - CHILD_CTIME))
    if [[ "${CHILD_AGE}" -lt 0 ]]; then
        die "offsite child snapshot ${CHILD_SNAP} has creation ${CHILD_CTIME} in the future of now ${NOW}: host clock and ZFS disagree"
    fi
    if [[ "${CHILD_AGE}" -gt "${MAX_AGE}" ]]; then
        die "offsite child snapshot ${CHILD_SNAP} is ${CHILD_AGE}s old, past the ${MAX_AGE}s limit: the site-loss copy stopped keeping restore points for ${child} inside the claimed RPO (docs/recovery.md sections 3 and 5)"
    fi
    echo "offsite: child ${child} newest ${CHILD_SNAP} (age ${CHILD_AGE}s)"
done <<<"${CHILD_LIST}"

# Freshness alone is insufficient: partial/empty receives still leave a fresh
# snapshot. Probe the mounted copy (matching scripts/dr_restore_drill.sh) so
# empty or unmounted datasets fail closed.
if ! find / -maxdepth 0 -quit >/dev/null 2>&1; then
    # shellcheck disable=SC2185 # GNU find --version takes no path; error-path after -quit failed
    find_ver="$(find --version 2>/dev/null | head -1 || echo non-GNU find)"
    die "GNU find is required (need find -quit); this host has ${find_ver}"
fi
verify_payload() {
    local ds="$1"
    local mp mounted
    # Check `mounted`, not just `mountpoint` (which stays set when unmounted and
    # would scan the host dir instead), matching scripts/dr_pool_restore.sh.
    mounted="$(zfs get -H -o value mounted "${ds}")" \
        || die "cannot read the mount state of offsite ${ds} (docs/recovery.md section 3)"
    if [[ "${mounted}" != "yes" ]]; then
        die "offsite ${ds} is not mounted: a site-loss copy nobody can read is not a restore point"
    fi
    mp="$(zfs list -H -o mountpoint "${ds}")" \
        || die "cannot read the mountpoint of offsite ${ds} (docs/recovery.md section 3)"
    if [[ -z "${mp}" || "${mp}" == "-" ]]; then
        die "offsite ${ds} is not mounted: a site-loss copy nobody can read is not a restore point"
    fi
    if [[ ! -d "${mp}" ]]; then
        die "offsite mountpoint ${mp} for ${ds} is not a directory (import the pool before checking)"
    fi
    # Prune .cluster (leases republish every 10 s) and .zfs (snapdir) so a
    # lease-only copy cannot pass as a site-loss restore point.
    local first
    first="$(find "${mp}" \( -name .cluster -o -name .zfs \) -prune -o -type f -print -quit)" \
        || die "find failed under ${mp}"
    if [[ -z "${first}" ]]; then
        die "offsite ${ds} holds no files outside .cluster and .zfs at ${mp}: the copy is empty, so restoring it recovers nothing (docs/recovery.md sections 3 and 4D)"
    fi
}
verify_payload "${DATASET}"
while IFS= read -r child; do
    [[ -n "${child}" ]] || continue
    verify_payload "${child}"
done <<<"${CHILD_LIST}"

# Deletion-resistance, matching the replica (syncoid-models.service
# ExecStartPost): every *_monthly snapshot must carry hold tag
# modelfs-dr, or the same root that received the copy destroys it with
# one recursive destroy. Only require a hold when monthlies exist —
# a young copy with none is held by nothing yet, like hold_monthlies.sh.
ALL_OFFSITE_DS="${DATASET}
${CHILD_LIST}"
while IFS= read -r mp_ds; do
    [[ -n "${mp_ds}" ]] || continue
    SNAP_LIST="$(zfs list -H -t snapshot -o name "${mp_ds}")" \
        || die "cannot list snapshots of offsite ${mp_ds} (docs/recovery.md section 3)"
    while IFS= read -r msnap; do
        [[ -n "${msnap}" ]] || continue
        case "${msnap}" in
            *_monthly)
                HELD_OUT="$(zfs holds -H "${msnap}" 2>/dev/null)" \
                    || die "cannot read holds of offsite snapshot ${msnap} (docs/recovery.md section 3)"
                if ! awk -F '\t' -v tag="modelfs-dr" '$2 == tag { found=1 } END { exit !found }' <<<"${HELD_OUT}"; then
                    die "offsite monthly ${msnap} is not held under modelfs-dr: the receiving root can zfs destroy -r the site-loss copy in one command; finish the pull with modelfs-hold-monthlies as syncoid-models.service does on the replica (docs/recovery.md section 3)"
                fi
                ;;
            *)
                ;;
        esac
    done <<<"${SNAP_LIST}"
done <<<"${ALL_OFFSITE_DS}"

echo "offsite OK: ${SNAP} age ${SNAP_AGE}s"
