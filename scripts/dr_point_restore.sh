#!/usr/bin/env bash
# Point-in-time copy-back (docs/recovery.md procedure B): clones a known-good
# snapshot onto a throwaway dataset, copies named paths back over the live
# export, and verifies them byte-for-byte. Operator must name the snapshot
# explicitly (newest snapshot preserves post-incident corruption/deletion).
# Dry-run by default; pass --execute to run (matching install_nas_backup.sh/dr_pool_restore.sh).
set -euo pipefail

die() {
    echo "point-restore FAIL: $1" >&2
    exit 1
}

print_usage() {
    cat <<'EOF'
Usage: ./scripts/dr_point_restore.sh [OPTIONS] SNAPSHOT --copy RELPATH...

Restore RELPATHs from a known-good SNAPSHOT of DATASET over the live
export. This is docs/recovery.md procedure B. Without --execute, print
the plan and write nothing.

SNAPSHOT              full snapshot name, DATASET@snap (no newest-pick)
--copy RELPATH        path under the dataset root to restore; repeatable
--dataset DATASET     dataset holding SNAPSHOT (default tank/ai)
--live PATH           live export mountpoint (default /export/ai)
--clone DATASET       throwaway clone dataset (default tank/recover)
--clone-mp PATH       clone mountpoint (default /export/modelfs-recover)
--execute             run the copy-back

Fence the clients first: the script stops no daemon, unmounts nothing,
and cannot tell whether a reader is still attached to /export/ai.
The clone is left mounted on success; destroy it by hand, and run
procedure C step 3 (node cache wipe) before reopening clients.
EOF
}

EXECUTE=0
DATASET="${MF_POINT_DATASET:-tank/ai}"
LIVE="${MF_POINT_LIVE:-/export/ai}"
CLONE="${MF_POINT_CLONE:-tank/recover}"
CLONE_MP="${MF_POINT_CLONE_MP:-/export/modelfs-recover}"
SNAPSHOT=""
COPY_PATHS=()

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
        --copy)
            [[ $# -ge 2 ]] || die "--copy needs a path argument"
            COPY_PATHS+=("$2")
            shift 2
            ;;
        --dataset | --live | --clone | --clone-mp)
            [[ $# -ge 2 ]] || die "$1 needs a value argument"
            case "$1" in
                --dataset) DATASET="$2" ;;
                --live) LIVE="$2" ;;
                --clone) CLONE="$2" ;;
                --clone-mp) CLONE_MP="$2" ;;
                *)
                    die "unknown option $1"
                    ;;
            esac
            shift 2
            ;;
        -*)
            print_usage >&2
            exit 2
            ;;
        *)
            [[ -z "${SNAPSHOT}" ]] || die "more than one snapshot given: ${SNAPSHOT} and $1"
            SNAPSHOT="$1"
            shift
            ;;
    esac
done

command -v zfs >/dev/null 2>&1 || die "zfs not found; this runs on the NAS"

[[ -n "${SNAPSHOT}" ]] || die "a snapshot name is required: procedure B restores from a snapshot you inspected, not the newest one (docs/recovery.md procedure B)"
[[ "${SNAPSHOT}" == "${DATASET}@"* ]] || die "snapshot ${SNAPSHOT} is not of ${DATASET} (expected ${DATASET}@...)"
[[ "${SNAPSHOT}" != *"@"*"/"*"@"* ]] || die "snapshot ${SNAPSHOT} looks like a child dataset; clone that child directly, a parent clone does not contain it"
[[ "${SNAPSHOT}" != *"#"* ]] || die "snapshot ${SNAPSHOT} is a clone-holder name, not a snapshot"
[[ ${#COPY_PATHS[@]} -gt 0 ]] || die "no --copy path given: there is nothing to restore, and a blanket overwrite of the dataset is not this procedure"

for rel in "${COPY_PATHS[@]}"; do
    [[ -n "${rel}" ]] || die "--copy path is empty"
    [[ "${rel}" != /* ]] || die "--copy path ${rel} is absolute; give it relative to the dataset root"
    case "${rel}" in
        .. | ../* | */../* | */..)
            die "--copy path ${rel} escapes the dataset root"
            ;;
        *)
            ;;
    esac
    [[ "${rel}" != *$'\n'* ]] || die "--copy path contains a newline"
done

zfs list -H -t snapshot -o name "${SNAPSHOT}" >/dev/null 2>&1 \
    || die "snapshot ${SNAPSHOT} does not exist (docs/recovery.md procedure B lists the candidates first)"

# Refuse pre-existing clone dataset or mountpoint so a leftover from an earlier
# attempt is never silently reused.
if zfs list -H -o name "${CLONE}" >/dev/null 2>&1; then
    die "clone dataset ${CLONE} already exists: inspect it and destroy it explicitly, do not reuse it (docs/recovery.md procedure B)"
fi
if [[ -e "${CLONE_MP}" ]]; then
    die "clone mountpoint ${CLONE_MP} already exists: a restore path that predates this run is not this run's clone"
fi
[[ -d "${LIVE}" ]] || die "live export ${LIVE} is not a directory: is the origin mounted?"

# Refuse overlapping CLONE_MP and LIVE so restore cannot compare/shadow production.
case "${CLONE_MP}" in
    "${LIVE}" | "${LIVE}/"*)
        die "clone mountpoint ${CLONE_MP} is the live export ${LIVE}: restore would compare the live tree against itself"
        ;;
    *)
        ;;
esac
case "${LIVE}" in
    "${CLONE_MP}" | "${CLONE_MP}/"*)
        die "live export ${LIVE} is inside the clone mountpoint ${CLONE_MP}: the live tree would be shadowed by the clone"
        ;;
    *)
        ;;
esac

PRESERVE="${DATASET}@pre-restore-$(date -u +%Y%m%dT%H%M%SZ)-$$"

echo "point-restore plan (docs/recovery.md procedure B)"
echo "  restore from : ${SNAPSHOT}"
echo "  live export  : ${LIVE}"
echo "  clone        : ${CLONE} at ${CLONE_MP} (readonly, unshared)"
echo "  preserve     : zfs snapshot -r ${PRESERVE}"
for rel in "${COPY_PATHS[@]}"; do
    echo "  copy back    : ${rel}"
done
if [[ "${EXECUTE}" -ne 1 ]]; then
    echo "  dry run; pass --execute to run it"
    exit 0
fi

# Serialize restores via flock on fd 9 (held to exit; inert lock file remains)
# so overlapping runs fail cleanly instead of racing fixed clone names.
command -v flock >/dev/null 2>&1 || die "flock not found; this restore runs on the NAS (util-linux)"
LOCK_DIR="$(dirname -- "${CLONE_MP}")"
mkdir -p "${LOCK_DIR}" || die "cannot create lock directory ${LOCK_DIR}"
exec 9>"${LOCK_DIR}/.modelfs-point-restore.lock"
flock -n 9 || die "another point restore is already running (lock ${LOCK_DIR}/.modelfs-point-restore.lock); wait for it or inspect it before retrying"

echo "point-restore: clients must already be fenced (recovery.md procedure B, first paragraph)"
zfs snapshot -r "${PRESERVE}" || die "could not preserve the current state at ${PRESERVE}; copy-back is refused without a pre-restore snapshot"
echo "point-restore: preserved the pre-restore state at ${PRESERVE}"

zfs clone -o mountpoint="${CLONE_MP}" -o readonly=on -o sharenfs=off -o sharesmb=off \
    "${SNAPSHOT}" "${CLONE}" \
    || die "clone of ${SNAPSHOT} onto ${CLONE} failed; ${PRESERVE} still holds the pre-restore state"
[[ -d "${CLONE_MP}" ]] || die "clone ${CLONE} did not appear at ${CLONE_MP}"
if [[ "${CLONE_MP}" == "${LIVE}" || "${LIVE}" == "${CLONE_MP}"/* ]]; then
    die "clone ${CLONE} mounted at ${CLONE_MP}, which shadows the live export ${LIVE}"
fi

# Validate all copy paths before copying, rejecting symlinks at the file or any
# ancestor directory in both CLONE_MP and LIVE (`-f`/`-d` follow links; a link
# in CLONE_MP or LIVE would escape into/out of LIVE, and FUSE serves regular
# files only per operations.md). Check ancestor dirs first so links cannot
# bypass the `..` check above.
refuse_link_dirs() {
    local root="$1" where="$2" rel="$3"
    local rel_dir="${rel%/*}"
    [[ "${rel_dir}" != "${rel}" ]] || return 0
    local probe="${root}" rest="" comp=""
    rest="${rel_dir}"
    while [[ -n "${rest}" ]]; do
        comp="${rest%%/*}"
        if [[ "${rest}" == "${comp}" ]]; then
            rest=""
        else
            rest="${rest#*/}"
        fi
        probe="${probe}/${comp}"
        if [[ -L "${probe}" ]]; then
            die "${rel}: directory component ${probe#"${root}"/} is a symlink in ${where}; refusing to copy through it"
        fi
    done
}
for rel in "${COPY_PATHS[@]}"; do
    refuse_link_dirs "${CLONE_MP}" "${SNAPSHOT}" "${rel}"
    refuse_link_dirs "${LIVE}" "the live export" "${rel}"
done
for rel in "${COPY_PATHS[@]}"; do
    src="${CLONE_MP}/${rel}"
    dst="${LIVE}/${rel}"
    if [[ -L "${src}" ]]; then
        die "${rel} is a symlink in ${SNAPSHOT}: refusing to follow it out of the clone; restore the regular file it names explicitly"
    fi
    [[ -f "${src}" ]] || die "${rel} is not a file in ${SNAPSHOT}: nothing to restore for that path"
    if [[ -L "${dst}" ]]; then
        die "${rel} is a symlink in the live export: refusing to overwrite its target; remove the link and restore the file explicitly"
    fi
    [[ -d "${dst%/*}" ]] || die "destination directory $(dirname -- "${dst}") does not exist under ${LIVE}"
done

for rel in "${COPY_PATHS[@]}"; do
    src="${CLONE_MP}/${rel}"
    dst="${LIVE}/${rel}"
    cp -a "${src}" "${dst}" || die "copy of ${rel} back to the live export failed"
    sync -f "${dst}" || die "could not flush ${rel} to stable storage; the async export window (recovery.md section 2) applies"
    cmp "${src}" "${dst}" || die "restored ${rel} does not match ${SNAPSHOT}"
    echo "point-restore: restored ${rel} (verified against ${SNAPSHOT})"
done

echo "point-restore OK: ${#COPY_PATHS[@]} path(s) restored from ${SNAPSHOT}"
echo "  inspect the clone, then: zfs unmount ${CLONE_MP} && zfs destroy -r ${CLONE}"
echo "  and before reopening clients, run recovery.md procedure C step 3 (node cache wipe)"
echo "  the pre-restore snapshot is ${PRESERVE}"
