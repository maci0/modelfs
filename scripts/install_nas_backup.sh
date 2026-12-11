#!/usr/bin/env bash
# Install NAS snapshot/replica/drill/offsite units from scripts/nas/ plus restore
# and offsite wrappers. Dry-run by default; --install copies into MF_NAS_DEST
# (default /, or .scratch for tests/preview). Never starts timers; operator runs
# printed systemctl commands.
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

print_usage() {
    cat <<'EOF'
Usage: ./scripts/install_nas_backup.sh [--install]

Copy sanoid.conf, OnFailure drop-ins, the replica pull timer, the
hourly snapshot-age alarm, the restore-drill timers, the pool-loss and
point-in-time restore wrappers, and the offsite-age alarm from
scripts/nas/ into MF_NAS_DEST (default /), plus the wrappers, including
modelfs-backup-config, which prints the drop-in values the installed
units run with. Without --install, print the plan and exit
0. An existing sanoid.conf is preserved; edit its dataset and retention
settings on the host. Units and wrappers are refreshed on each install.
Installed files belong to the installing user (root:root under sudo),
with mode 0755 for wrappers and 0644 for units, policy, and documentation.
Directories this installer creates carry 0755 under whatever umask the
invoking shell runs with. Does not enable or start any unit; run the
printed systemctl lines on the NAS and replica host.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    print_usage
    exit 0
fi

INSTALL=0
if [[ $# -eq 1 && "$1" == "--install" ]]; then
    INSTALL=1
elif [[ $# -gt 0 ]]; then
    print_usage >&2
    exit 2
fi

NAS_DIR="${SCRIPTS_DIR}/nas"
DEST="${MF_NAS_DEST:-/}"
# Strip trailing slash on non-"/" prefix so path joins stay single-slashed.
if [[ "${DEST}" != "/" ]]; then
    DEST="${DEST%/}"
fi

copy_one() (
    local src="$1"
    local rel="$2"
    local dest_path
    if [[ "${DEST}" == "/" ]]; then
        dest_path="/${rel}"
    else
        dest_path="${DEST}/${rel}"
    fi
    if [[ "${INSTALL}" -eq 0 ]]; then
        echo "would copy ${src} -> ${dest_path}"
        return 0
    fi
    if [[ "${rel}" == "etc/sanoid/sanoid.conf" && -f "${dest_path}" ]]; then
        echo "kept ${dest_path}"
        return 0
    fi
    # Use `install -d -m 0755` (not `mkdir -p`): `sudo` inherits caller umask and
    # `mkdir -p -m` only modes the leaf, risking 0700 parent dirs under 0027/0077
    # umasks. `install -d` modes every created component.
    install -d -m 0755 -- "$(dirname "${dest_path}")"
    local temporary
    temporary="$(mktemp "${dest_path}.tmp.XXXXXX")"
    trap 'rm -f -- "${temporary}"' EXIT
    trap 'exit 1' HUP INT TERM
    local mode=0644 group=0
    if [[ "${rel}" == usr/local/sbin/* ]]; then
        mode=0755
    fi
    if [[ "${EUID}" -ne 0 ]]; then
        group="$(id -g)"
    fi
    install --owner="${EUID}" --group="${group}" --mode="${mode}" -- "${src}" "${temporary}"
    if [[ "${rel}" == "etc/sanoid/sanoid.conf" ]]; then
        mv -nT -- "${temporary}" "${dest_path}"
    else
        mv -fT -- "${temporary}" "${dest_path}"
    fi
    echo "copied ${dest_path}"
)

[[ -d "${NAS_DIR}" ]] || {
    echo "install FAIL: ${NAS_DIR} is missing" >&2
    exit 1
}

# Atomic install requires GNU coreutils (`mv -T`, `install --owner/--group`;
# absent in POSIX/BusyBox/BSD). Check `mv --version` rather than probing on disk
# (script is dry-run by default) so unsupported hosts fail cleanly up front.
mv_version="$(mv --version 2>/dev/null | head -1 || true)"
if [[ "${mv_version}" != "mv (GNU coreutils)"* ]]; then
    echo "install FAIL: GNU coreutils are required (need mv -T, install --owner/--group); this host has ${mv_version:-a mv without --version}" >&2
    exit 1
fi

copy_one "${NAS_DIR}/sanoid.conf" "etc/sanoid/sanoid.conf"
copy_one "${NAS_DIR}/notify-admin@.service" "etc/systemd/system/notify-admin@.service"
copy_one "${NAS_DIR}/drop-ins/sanoid.service.d/fail.conf" "etc/systemd/system/sanoid.service.d/fail.conf"
# Pin TZ=UTC: sanoid uses host TZ for snapshot names, so DST spring-forward
# would drop an hourly boundary from the 1 h RPO.
copy_one "${NAS_DIR}/drop-ins/sanoid.service.d/tz.conf" "etc/systemd/system/sanoid.service.d/tz.conf"
copy_one "${NAS_DIR}/drop-ins/sanoid-prune.service.d/fail.conf" "etc/systemd/system/sanoid-prune.service.d/fail.conf"
copy_one "${NAS_DIR}/syncoid-models.service" "etc/systemd/system/syncoid-models.service"
copy_one "${NAS_DIR}/syncoid-models.timer" "etc/systemd/system/syncoid-models.timer"
copy_one "${NAS_DIR}/modelfs-drill.service" "etc/systemd/system/modelfs-drill.service"
copy_one "${NAS_DIR}/modelfs-drill.timer" "etc/systemd/system/modelfs-drill.timer"
copy_one "${NAS_DIR}/modelfs-drill-log.service" "etc/systemd/system/modelfs-drill-log.service"
copy_one "${NAS_DIR}/modelfs-drill-log.timer" "etc/systemd/system/modelfs-drill-log.timer"
copy_one "${NAS_DIR}/modelfs-snap-age.service" "etc/systemd/system/modelfs-snap-age.service"
copy_one "${NAS_DIR}/modelfs-snap-age.timer" "etc/systemd/system/modelfs-snap-age.timer"
copy_one "${NAS_DIR}/modelfs-offsite-age.service" "etc/systemd/system/modelfs-offsite-age.service"
copy_one "${NAS_DIR}/modelfs-offsite-age.timer" "etc/systemd/system/modelfs-offsite-age.timer"
copy_one "${SCRIPTS_DIR}/dr_restore_drill.sh" "usr/local/sbin/modelfs-restore-drill"
copy_one "${SCRIPTS_DIR}/check_drill_log.sh" "usr/local/sbin/modelfs-check-drill-log"
copy_one "${SCRIPTS_DIR}/hold_monthlies.sh" "usr/local/sbin/modelfs-hold-monthlies"
copy_one "${SCRIPTS_DIR}/dr_pool_restore.sh" "usr/local/sbin/modelfs-pool-restore"
copy_one "${SCRIPTS_DIR}/dr_point_restore.sh" "usr/local/sbin/modelfs-point-restore"
copy_one "${SCRIPTS_DIR}/check_offsite.sh" "usr/local/sbin/modelfs-check-offsite"
copy_one "${SCRIPTS_DIR}/backup_config.sh" "usr/local/sbin/modelfs-backup-config"
copy_one "${ROOT_DIR}/docs/recovery.md" "usr/local/share/doc/modelfs/recovery.md"

echo
echo "Site-specific values (SSH target, replica dataset, offsite dataset) go in"
echo "a drop-in (systemctl edit, not --full) so a later --install cannot wipe"
echo "them. --full replaces the unit this script copies."
echo
echo "next, on the NAS (after dnf install sanoid):"
echo "  systemctl daemon-reload"
echo "  systemctl enable --now sanoid.timer sanoid-prune.timer"
echo "  systemctl enable --now modelfs-drill.timer modelfs-drill-log.timer modelfs-snap-age.timer"
echo "next, on the replica host:"
echo "  systemctl edit syncoid-models.service   # Environment=MF_SYNCOID_SRC=user@nas:tank/ai"
echo "  systemctl daemon-reload"
echo "  systemctl enable --now syncoid-models.timer"
echo "  # required: name the replica so a stale pull alarms instead of passing unchecked"
echo "  systemctl edit modelfs-drill.service    # Environment=MF_DRILL_REPLICA=tank/ai"
echo "  systemctl edit modelfs-snap-age.service # same Environment="
echo "  systemctl enable --now modelfs-drill.timer modelfs-snap-age.timer"
echo "optional, on a hosted always-on offsite box (not a rotated disk):"
echo "  systemctl edit modelfs-offsite-age.service   # Environment=MF_OFFSITE_DATASET=..."
echo "  systemctl enable --now modelfs-offsite-age.timer"
echo "on a rotated disk, when attached: modelfs-check-offsite DATASET"
echo "capture the drop-in values these units run with (they exist nowhere else)."
echo "Its own file: the drill log's last line is what modelfs-check-drill-log ages,"
echo "and this output does not end in a drill record."
echo "  modelfs-backup-config | tee -a /var/log/modelfs-backup-config.log"
echo "pool-loss restore is modelfs-pool-restore (dry-run by default; docs/recovery.md procedure C)"
echo "point-in-time copy-back is modelfs-point-restore (dry-run by default; docs/recovery.md procedure B)"
echo "docs/recovery.md section 3 is the runbook; this script does not start units."
