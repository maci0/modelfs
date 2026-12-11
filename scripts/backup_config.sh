#!/usr/bin/env bash
# Print the backup stack's effective systemd config (unit + drop-in Environment=
# and timer enablement). Site values (MF_SYNCOID_SRC, MF_DRILL_REPLICA,
# MF_OFFSITE_DATASET) live only in host drop-ins (`systemctl edit`) and would
# revert to placeholders on rebuild. Capture alongside the monthly drill in
# /var/log/modelfs-backup-config.log (not the drill log). Read-only; ROOT
# defaults to / (or a staged install_nas_backup.sh tree).
set -euo pipefail
shopt -s inherit_errexit

die() {
    echo "backup-config FAIL: $1" >&2
    exit 1
}

print_usage() {
    cat <<'EOF'
Usage: ./scripts/backup_config.sh [ROOT]

Print the ModelFS backup stack's effective configuration, the values that
exist only as systemd drop-ins on the running hosts: for every installed
unit, the Environment= lines systemd would run it with (unit file, then
each drop-in, later overriding earlier), and whether its timer is
enabled. ROOT is the tree holding etc/systemd/system and etc/sanoid
(default /). Lines reading

  MF_*=<placeholder>

are the shipped defaults, not a site value: set them with
`systemctl edit <unit>` and re-run. Exit 0 when the tree holds at least
one backup unit, 1 otherwise.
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

ROOT="${1:-/}"
if [[ "${ROOT}" != "/" ]]; then
    ROOT="${ROOT%/}"
    [[ -n "${ROOT}" ]] || ROOT="/"
fi
UNIT_DIR="${ROOT}/etc/systemd/system"
SANOID_CONF="${ROOT}/etc/sanoid/sanoid.conf"

[[ -d "${UNIT_DIR}" ]] || die "no unit directory at ${UNIT_DIR} (pass the root holding etc/systemd/system)"

# Shipped syncoid-models.service placeholder; leaving it relies on implicit ssh
# config or fails without recording the chosen NAS host.
PLACEHOLDERS="nas:tank/ai"

# Site knobs shipped commented out (unset = alarm disabled, not caller-supplied):
# replica age checks and the offsite copy. Absence must flag PLACEHOLDER too,
# or a rebuilt host captures a silently unchecked replica as healthy.
required_knob() {
    # modelfs-drill.service excluded: on the NAS primary drill MF_DRILL_REPLICA
    # is legitimately unset (replica=unchecked); snap-age is its hourly alarm.
    case "$1" in
        modelfs-snap-age.service) echo "MF_DRILL_REPLICA" ;;
        modelfs-offsite-age.service) echo "MF_OFFSITE_DATASET" ;;
        *) echo "" ;;
    esac
}

UNITS=(
    sanoid.service
    sanoid-prune.service
    syncoid-models.service
    modelfs-drill.service
    modelfs-drill-log.service
    modelfs-snap-age.service
    modelfs-offsite-age.service
)

# Collect Environment= in systemd order (unit file, then sorted drop-ins; later
# wins). Preserves raw unquoted values exactly as systemd parses them.
effective_env() {
    local unit="$1" file line key
    local -A value=()
    local -a order=()
    for file in "${UNIT_DIR}/${unit}" "${UNIT_DIR}/${unit}.d/"*.conf; do
        [[ -r "${file}" ]] || continue
        while IFS= read -r line; do
            line="${line#"${line%%[![:space:]]*}"}"
            case "${line}" in
                Environment=*) ;;
                *) continue ;;
            esac
            line="${line#Environment=}"
            key="${line%%=*}"
            [[ -n "${key}" && "${line}" == *"="* ]] || continue
            if [[ -z "${value[${key}]+set}" ]]; then
                order+=("${key}")
            fi
            value["${key}"]="${line}"
        done <"${file}"
    done
    for key in "${order[@]}"; do
        printf '%s\n' "${value[${key}]}"
    done
}

# Staged ROOTs have no systemd manager, so report unknown rather than disabled.
timer_state() {
    local timer="$1"
    if [[ "${ROOT}" != "/" ]] || ! command -v systemctl >/dev/null 2>&1; then
        echo "unknown (no systemd manager for ${ROOT})"
        return 0
    fi
    systemctl is-enabled "${timer}" 2>/dev/null || echo "not enabled"
}

found=0
for unit in "${UNITS[@]}"; do
    if [[ ! -r "${UNIT_DIR}/${unit}" ]]; then
        continue
    fi
    found=1
    timer="${unit%.service}.timer"
    if [[ -r "${UNIT_DIR}/${timer}" ]]; then
        state="$(timer_state "${timer}")"
    else
        state="no timer"
    fi
    echo "${unit} timer=${timer} (${state})"
    env_out="$(effective_env "${unit}")"
    req="$(required_knob "${unit}")"
    if [[ -n "${req}" ]] && ! grep -q "^${req}=" <<<"${env_out}"; then
        echo "  ${req}=<unset> PLACEHOLDER: not a site value; set it with 'systemctl edit ${unit}' (docs/recovery.md section 3)"
    fi
    if [[ -z "${env_out}" ]]; then
        echo "  (no Environment=; this unit takes its dataset from the caller)"
        continue
    fi
    while IFS= read -r line; do
        [[ -n "${line}" ]] || continue
        # Match exact value, not suffix, so chosen names like tank/ai-backup are not
        # misflagged as placeholders.
        if [[ "${line#*=}" == "${PLACEHOLDERS}" ]]; then
            echo "  ${line} PLACEHOLDER: not a site value; set it with 'systemctl edit ${unit}' (docs/recovery.md section 3)"
        else
            echo "  ${line}"
        fi
    done <<<"${env_out}"
done

if [[ -r "${SANOID_CONF}" ]]; then
    echo "sanoid.conf ${SANOID_CONF}"
    # Show dataset headers and retention knobs (preserved across reinstalls since
    # install_nas_backup.sh never overwrites sanoid.conf).
    awk '
        /^[[:space:]]*\[/ { section = $0 }
        /^[[:space:]]*(hourly|daily|weekly|monthly|recursive|autosnap|autoprune|use_template)[[:space:]]*=/ { print "  " section " " $0 }
    ' "${SANOID_CONF}"
fi

if [[ "${found}" -eq 0 ]]; then
    die "no ModelFS backup unit under ${UNIT_DIR}: run scripts/install_nas_backup.sh --install first"
fi

echo
echo "capture this beside the drill log (/var/log/modelfs-backup-config.log, not inside it); the values it prints are the ones a rebuilt host needs"
