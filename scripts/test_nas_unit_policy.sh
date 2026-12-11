#!/usr/bin/env bash
# Pin check.sh's NAS unit policy across nas/*.service and nas/drop-ins/**/*.conf:
# no MODELFS_ knob, no secret on ExecStart, no /tmp payload.
# Extracts and executes check.sh's scan block verbatim (between markers) against scratch
# copies of scripts/nas/ so policy narrowing cannot go untested.
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "${ROOT_DIR}"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/test_nas_unit_policy.sh

Assert check.sh's NAS unit policy scan covers nas/*.service and
nas/drop-ins/*/*.conf, and flags a MODELFS_ knob, a secret on
ExecStart, or a /tmp payload in either. Also run by check.sh.
EOF

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

check_sh="${SCRIPTS_DIR}/check.sh"
[[ -f "${check_sh}" ]] || fail "cannot find ${check_sh}"

# Extract the single scan implementation between markers from check.sh.
scan_body="$(sed -n '/^# nas-unit-policy: scan start$/,/^# nas-unit-policy: scan end$/p' "${check_sh}")"
[[ -n "${scan_body}" ]] || fail "check.sh has no nas-unit-policy scan markers to extract"

# Write to a file so `source` does not share stdin with the subshell.
scan_file="${SCRATCH_DIR}/nas-unit-policy-scan.sh"
printf '%s\n' "${scan_body}" >"${scan_file}"
trap 'rm -f "${scan_file}"; rm -rf "${SCRATCH_DIR}"/nas-unit-policy.*' EXIT

# Run extracted scan against case tree $1 (via SCRIPTS_DIR) and print nas_unit_violations.
# Nonzero exit indicates a broken scan block, not a policy finding; fail loudly.
run_case() {
    local out rc=0
    out="$(SCRIPTS_DIR="$1" bash -c '
        set -euo pipefail
        source "$1"
        printf "%s" "${nas_unit_violations}"
    ' _ "${scan_file}" 2>&1)" || rc=$?
    [[ "${rc}" -eq 0 ]] || fail "the NAS unit policy scan exited ${rc} on $1: ${out}"
    printf '%s' "${out}"
}

# Seed scratch case_tree (global, named after case $1 under SCRATCH_DIR) from scripts/nas/.
new_case_tree() {
    case_tree="$(mktemp -d "${SCRATCH_DIR}/nas-unit-policy.$1.XXXXXX")"
    cp -R "${SCRIPTS_DIR}/nas" "${case_tree}/nas"
}

mkdir -p "${SCRATCH_DIR}"

# Shipped units and drop-ins must pass clean.
new_case_tree shipped
shipped="$(run_case "${case_tree}")"
[[ -z "${shipped}" ]] || fail "the shipped NAS units and drop-ins violate the policy: ${shipped}"

# Drop-in exporting a MODELFS_ knob must be flagged.
new_case_tree knob
printf '[Service]\nEnvironment=MODELFS_PSK_VALUE=leaked\n' \
    >"${case_tree}/nas/drop-ins/sanoid.service.d/knob.conf"
knob_out="$(run_case "${case_tree}")"
[[ "${knob_out}" == *Environment=MODELFS_* ]] \
    || fail "a MODELFS_ knob in a drop-in was not flagged (scan said: '${knob_out}')"

# ...and an indented one, because a drop-in written by a paste may indent.
new_case_tree knob-indent
mkdir -p "${case_tree}/nas/drop-ins/syncoid-models.service.d"
printf '[Service]\n  Environment=MODELFS_LOG_DIR=/var/log/modelfs\n' \
    >"${case_tree}/nas/drop-ins/syncoid-models.service.d/override.conf"
knob_indent_out="$(run_case "${case_tree}")"
[[ "${knob_indent_out}" == *Environment=MODELFS_* ]] \
    || fail "an indented MODELFS_ knob in a drop-in was not flagged (scan said: '${knob_indent_out}')"

# Secret on drop-in ExecStart leaks via /proc/<pid>/cmdline; must be flagged.
new_case_tree secret
printf '[Service]\nExecStart=/bin/logger --token=abc123\n' \
    >"${case_tree}/nas/drop-ins/sanoid.service.d/secret.conf"
secret_out="$(run_case "${case_tree}")"
[[ "${secret_out}" == *secret\ on\ ExecStart* ]] \
    || fail "a secret on a drop-in ExecStart was not flagged (scan said: '${secret_out}')"

# ExecStartPost/Pre argv is equally world-readable in /proc/<pid>/cmdline.
new_case_tree secret-post
printf '[Service]\nExecStartPost=/bin/logger --token=abc123\n' \
    >"${case_tree}/nas/drop-ins/sanoid.service.d/secret-post.conf"
secret_post_out="$(run_case "${case_tree}")"
[[ "${secret_post_out}" == *secret\ on\ ExecStart* ]] \
    || fail "a secret on a drop-in ExecStartPost was not flagged (scan said: '${secret_post_out}')"

# A /tmp payload in a drop-in is charged to RAM, same as a bare mktemp.
new_case_tree tmp
printf '[Service]\nEnvironment=MF_DRILL_SCRATCH=/tmp/modelfs-drill\n' \
    >"${case_tree}/nas/drop-ins/sanoid.service.d/tmp.conf"
tmp_out="$(run_case "${case_tree}")"
[[ "${tmp_out}" == */tmp\ payload* ]] \
    || fail "a /tmp payload in a drop-in was not flagged (scan said: '${tmp_out}')"

# Units (.service) must stay covered alongside drop-ins.
new_case_tree unit
printf '[Service]\nEnvironment=MODELFS_LOG_DIR=/var/log/modelfs\n' \
    >"${case_tree}/nas/probe.service"
unit_out="$(run_case "${case_tree}")"
[[ "${unit_out}" == *Environment=MODELFS_* ]] \
    || fail "a MODELFS_ knob in a .service was not flagged (scan said: '${unit_out}')"

# /var/tmp is not /tmp: the shipped drill scratch lives there and must pass.
new_case_tree vartmp
printf '[Service]\nEnvironment=MF_DRILL_SCRATCH=/var/tmp/modelfs-drill\n' \
    >"${case_tree}/nas/drop-ins/sanoid.service.d/vartmp.conf"
vartmp_out="$(run_case "${case_tree}")"
[[ -z "${vartmp_out}" ]] \
    || fail "/var/tmp was treated as a /tmp payload: ${vartmp_out}"

# Empty nas/ tree must fail instead of passing clean.
empty_tree="$(mktemp -d "${SCRATCH_DIR}/nas-unit-policy.empty.XXXXXX")"
mkdir -p "${empty_tree}/nas"
empty_out="$(run_case "${empty_tree}")"
[[ "${empty_out}" == *"no nas/*.service"* ]] \
    || fail "an empty nas/ tree passed the scan clean (scan said: '${empty_out}')"

# Every shipped oneshot must set a finite TimeoutStartSec (not infinity/unset) so a wedged
# job triggers OnFailure= (long bounds like 24h syncoid / 12h drill are drop-in overridable).
shopt -s nullglob
nas_services=("${SCRIPTS_DIR}"/nas/*.service)
shopt -u nullglob
[[ "${#nas_services[@]}" -gt 0 ]] || fail "no NAS services found to timeout-check"
for svc_path in "${nas_services[@]}"; do
    unit="${svc_path##*/}"
    unit="${unit%.service}"
    case "${unit}" in
        syncoid-models | modelfs-drill | modelfs-snap-age | modelfs-drill-log | modelfs-offsite-age | notify-admin@) ;;
        *) fail "new NAS oneshot ${unit}.service is not in the TimeoutStartSec list; add its finite bound (or extend this pin deliberately)" ;;
    esac
done
for unit in syncoid-models modelfs-drill modelfs-snap-age modelfs-drill-log modelfs-offsite-age notify-admin@; do
    uline="$(grep -E '^TimeoutStartSec=' "${SCRIPTS_DIR}/nas/${unit}.service" || true)"
    [[ -n "${uline}" ]] || fail "${unit}.service names no TimeoutStartSec bound"
    [[ "${uline}" != *infinity* ]] || fail "${unit}.service TimeoutStartSec=infinity lets a wedged run hang without OnFailure="
done
# modelfs-drill must not set PrivateTmp=: systemd namespaces /var/tmp as well
# as /tmp, which would hide MF_DRILL_SCRATCH=/var/tmp/modelfs-drill from the
# host (and delete its files at unit stop), breaking the drill lock/scratch.
drill_unit="${SCRIPTS_DIR}/nas/modelfs-drill.service"
if grep -qE '^PrivateTmp=(yes|true|disconnected)' "${drill_unit}"; then
    fail "modelfs-drill.service sets PrivateTmp=, which namespaces /var/tmp and hides MF_DRILL_SCRATCH"
fi
grep -qF 'Environment=MF_DRILL_SCRATCH=/var/tmp/modelfs-drill' "${drill_unit}" \
    || fail "modelfs-drill.service no longer pins MF_DRILL_SCRATCH=/var/tmp/modelfs-drill"

# The old two-unit loop stays as the generous-bounds pin for the long runs.
for unit in syncoid-models modelfs-drill; do
    uline="$(grep -E '^TimeoutStartSec=' "${SCRIPTS_DIR}/nas/${unit}.service" || true)"
    [[ -n "${uline}" ]] || fail "${unit}.service names no TimeoutStartSec bound"
    [[ "${uline}" != *infinity* ]] || fail "${unit}.service TimeoutStartSec=infinity lets a wedged run hang without OnFailure="
done

echo "=== NAS unit policy ok ==="
