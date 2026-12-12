#!/usr/bin/env bash
# Pin that contributor scripts answer --help/-h and reject unknown args without running work.
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/test_scripts_help.sh

Assert every documented contributor script prints Usage: on stdout for
--help/-h (exit 0) and on stderr for unknown arguments (exit 2). Also
run by check.sh.
EOF

cd "${ROOT_DIR}"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

command -v timeout >/dev/null 2>&1 || fail "timeout not found on PATH (coreutils)"

expect_version_ge() {
    local rc=0
    # shellcheck disable=SC2310 # version_ge is a pure awk compare; it never relies on set -e
    version_ge "$1" "$2" && rc=0 || rc=$?
    [[ "${rc}" -eq "$3" ]] || fail "version_ge $1 >= $2 exited ${rc}, want $3"
}
expect_version_ge 0.16.0 0.16.0 0
expect_version_ge 0.16.1 0.16.0 0
expect_version_ge 0.16.0 0.16 0
expect_version_ge 3.12.0 3.12 0
expect_version_ge 3.14.7 3.12 0
expect_version_ge 0.15.99 0.16.0 1
expect_version_ge 3.11.9 3.12 1

expect_zig_version() {
    local version="$1" want="$2" output rc=0
    set +e
    output="$(
        set -e
        zig() {
            [[ "$#" -eq 1 && "$1" == version ]] || exit 99
            printf '%s\n' "${version}"
        }
        require_zig 2>&1
    )"
    rc=$?
    set -e
    [[ "${rc}" -eq "${want}" ]] || fail "require_zig ${version} exited ${rc}, want ${want}"
    if [[ "${want}" -eq 0 ]]; then
        [[ -z "${output}" ]] || fail "require_zig wrote output for the pinned compiler"
    else
        [[ "${output}" == *"does not match minimum_zig_version"* ]] || fail "require_zig omitted the exact pin diagnostic"
    fi
}
zig_pin="$(sed -n 's/^[[:space:]]*\.minimum_zig_version *= *"\([^"]*\)".*/\1/p' build.zig.zon)"
[[ -n "${zig_pin}" ]] || fail "missing Zig pin"
expect_zig_version "${zig_pin}" 0
expect_zig_version 0.0.0 1
expect_zig_version 999.0.0 1
expect_zig_version "${zig_pin}-dev.1" 1
expect_zig_version "" 1

# pin_source_date_epoch: unset pins the fixed default, a valid override
# passes through, malformed refuses (named knob, like package_release.sh).
epoch_out="$(
    set -e
    unset SOURCE_DATE_EPOCH
    pin_source_date_epoch
    printf '%s' "${SOURCE_DATE_EPOCH}"
)"
[[ "${epoch_out}" == "1704067200" ]] || fail "pin_source_date_epoch default is ${epoch_out}, want 1704067200"
# shellcheck disable=SC2030,SC2031 # subshell-scoped epoch override is the point
epoch_out="$(
    set -e
    export SOURCE_DATE_EPOCH=1234567890
    pin_source_date_epoch
    printf '%s' "${SOURCE_DATE_EPOCH}"
)"
[[ "${epoch_out}" == "1234567890" ]] || fail "pin_source_date_epoch dropped the override: ${epoch_out}"
epoch_rc=0
# shellcheck disable=SC2030,SC2031,SC2310 # probe must capture refusal, not exit
epoch_out="$(
    set -e
    export SOURCE_DATE_EPOCH=abc
    pin_source_date_epoch
    printf '%s' "${SOURCE_DATE_EPOCH}"
)" 2>/dev/null || epoch_rc=$?
[[ "${epoch_rc}" -eq 1 ]] || fail "pin_source_date_epoch accepted SOURCE_DATE_EPOCH=abc (rc ${epoch_rc})"

# require_python must prefer pinned .venv over a stale PATH python3; fail loudly if .venv
# is missing rather than silently skipping the check.
[[ -x "${ROOT_DIR}/.venv/bin/python3" ]] \
    || fail "pinned .venv python3 not found at ${ROOT_DIR}/.venv/bin/python3; install it with: uv sync --frozen (see CONTRIBUTING.md); the require_python venv-preference case did not run"
if [[ -x "${ROOT_DIR}/.venv/bin/python3" ]]; then
    shim_dir="${SCRATCH_DIR}/py-shim-test"
    mkdir -p "${shim_dir}"
    printf '#!/bin/sh\nprintf "3.0.0\\n"\n' >"${shim_dir}/python3"
    chmod +x "${shim_dir}/python3"
    saved_path="${PATH}"
    export PATH="${shim_dir}:${PATH}"
    # shellcheck disable=SC2310 # failure propagates via the status captured below
    venv_py_out="$(require_python && command -v python3)" && venv_py_rc=0 || venv_py_rc=$?
    export PATH="${saved_path}"
    rm -rf "${shim_dir}"
    [[ "${venv_py_rc}" -eq 0 ]] || fail "require_python rejected a correct .venv beside a stale PATH python3"
    [[ "${venv_py_out}" == "${ROOT_DIR}/.venv/bin/python3" ]] \
        || fail "require_python resolved python3 to ${venv_py_out}, want ${ROOT_DIR}/.venv/bin/python3"
fi

expect_release_tag() {
    local tag="$1" want="$2" output rc=0 operand_rc=0 operand_output
    # Exercise both operand form (used by release.yml) and GITHUB_REF_NAME env form.
    operand_output="$("${SCRIPTS_DIR}/check_release_tag.sh" "${tag}" 2>&1)" || operand_rc=$?
    # Keep 2>&1 inside $(...) so stderr is captured rather than leaked to the gate's stderr.
    output="$(GITHUB_REF_NAME="${tag}" "${SCRIPTS_DIR}/check_release_tag.sh" 2>&1)" || rc=$?
    if [[ "${want}" -eq 0 ]]; then
        [[ "${operand_rc}" -eq 0 ]] || fail "check_release_tag.sh ${tag} (operand) exited ${operand_rc}, want 0: ${operand_output}"
        [[ "${operand_output}" == "${zon_pin}" ]] || fail "check_release_tag.sh ${tag} (operand) printed '${operand_output}', want ${zon_pin}"
    else
        [[ "${operand_rc}" -ne 0 ]] || fail "check_release_tag.sh ${tag} (operand) was accepted"
        [[ "${operand_output}" == *"${zon_pin}"* ]] || fail "check_release_tag.sh ${tag} (operand) omitted the manifest version: ${operand_output}"
    fi
    if [[ "${want}" -eq 0 ]]; then
        [[ "${rc}" -eq 0 ]] || fail "check_release_tag.sh ${tag} exited ${rc}, want 0: ${output}"
        [[ "${output}" == "${zon_pin}" ]] || fail "check_release_tag.sh ${tag} printed '${output}', want ${zon_pin}"
    else
        [[ "${rc}" -ne 0 ]] || fail "check_release_tag.sh accepted ${tag}"
        [[ "${output}" == *"${zon_pin}"* ]] || fail "check_release_tag.sh ${tag} omitted the manifest version: ${output}"
    fi
}
zon_pin="$(zon_version)"
expect_release_tag "v${zon_pin}" 0
expect_release_tag "0.20.0-is-not-the-tag" 1
expect_release_tag "v${zon_pin}-rc1" 1
expect_release_tag "release-${zon_pin}" 1

# Port knobs fail fast with the knob named, before any daemon or probe starts.
bad_out="$(MF_HOTRELOAD_PORT=abc timeout 10 "${SCRIPTS_DIR}/test_hot_reload.sh" 2>&1)" && bad_rc=0 || bad_rc=$?
[[ "${bad_rc}" -eq 1 && "${bad_out}" == *"MF_HOTRELOAD_PORT must be"* ]] \
    || fail "test_hot_reload.sh accepted MF_HOTRELOAD_PORT=abc (rc ${bad_rc}): ${bad_out}"
bad_out="$(MF_TEST_PORT=abc timeout 10 "${SCRIPTS_DIR}/test_fault_tolerance.sh" 2>&1)" && bad_rc=0 || bad_rc=$?
[[ "${bad_rc}" -eq 1 && "${bad_out}" == *"MF_TEST_PORT must be"* ]] \
    || fail "test_fault_tolerance.sh accepted MF_TEST_PORT=abc (rc ${bad_rc}): ${bad_out}"
probe_out="$(python3 "${SCRIPTS_DIR}/peer_auth_probe.py" 127.0.0.1 abc 2>&1)" && probe_rc=0 || probe_rc=$?
[[ "${probe_rc}" -eq 2 ]] || fail "peer_auth_probe.py with a non-numeric port exited ${probe_rc}, want 2: ${probe_out}"
[[ "${probe_out}" == *"1..65535"* ]] || fail "peer_auth_probe.py omitted the port range: ${probe_out}"

# status_stat.py is the single status-counter reader for the cluster harnesses:
# strict int only (float/bool/string/missing -> fallback, never truncated).
stat_doc='{"stats":{"fills_peer":3,"fill_err_verify":0}}'
stat_got="$(python3 "${SCRIPTS_DIR}/status_stat.py" fills_peer <<<"${stat_doc}")"
[[ "${stat_got}" == "3" ]] || fail "status_stat.py fills_peer did not read 3"
stat_got="$(python3 "${SCRIPTS_DIR}/status_stat.py" fill_err_verify --fallback n/a <<<"${stat_doc}")"
[[ "${stat_got}" == "0" ]] || fail "status_stat.py fill_err_verify did not read 0"
for bad_doc in '{"stats":{"fills_peer":3.9}}' '{"stats":{"fills_peer":true}}' \
    '{"stats":{"fills_peer":"3"}}' '{"stats":{}}' 'not json' ''; do
    stat_got="$(python3 "${SCRIPTS_DIR}/status_stat.py" fills_peer <<<"${bad_doc}")"
    [[ "${stat_got}" == "0" ]] \
        || fail "status_stat.py accepted non-int/missing fills_peer in: ${bad_doc}"
    stat_got="$(python3 "${SCRIPTS_DIR}/status_stat.py" fills_peer --fallback n/a <<<"${bad_doc}")"
    [[ "${stat_got}" == "n/a" ]] \
        || fail "status_stat.py fallback n/a not used for: ${bad_doc}"
done
stat_rc=0
python3 "${SCRIPTS_DIR}/status_stat.py" fills_peer --bogus x <<<"${stat_doc}" >/dev/null 2>&1 || stat_rc=$?
[[ "${stat_rc}" -eq 2 ]] || fail "status_stat.py --bogus exited ${stat_rc}, want 2"

# Verify release_notes.sh extracts only the requested CHANGELOG.md version section.
notes_body="$("${SCRIPTS_DIR}/release_notes.sh" "${zon_pin}")"
[[ "${notes_body}" == *"- "* ]] || fail "release_notes.sh ${zon_pin} printed no entry: ${notes_body}"
[[ "${notes_body}" != *"## ["* ]] || fail "release_notes.sh ${zon_pin} ran past its own section: ${notes_body}"
# Confirm the following version's first entry is excluded.
next_heading="$(awk -v pin="## [${zon_pin}] - " 'index($0, pin) == 1 { found = 1; next } found && /^## \[/ { print; exit }' CHANGELOG.md)"
next_ver="${next_heading#\#\# \[}"
next_ver="${next_ver%%\]*}"
[[ "${next_ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "cannot read the version after ${zon_pin}: ${next_heading}"
# One reader avoids SIGPIPE when grep exits before sed finishes under pipefail.
next_entry="$(awk -v heading="## [${next_ver}] - " 'index($0, heading) == 1 { found = 1; next } found && /^## / { exit } found && /^- / { print; exit }' CHANGELOG.md)"
[[ -n "${next_entry}" ]] || fail "${next_ver} has no entry line to keep out of ${zon_pin}'s notes"
[[ "${notes_body}" != *"${next_entry}"* ]] || fail "release_notes.sh ${zon_pin} includes ${next_ver}'s entry"
notes_rc=0
notes_out="$("${SCRIPTS_DIR}/release_notes.sh" "${zon_pin}-is-not-a-version" 2>&1)" || notes_rc=$?
[[ "${notes_rc}" -ne 0 ]] || fail "release_notes.sh accepted ${zon_pin}-is-not-a-version"
[[ "${notes_out}" == *"${zon_pin}-is-not-a-version"* ]] || fail "release_notes.sh omitted the version it could not find: ${notes_out}"

expect_fuse_helper() {
    local helper="$1" output rc=0 bin
    mkdir -p "${SCRATCH_DIR}"
    bin="$(mktemp -d "${SCRATCH_DIR}/fuse-preflight.XXXXXX")"
    ln -s "${BASH}" "${bin}/${helper}"
    set +e
    output="$(
        export PATH="${bin}"
        require_fuse 2>&1
    )"
    rc=$?
    set -e
    if [[ "${helper}" == fusermount ]]; then
        local python benchmark_output benchmark_rc=0
        python="$(command -v python3)"
        benchmark_output="$(timeout 2 env PATH="${bin}" "${python}" "${SCRIPTS_DIR}/run_benchmarks_and_plots.py" 2>&1)" || benchmark_rc=$?
        rm -rf "${bin}"
        [[ "${benchmark_rc}" -eq 1 ]] || fail "benchmark preflight accepted legacy fusermount"
        [[ "${benchmark_output}" == *"no fusermount3 helper on PATH"* ]] || fail "benchmark preflight omitted fusermount3 install hint"
    else
        rm -rf "${bin}"
    fi
    if [[ "${helper}" == fusermount ]]; then
        [[ "${rc}" -eq 1 ]] || fail "require_fuse accepted legacy fusermount"
        [[ "${output}" == *"no fusermount3 helper on PATH"* ]] || fail "require_fuse omitted fusermount3 install hint"
    elif [[ -e /dev/fuse ]]; then
        [[ "${rc}" -eq 0 && -z "${output}" ]] || fail "require_fuse rejected fusermount3"
    else
        [[ "${rc}" -eq 1 && "${output}" == *"/dev/fuse is missing"* ]] || fail "require_fuse omitted missing device"
        [[ "${output}" != *"no fusermount3 helper"* ]] || fail "require_fuse missed fusermount3"
    fi
}
expect_fuse_helper fusermount
expect_fuse_helper fusermount3

# A check a checkout cannot run must announce itself (gate_skipped) and be carried
# to the pass summary; a silent skip would let a green gate hide an unrun sub-check.
grep -Fq 'gate_skipped "changelog/tag parity" "no v* tags in this checkout' "${SCRIPTS_DIR}/check.sh" \
    || fail "check.sh tagless skip does not call gate_skipped; it would announce nothing"
grep -Fq 'gate_skipped "changelog/tag parity" "not a git checkout' "${SCRIPTS_DIR}/check.sh" \
    || fail "check.sh non-git skip does not call gate_skipped; it would announce nothing"
# shellcheck disable=SC2016 # literal summary text, not an expansion here
grep -Fq 'SKIPPED (not passed):${GATE_SKIPPED}' "${SCRIPTS_DIR}/check.sh" \
    || fail "check.sh pass summary does not carry GATE_SKIPPED; a skipped sub-check reads as passed"
grep -Fq 'fetch-tags: true' "${ROOT_DIR}/.github/actions/checkout-zig/action.yml" \
    || fail "checkout-zig does not fetch tags; CI checkouts skip changelog/tag parity under a green summary"
grep -Fq '          pyproject.toml' "${ROOT_DIR}/.github/actions/setup-gate-tooling/action.yml" \
    || fail "setup-gate-tooling venv cache key omits pyproject.toml; a ruff/ty pin bump restores a stale venv"
# gate_skipped records into GATE_SKIPPED and echoes SKIP: (extracted like the timing block).
# shellcheck disable=SC2312 # extraction failure surfaces via skip_out/rc above
skip_out="$(
    GATE_SKIPPED="" bash -c '
        set -euo pipefail
        source "$1"
        gate_skipped "demo sub-check" "reason here"
        printf "recorded:%s\n" "${GATE_SKIPPED}"
    ' _ <(sed -n '/^gate_skipped()/,/^}/p' "${SCRIPTS_DIR}/check.sh") 2>&1
)" || fail "gate_skipped extraction failed: ${skip_out}"
[[ "${skip_out}" == *"SKIP: demo sub-check -- reason here"* ]] \
    || fail "gate_skipped did not announce the skip: ${skip_out}"
[[ "${skip_out}" == *"recorded: demo sub-check"* ]] \
    || fail "gate_skipped did not record the skip for the summary: ${skip_out}"

# Lift check.sh's gate_step/gate_fail timing block verbatim to verify monotonic elapsed
# seconds and per-step ok/failed recording in .scratch/gate-timings.txt.
timing_block="$(sed -n '/^gate_step()/,/^trap gate_fail EXIT$/p' "${SCRIPTS_DIR}/check.sh")"
[[ -n "${timing_block}" ]] || fail "check.sh has no gate_step timing block to extract"
case_tree="$(mktemp -d "${SCRATCH_DIR}/scripts-help-timing.XXXXXX")"
timing_file="${case_tree}/gate-timings.txt"
printf '%s\n' "${timing_block}" >"${case_tree}/timing.sh"
timing_rc=0
timing_out="$(
    GATE_TIMINGS_FILE="${timing_file}" bash -c '
        set -euo pipefail
        source "$2"
        GATE_STEP_START="$(mono_now_s)"
        GATE_STEP_NAME=""
        GATE_STEPS_OK=0
        source "$1"
        gate_step "first step"
        sleep 1
        gate_step "second step"
        gate_fail
    ' _ "${case_tree}/timing.sh" "${SCRIPTS_DIR}/lib.sh" 2>&1
)" || timing_rc=$?
[[ "${timing_rc}" -eq 0 ]] || fail "the gate timing block exited ${timing_rc}: ${timing_out}"
first_line="$(sed -n '1p' "${timing_file}")"
[[ "${first_line}" == "first step"*"ok" ]] \
    || fail "gate_step did not record the first step (got: ${first_line})"
first_secs="$(awk -F'\t' 'NR==1 { print $2 }' "${timing_file}")"
[[ "${first_secs}" =~ ^[0-9]+$ && "${first_secs}" -ge 1 ]] \
    || fail "gate_step recorded ${first_secs:-nothing} seconds for a 1s step"
second_line="$(sed -n '2p' "${timing_file}")"
[[ "${second_line}" == "second step"*"failed" ]] \
    || fail "gate_fail did not record the second step as failed (got: ${second_line})"
rm -rf "${case_tree}"

# Preflight (venv/python/toolchain pins before the first named suite) must be a timed
# step: without gate_step "gate preflight" its failure leaves an empty timings file
# (GATE_STEP_NAME empty so gate_fail records nothing) that CI uploads as clean.
grep -Fq 'gate_step "gate preflight"' "${SCRIPTS_DIR}/check.sh" \
    || fail "check.sh does not time gate preflight; a preflight failure would leave an empty gate-timings.txt"
preflight_line="$(grep -n 'gate_step "gate preflight"' "${SCRIPTS_DIR}/check.sh" | cut -d: -f1)"
venv_line="$(grep -n 'venv_bin=' "${SCRIPTS_DIR}/check.sh" | head -1 | cut -d: -f1)"
[[ -n "${preflight_line}" && -n "${venv_line}" && "${preflight_line}" -lt "${venv_line}" ]] \
    || fail "gate_step \"gate preflight\" (line ${preflight_line:-?}) must precede the venv preflight (line ${venv_line:-?})"
# Negative elapsed (mono_now_s fallback 0 at step start) clamps to 0, never records negative.
clamp_tree="$(mktemp -d "${SCRATCH_DIR}/scripts-help-clamp.XXXXXX")"
clamp_file="${clamp_tree}/gate-timings.txt"
printf '%s\n' "${timing_block}" >"${clamp_tree}/timing.sh"
: >"${clamp_file}"
GATE_TIMINGS_FILE="${clamp_file}" bash -c '
    set -euo pipefail
    source "$2"
    GATE_STEP_START=9999999999
    GATE_STEP_NAME="backwards step"
    GATE_STEPS_OK=0
    source "$1"
    gate_step "next step"
    GATE_STEP_START=9999999999
    gate_fail
' _ "${clamp_tree}/timing.sh" "${SCRIPTS_DIR}/lib.sh" >/dev/null 2>&1 \
    || fail "the gate timing clamp case failed"
clamp_first="$(sed -n '1p' "${clamp_file}")"
[[ "${clamp_first}" == "backwards step"$'\t'"0"$'\t'"ok" ]] \
    || fail "gate_step recorded a negative/clamped-wrong elapsed (got: ${clamp_first})"
clamp_second="$(sed -n '2p' "${clamp_file}")"
[[ "${clamp_second}" == "next step"$'\t'"0"$'\t'"failed" ]] \
    || fail "gate_fail recorded a negative/clamped-wrong elapsed (got: ${clamp_second})"
rm -rf "${clamp_tree}"

# ci.sh must name a failing job with its elapsed seconds (EXIT trap ci_failed); under
# set -e the per-job timing string otherwise vanishes with the exit, and a job dying
# before its banner would leave no record. Extract its block verbatim like check.sh's.
grep -Fq 'trap ci_failed EXIT' "${SCRIPTS_DIR}/ci.sh" \
    || fail "ci.sh has no EXIT trap; a failing CI job would exit with no job timing"
ci_block="$(sed -n '/^ci_done()/,/^trap ci_failed EXIT$/p' "${SCRIPTS_DIR}/ci.sh")"
[[ -n "${ci_block}" ]] || fail "ci.sh has no ci_done/ci_failed block to extract"
ci_tree="$(mktemp -d "${SCRATCH_DIR}/scripts-help-ci-fail.XXXXXX")"
printf '%s\n' "${ci_block}" >"${ci_tree}/ci-timing.sh"
ci_fail_rc=0
ci_fail_out="$(
    bash -c '
        set -euo pipefail
        source "$2"
        CI_JOBS_PASSED=1
        CI_JOBS_SKIPPED=""
        CI_JOBS_TIMED=" check=2s"
        CI_JOB_START="$(mono_now_s)"
        CI_CURRENT_JOB=""
        source "$1"
        CI_CURRENT_JOB="cross-aarch64"
        sleep 1
        exit 3
    ' _ "${ci_tree}/ci-timing.sh" "${SCRIPTS_DIR}/lib.sh" 2>&1
)" || ci_fail_rc=$?
[[ "${ci_fail_rc}" -eq 3 ]] || fail "ci_failed case exited ${ci_fail_rc}, want 3 (trap must not mask the failure)"
[[ "${ci_fail_out}" == *"CI job failed: cross-aarch64 (1s)"* ]] \
    || fail "ci_failed did not name the job and elapsed seconds: ${ci_fail_out}"
[[ "${ci_fail_out}" == *"completed: check=2s passed:1"* ]] \
    || fail "ci_failed omitted completed/passed jobs: ${ci_fail_out}"
# Success path: ci_done clears CI_CURRENT_JOB so the trap stays silent (no false failure line).
ci_ok_out="$(
    bash -c '
        set -euo pipefail
        source "$2"
        CI_JOBS_PASSED=0
        CI_JOBS_SKIPPED=""
        CI_JOBS_TIMED=""
        CI_JOB_START="$(mono_now_s)"
        CI_CURRENT_JOB=""
        source "$1"
        CI_CURRENT_JOB="check"
        ci_done
    ' _ "${ci_tree}/ci-timing.sh" "${SCRIPTS_DIR}/lib.sh" 2>&1
)" || fail "ci_done case failed: ${ci_ok_out}"
[[ -z "${ci_ok_out}" ]] || fail "ci_failed spoke on the success path: ${ci_ok_out}"
rm -rf "${ci_tree}"

# Gate/CI durations must use monotonic mono_now_s, not wall-clock bash SECONDS (comments
# excluded), so backward NTP jumps cannot produce negative durations.
seconds_elapsed="$(grep -nE '\$\{SECONDS\}|\$\(\(SECONDS|SECONDS[[:space:]]*-' "${SCRIPTS_DIR}/check.sh" "${SCRIPTS_DIR}/ci.sh" | grep -vE ':[0-9]+:[[:space:]]*#' || true)"
[[ -z "${seconds_elapsed}" ]] \
    || fail "gate/ci elapsed time reads wall-clock SECONDS instead of mono_now_s: ${seconds_elapsed//$'\n'/, }"

# Every check.sh step banner must go through gate_step (except gate_step itself and final
# pass/fail banners) so no step's time folds into a neighbor.
# shellcheck disable=SC2016 # the $1 in the last filter is literal gate_step banner text, not an expansion here
untimed_banners="$(grep -nE '^[[:space:]]*echo "=== ' "${SCRIPTS_DIR}/check.sh" \
    | grep -vE 'echo "=== (step failed:|All static analysis checks passed)' \
    | grep -vF 'echo "=== $1 ==="' || true)"
[[ -z "${untimed_banners}" ]] \
    || fail "check.sh has step banners gate_step does not time (their seconds fold into a neighbour step): ${untimed_banners//$'\n'/, }"

# Glob all top-level scripts/*.sh and scripts/*.py (except sourced lib.sh) so new scripts
# are covered automatically: --help/-h must exit 0 with Usage: on stdout (empty stderr);
# unknown args must exit 2 with Usage: on stderr (empty stdout).
scripts=()
for s in scripts/*.sh scripts/*.py; do
    if [[ "${s}" != "scripts/lib.sh" ]]; then
        scripts+=("${s}")
    fi
done

mkdir -p "${SCRATCH_DIR}"
help_out="${SCRATCH_DIR}/scripts-help.out"
help_err="${SCRATCH_DIR}/scripts-help.err"

for s in "${scripts[@]}"; do
    path="${ROOT_DIR}/${s}"
    [[ -x "${path}" ]] || fail "${s} is not executable"
    for flag in --help -h; do
        rc=0
        timeout 2 "${path}" "${flag}" >"${help_out}" 2>"${help_err}" || rc=$?
        if [[ "${rc}" -ne 0 ]]; then
            fail "${s} ${flag} exited ${rc}"
        fi
        out="$(cat "${help_out}")"
        case "${out}" in
            Usage:*)
                ;;
            *)
                fail "${s} ${flag} did not print Usage: on stdout (got: ${out})"
                ;;
        esac
        if [[ -s "${help_err}" ]]; then
            fail "${s} ${flag} wrote to stderr"
        fi
    done
    rc=0
    timeout 2 "${path}" --not-a-flag >"${help_out}" 2>"${help_err}" || rc=$?
    if [[ "${rc}" -ne 2 ]]; then
        fail "${s} --not-a-flag exited ${rc}, want 2"
    fi
    if [[ -s "${help_out}" ]]; then
        fail "${s} --not-a-flag wrote to stdout"
    fi
    err="$(cat "${help_err}")"
    case "${err}" in
        Usage:*)
            ;;
        *)
            fail "${s} --not-a-flag did not print Usage: on stderr (got: ${err})"
            ;;
    esac
done

zig() { exit 99; }

expect_static_args() {
    local want="$1" rc=0 output
    shift
    (
        export -f zig
        timeout 2 "${SCRIPTS_DIR}/build_static.sh" "$@"
    ) >"${help_out}" 2>"${help_err}" || rc=$?
    [[ "${rc}" -eq "${want}" ]] || fail "build_static.sh $* exited ${rc}, want ${want}"
    if [[ "${want}" -eq 0 ]]; then
        [[ ! -s "${help_err}" ]] || fail "build_static.sh $* wrote to stderr"
        output="$(cat "${help_out}")"
        [[ "${output}" == Usage:* ]] || fail "build_static.sh $* omitted stdout usage"
    else
        [[ ! -s "${help_out}" ]] || fail "build_static.sh $* wrote to stdout"
        output="$(cat "${help_err}")"
        [[ "${output}" == Usage:* ]] || fail "build_static.sh $* omitted stderr usage"
    fi
}

for target in x86_64-linux-musl aarch64-linux-musl; do
    expect_static_args 2 "${target}" --not-a-flag
    expect_static_args 2 "${target}" extra
    expect_static_args 2 "${target}" --prefix
    expect_static_args 2 "${target}" --prefix ""
    expect_static_args 2 "${target}" --prefix "${SCRATCH_DIR}/unused" extra
    expect_static_args 2 "${target}" --help extra
    expect_static_args 0 "${target}" --help
    expect_static_args 0 "${target}" -h
done

echo "=== script --help ok ==="
