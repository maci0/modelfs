#!/usr/bin/env bash
# Run host-runnable CI jobs locally (check, aarch64 cross-compile, this host's static musl
# leg, reproducibility) using .github/workflows/ci.yml's recipes. Cross/static outputs land
# under .scratch so native zig-out/bin/modelfs stays intact.
set -euo pipefail
shopt -s inherit_errexit
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "${ROOT_DIR}"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/ci.sh

Run the host-runnable CI jobs locally (check, aarch64 cross-compile, this host's static
musl build and smoke run, reproducibility).
See CONTRIBUTING.md and `zig build --help` for the rest of the contributor
commands. Daily loop is ./scripts/check.sh; this is the pre-push full gate.
EOF

CI_JOBS_PASSED=0
CI_JOBS_SKIPPED=""
CI_JOBS_TIMED=""
CI_JOB_START="$(mono_now_s)"
CI_CURRENT_JOB=""
ci_done() {
    local elapsed=$(( $(mono_now_s) - CI_JOB_START ))
    if (( elapsed < 0 )); then
        elapsed=0
    fi
    CI_JOB_START="$(mono_now_s)"
    CI_JOBS_TIMED="${CI_JOBS_TIMED} ${CI_CURRENT_JOB}=${elapsed}s"
    CI_JOBS_PASSED=$((CI_JOBS_PASSED + 1))
    CI_CURRENT_JOB=""
}
# On failure name the job and its elapsed seconds plus completed/skipped jobs; under
# set -e the failing job otherwise exits with no timing line at all (elapsed clamps
# at 0 for mono_now_s's unreadable-/proc/uptime fallback, as in check.sh gate_step).
ci_failed() {
    local rc=$?
    if [[ "${rc}" -eq 0 ]]; then
        return 0
    fi
    if [[ -z "${CI_CURRENT_JOB:-}" ]]; then
        return 0
    fi
    local elapsed=$(( $(mono_now_s) - CI_JOB_START ))
    if (( elapsed < 0 )); then
        elapsed=0
    fi
    echo "=== CI job failed: ${CI_CURRENT_JOB} (${elapsed}s); completed:${CI_JOBS_TIMED:- none} passed:${CI_JOBS_PASSED} skipped:${CI_JOBS_SKIPPED:- none} ===" >&2
}
trap ci_failed EXIT

require_zig

CI_CURRENT_JOB=check
echo "=== CI job: check ==="
"${SCRIPTS_DIR}/check.sh"
ci_done

CI_CURRENT_JOB=cross-aarch64
echo "=== CI job: cross-aarch64 ==="
CROSS_PREFIX="${SCRATCH_DIR}/cross-aarch64"
rm -rf "${CROSS_PREFIX}"
mkdir -p "${SCRATCH_DIR}"
"${SCRIPTS_DIR}/cross_aarch64.sh" --prefix "${CROSS_PREFIX}"
ci_done

CI_CURRENT_JOB=static-linux
echo "=== CI job: static-linux (this host) ==="
host_arch="$(uname -m)"
# Normalize `uname -m` spellings once (`arm64`/`amd64` on some hosts); the skip
# message below reports the normalized name so it cannot drift from the case labels.
case "${host_arch}" in
    amd64) host_arch=x86_64 ;;
    arm64) host_arch=aarch64 ;;
    *) ;;
esac
case "${host_arch}" in
    x86_64) static_target=x86_64-linux-musl ;;
    aarch64) static_target=aarch64-linux-musl ;;
    *) static_target="" ;;
esac
if [[ -z "${static_target}" ]]; then
    CI_JOBS_SKIPPED="${CI_JOBS_SKIPPED} static-linux(${host_arch})"
    echo "SKIP: static-linux leg -- ${host_arch} is not a shipped static musl target (x86_64, aarch64); CI runs both legs, this host runs neither"
else
    STATIC_PREFIX="${SCRATCH_DIR}/static"
    rm -rf "${STATIC_PREFIX}"
    static_test_flags "${static_target}"
    zig build test "${STATIC_TEST_FLAGS[@]}"
    "${SCRIPTS_DIR}/build_static.sh" "${static_target}" --prefix "${STATIC_PREFIX}"
    # ELF checks only inspect headers; `version` proves startup without touching /dev/fuse,
    # origin, or network.
    "${STATIC_PREFIX}/modelfs-${static_target}" version
    ci_done
fi

CI_CURRENT_JOB=reproducibility
echo "=== CI job: reproducibility ==="
"${SCRIPTS_DIR}/repro_check.sh"
ci_done

echo "=== All CI jobs passed locally: ${CI_JOBS_PASSED} passed, skipped:${CI_JOBS_SKIPPED:- none} ==="
echo "ci jobs:${CI_JOBS_TIMED}"
if [[ -n "${CI_JOBS_SKIPPED}" ]]; then
    echo "SKIPPED (not passed): ${CI_JOBS_SKIPPED} -- a green ci.sh on this host is not a green CI run"
fi
