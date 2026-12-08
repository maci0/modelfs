#!/usr/bin/env bash
# Reproduce the host-runnable CI jobs locally as one step: the static gate, the aarch64
# cross compile, this host's static musl leg, and the byte-identical rebuild
# proof. Same recipes as .github/workflows/ci.yml; the cross and static
# artifacts land under .scratch so a native zig-out/bin/modelfs is not
# replaced. The static job's other leg is CI's other architecture, so a host
# runs the leg it can execute.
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

require_zig

CI_JOBS_PASSED=0
CI_JOBS_SKIPPED=""
CI_JOBS_TIMED=""
CI_JOB_START="$(mono_now_s)"
ci_done() {
    local elapsed=$(( $(mono_now_s) - CI_JOB_START ))
    CI_JOB_START="$(mono_now_s)"
    CI_JOBS_TIMED="${CI_JOBS_TIMED} ${CI_CURRENT_JOB}=${elapsed}s"
    CI_JOBS_PASSED=$((CI_JOBS_PASSED + 1))
}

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
case "${host_arch}" in
    x86_64) static_target=x86_64-linux-musl ;;
    aarch64 | arm64) static_target=aarch64-linux-musl ;;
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
    # The ELF asserts read program and dynamic headers, so they pass on a
    # binary that links and then cannot start. `version` exits 0 without
    # touching /dev/fuse, the origin, or the network.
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
