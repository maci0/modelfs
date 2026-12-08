#!/usr/bin/env bash
# Pin the shipped musl static test recipe in scripts/lib.sh
# (static_test_flags) as the single source the static-linux CI job,
# release.yml, scripts/ci.sh, and CONTRIBUTING's manual recipe all read.
# Before this, the three call sites inlined
# `zig build test -Dtarget=... -Doptimize=fast -Dfuse-static`, so a flag
# change in one surfaced only as a silent recipe drift (the tree's own
# build-ci-review guide calls that line a P1 drift risk).
set -euo pipefail
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "${ROOT_DIR}"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/test_static_recipe.sh

Assert static_test_flags in lib.sh names the shipped musl test recipe, that
no build caller inlines the flags, and that the workflows and
CONTRIBUTING.md consume the helper (or keep the pinned flags verbatim).
EOF

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# The installer pin must name the same build the vendored .debs carry, so
# the native gate compiles against headers a reviewed binary shipped.
# check.sh carries the same parity gate; here it is exercised in isolation.
installer_pin="$(sed -n 's/^FUSE_DEV_VERSION="\([^"]*\)".*/\1/p' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh")"
[[ -n "${installer_pin}" ]] || fail "cannot read FUSE_DEV_VERSION from install_libfuse3_dev.sh"
shopt -s nullglob
vendored_debs=("${ROOT_DIR}/.deps/fuse3-arm64"/libfuse3-dev_*_arm64.deb)
shopt -u nullglob
[[ "${#vendored_debs[@]}" -eq 1 ]] || fail "expected one vendored libfuse3-dev .deb, found ${#vendored_debs[@]}"
vendored_ver="${vendored_debs[0]##*/libfuse3-dev_}"
vendored_ver="${vendored_ver%%_arm64.deb}"
[[ "${installer_pin}" == "${vendored_ver}" ]] \
    || fail "install_libfuse3_dev.sh pin ${installer_pin} != vendored ${vendored_ver}"

# The installer pins the apt archive snapshot, not only the package
# version, and exports a fixed locale/timezone for its apt invocations.
grep -Fq 'Acquire::SnapshotDate=' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh does not pin the apt archive snapshot"
grep -Fq 'export LC_ALL=C' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh does not pin LC_ALL=C"
grep -Fq 'export TZ=UTC' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh does not pin TZ=UTC"
# An explicitly empty MF_APT_SNAPSHOT_DATE must reach the live archive
# (the documented contributor escape hatch): the unset-only form, not
# the colon form, which substitutes the pin for an empty value and
# reads as if the override worked. check.sh's snapshot pin reads
# exactly this spelling, so the gate and the escape hatch stay in step.
# shellcheck disable=SC2016 # literal installer text, not an expansion here
grep -Fq 'APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh empty-override form drifted; see check.sh snapshot pin"

# The VM harness must pin its guests before packages install, on every
# guest: write_files lands before cloud-init's package phase, whereas a
# runcmd conf arrived after packages (and only on the NFS guest), so the
# pinned versions floated against the live archive while looking pinned.
vm_harness="${ROOT_DIR}/scripts/run_vm_cluster_e2e.sh"
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq 'write_files:' "${vm_harness}" \
    || fail "run_vm_cluster_e2e.sh does not pin the apt snapshot via write_files"
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq '99-modelfs-snapshot' "${vm_harness}" \
    || fail "run_vm_cluster_e2e.sh write_files does not write the apt snapshot conf"
# The stamp in the harness must be the installer's pinned default, not a
# second copy that can drift to a different archive. The runcmd block
# (NFS export only) must not carry the snapshot conf: it runs after apt.
vm_snapshot="$(grep -F 'Acquire::SnapshotDate' "${vm_harness}" | sed -n 's/.*Acquire::SnapshotDate \\"\([^"]*\)\\".*/\1/p' | head -n 1)"
# shellcheck disable=SC2016 # the sed pattern names a literal ${...} in the installer line, not an expansion here
installer_snapshot="$(sed -n 's/^APT_SNAPSHOT_DATE="\${MF_APT_SNAPSHOT_DATE-\([^"]*\)}".*/\1/p' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh")"
[[ -n "${vm_snapshot}" && -n "${installer_snapshot}" ]] \
    || fail "cannot read apt snapshot stamps from run_vm_cluster_e2e.sh / install_libfuse3_dev.sh"
[[ "${vm_snapshot}" == "${installer_snapshot}" ]] \
    || fail "run_vm_cluster_e2e.sh pins apt snapshot ${vm_snapshot} != installer ${installer_snapshot}"
runcmd_block="$(sed -n '/^runcmd:/,/^RUNC$/p' "${vm_harness}")"
if grep -Fq 'Acquire::SnapshotDate' <<<"${runcmd_block}"; then
    fail "run_vm_cluster_e2e.sh writes the apt snapshot conf from runcmd, after packages install"
fi

# The helpers must name exactly the shipped recipe, for both targets, and
# the shipped-binary helper must equal the test helper (one recipe).
for target in x86_64-linux-musl aarch64-linux-musl; do
    static_test_flags "${target}"
    build_static_flags "${target}"
    want=(-Dtarget="${target}" -Doptimize=fast -Dfuse-static)
    got="${STATIC_TEST_FLAGS[*]}"
    [[ "${got}" == "${want[*]}" ]] \
        || fail "static_test_flags ${target} = ${got}, want ${want[*]}"
    got_build="${STATIC_BUILD_FLAGS[*]}"
    [[ "${got_build}" == "${want[*]}" ]] \
        || fail "build_static_flags ${target} = ${got_build}, want ${want[*]}"
done

# No build caller may inline the recipe: a copy can drift from the helper
# while still looking like the shipped flags. build_static.sh consumes
# build_static_flags from lib.sh like every other caller.
if grep -n "zig build test -Dtarget=" \
    "${ROOT_DIR}/scripts/ci.sh" "${ROOT_DIR}/scripts/build_static.sh" \
    "${ROOT_DIR}/scripts/repro_check.sh" \
    "${ROOT_DIR}/scripts/cross_aarch64.sh" \
    "${ROOT_DIR}/scripts/check.sh" 2>/dev/null; then
    fail "a build script inlines the static test flags past static_test_flags in lib.sh"
fi
# shellcheck disable=SC2016 # the pattern is literal text in the callers, not an expansion
grep -q 'static_test_flags "${static_target}"' "${ROOT_DIR}/scripts/ci.sh" \
    || fail "scripts/ci.sh does not consume static_test_flags from lib.sh"
# shellcheck disable=SC2016 # the pattern is literal text in the caller, not an expansion
grep -q 'build_static_flags "${target}"' "${ROOT_DIR}/scripts/build_static.sh" \
    || fail "scripts/build_static.sh does not consume build_static_flags from lib.sh"
if grep -n -- '-Doptimize=fast -Dfuse-static' "${ROOT_DIR}/scripts/build_static.sh"; then
    fail "build_static.sh inlines the static flags past build_static_flags in lib.sh"
fi

# The workflows run the helper through a sourced lib.sh step, so shellcheck
# on the extracted run steps has a real caller behind every flag. The
# CONTRIBUTING manual recipe must carry the helper call verbatim.
for wf in ".github/workflows/ci.yml" ".github/workflows/release.yml"; do
    # shellcheck disable=SC2016 # literal YAML text, not an expansion here
    grep -Fq 'run: |' \
        "${ROOT_DIR}/${wf}" \
        || fail "${wf} static test step is not a block scalar ci_run_steps.awk extracts whole"
    # shellcheck disable=SC2016 # literal YAML text, not an expansion here
    grep -Fq 'static_test_flags "${{ matrix.target }}"' \
        "${ROOT_DIR}/${wf}" \
        || fail "${wf} does not run the static test recipe through lib.sh's static_test_flags"
done

# shellcheck disable=SC2016 # literal CONTRIBUTING text, not an expansion here
grep -Fq 'source ./scripts/lib.sh && static_test_flags x86_64-linux-musl && zig build test "${STATIC_TEST_FLAGS[@]}"' \
    "${ROOT_DIR}/CONTRIBUTING.md" \
    || fail "CONTRIBUTING.md manual static recipe does not consume static_test_flags"

# The extracted CI shell is what check.sh lints: the static-test step must
# survive ci_run_steps.awk whole, trailing quote included, so the gate
# lints the command CI runs rather than a truncated spelling of it.
ci_shell="$(awk -f "${ROOT_DIR}/scripts/ci_run_steps.awk" \
    "${ROOT_DIR}/.github/workflows/ci.yml" \
    "${ROOT_DIR}/.github/workflows/release.yml" \
    "${ROOT_DIR}/.github/actions/checkout-zig/action.yml" \
    "${ROOT_DIR}/.github/actions/setup-gate-tooling/action.yml")"
# shellcheck disable=SC2016 # literal extracted shell, not an expansion here
[[ "${ci_shell}" == *'zig build test "${STATIC_TEST_FLAGS[@]}"'* ]] \
    || fail "ci_run_steps.awk truncated the static test step; the gate would lint a different command than CI runs"
printf '%s\n' "${ci_shell}" | shellcheck \
    --external-sources --source-path="${ROOT_DIR}" \
    -s bash -e SC2154,SC2312 - >/dev/null \
    || fail "shellcheck reported violations in the extracted CI run steps"

# The gate runs on a weekly schedule as well as on push/PR, so a pinned
# action or snapshot that deprecates on a quiet branch fails in CI
# instead of at tag time. Dropping the trigger would pass every other
# pin check here while removing that coverage.
# shellcheck disable=SC2016 # literal workflow text, not an expansion here
grep -Eq '^[[:space:]]+schedule:' "${ROOT_DIR}/.github/workflows/ci.yml" \
    || fail "ci.yml has no scheduled run; a quiet branch meets pin/snapshot drift only at release time"
# shellcheck disable=SC2016 # literal workflow text, not an expansion here
grep -Fq 'cron:' "${ROOT_DIR}/.github/workflows/ci.yml" \
    || fail "ci.yml schedule names no cron"

# Every upload-artifact step must be re-run-safe and retention-bounded:
# a re-run re-uploads under the same name (v7 refuses a duplicate without
# overwrite, which would fail the timing upload after the gate itself
# passed), and an unset retention-days leaves the 90-day default keeping
# a timing file per weekly scheduled run. release.yml's rel-* uploads
# already carry overwrite; the gate-timing uploads did not.
for wf in ".github/workflows/ci.yml" ".github/workflows/release.yml"; do
    uploads="$(grep -c 'uses: actions/upload-artifact@' "${ROOT_DIR}/${wf}" || true)"
    [[ "${uploads}" -gt 0 ]] || fail "${wf} has no upload-artifact step to pin"
    overwrites="$(grep -c '^ *overwrite: true$' "${ROOT_DIR}/${wf}" || true)"
    [[ "${overwrites}" -eq "${uploads}" ]] \
        || fail "${wf} has ${uploads} upload-artifact steps but ${overwrites} overwrite:true lines; a re-run would fail on the duplicate artifact name"
    retentions="$(grep -c '^ *retention-days:' "${ROOT_DIR}/${wf}" || true)"
    [[ "${retentions}" -eq "${uploads}" ]] \
        || fail "${wf} has ${uploads} upload-artifact steps but ${retentions} retention-days lines; the 90-day default accumulates unreviewed artifacts"
done
grep -Fq 'name: gate-timings-x86_64' "${ROOT_DIR}/.github/workflows/ci.yml" \
    || fail "ci.yml lost the x86_64 gate-timings upload"
grep -Fq 'name: gate-timings-aarch64' "${ROOT_DIR}/.github/workflows/ci.yml" \
    || fail "ci.yml lost the aarch64 gate-timings upload"

# The gate-timings upload runs with if: always() so a failed or cancelled
# check job still leaves its per-step file as an artifact. With
# if-no-files-found: ignore, a job that died before check.sh created
# .scratch/gate-timings.txt (checkout, toolchain, or setup failure)
# uploaded nothing and reported success, hiding that no timing was kept
# at all. Both check legs must error on a missing file, like
# release.yml's artifact uploads do.
for timings_name in gate-timings-x86_64 gate-timings-aarch64; do
    # shellcheck disable=SC2016 # literal workflow text, not an expansion here
    grep -Fq "name: ${timings_name}" "${ROOT_DIR}/.github/workflows/ci.yml" \
        || fail "ci.yml has no ${timings_name} upload step"
done
# shellcheck disable=SC2016 # literal workflow text, not an expansion here
if grep -Eq '^[[:space:]]+if-no-files-found: ignore' "${ROOT_DIR}/.github/workflows/ci.yml"; then
    fail "ci.yml gate-timings upload ignores a missing timings file; a job that died before check.sh wrote it would upload nothing successfully (use error, as release.yml does)"
fi
# Anchored to the value lines: the comment above the first upload also
# spells the key, and must not inflate the count.
timings_error_count="$(grep -cE '^[[:space:]]+if-no-files-found: error' "${ROOT_DIR}/.github/workflows/ci.yml" || true)"
[[ "${timings_error_count}" -eq 2 ]] \
    || fail "ci.yml must carry exactly two gate-timings uploads with if-no-files-found: error (found ${timings_error_count}); a dropped or ignore-spelled upload loses the silent-skip guard"

echo "=== static test recipe pinned ok ==="
