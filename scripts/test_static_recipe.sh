#!/usr/bin/env bash
# Pin lib.sh's static_test_flags as the single musl static test recipe shared by ci.yml,
# release.yml, scripts/ci.sh, and CONTRIBUTING.md (preventing P1 flag drift).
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

# Installer FUSE_DEV_VERSION must match vendored arm64 libfuse3-dev .deb (mirrors check.sh).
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

# Installer must pin apt snapshot date and fixed LC_ALL=C / TZ=UTC.
grep -Fq 'Acquire::SnapshotDate=' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh does not pin the apt archive snapshot"
grep -Fq 'export LC_ALL=C' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh does not pin LC_ALL=C"
grep -Fq 'export TZ=UTC' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh does not pin TZ=UTC"
# Require unset-only `-` form (not `:-`) so empty MF_APT_SNAPSHOT_DATE hits live archive;
# matches check.sh's snapshot pin.
# shellcheck disable=SC2016 # literal installer text, not an expansion here
grep -Fq 'APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh empty-override form drifted; see check.sh snapshot pin"
# Fail-fast passwordless-sudo probe must precede the retry loop (see CONTRIBUTING.md setup).
grep -Fq 'sudo -n true' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh lost the passwordless-sudo fail-fast probe; local runs without NOPASSWD would burn the retry loop"
grep -Fq 'passwordless sudo (sudo -n) required' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh" \
    || fail "install_libfuse3_dev.sh sudo probe lost its named manual remedy"

# VM harness must pin apt snapshot via write_files (before package install), not runcmd.
vm_harness="${ROOT_DIR}/scripts/run_vm_cluster_e2e.sh"
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq 'write_files:' "${vm_harness}" \
    || fail "run_vm_cluster_e2e.sh does not pin the apt snapshot via write_files"
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq '99-modelfs-snapshot' "${vm_harness}" \
    || fail "run_vm_cluster_e2e.sh write_files does not write the apt snapshot conf"
# VM harness derives guest snapshot stamp from installer default (single source) and not in runcmd.
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq 'Acquire::SnapshotDate \"${GUEST_SNAPSHOT_DATE}\";' "${vm_harness}" \
    || fail "run_vm_cluster_e2e.sh does not pin the apt snapshot via GUEST_SNAPSHOT_DATE"
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq 'APT_SNAPSHOT_DATE="\${MF_APT_SNAPSHOT_DATE-' "${vm_harness}" \
    || fail "run_vm_cluster_e2e.sh does not derive GUEST_SNAPSHOT_DATE from scripts/install_libfuse3_dev.sh"
# shellcheck disable=SC2016 # literal installer text, not an expansion here
guest_snapshot="$(sed -n 's/^APT_SNAPSHOT_DATE="\${MF_APT_SNAPSHOT_DATE-\([^"]*\)}".*/\1/p' "${vm_harness}" | head -n 1)"
# shellcheck disable=SC2016 # literal installer text, not an expansion here
[[ -n "${guest_snapshot}" ]] || guest_snapshot="$(sed -n 's/^APT_SNAPSHOT_DATE="\${MF_APT_SNAPSHOT_DATE-\([^"]*\)}".*/\1/p' "${ROOT_DIR}/scripts/install_libfuse3_dev.sh")"
[[ -n "${guest_snapshot}" ]] \
    || fail "cannot read guest apt snapshot stamp derived by run_vm_cluster_e2e.sh"
runcmd_block="$(sed -n '/^runcmd:/,/^RUNC$/p' "${vm_harness}")"
if grep -Fq 'Acquire::SnapshotDate' <<<"${runcmd_block}"; then
    fail "run_vm_cluster_e2e.sh writes the apt snapshot conf from runcmd, after packages install"
fi

# VM harness Zig download must derive tarball arch/digest from the gated
# HOST_ARCH (x86_64 -> ZIG_TARBALL_SHA256, aarch64 -> ZIG_AARCH64_TARBALL_SHA256),
# never a literal arch whose digest can drift from lib.sh.
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq 'zig_tarball_sha256="${ZIG_TARBALL_SHA256}"' "${vm_harness}" \
    || fail "run_vm_cluster_e2e.sh does not select ZIG_TARBALL_SHA256 for x86_64 guests"
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq 'zig_tarball_sha256="${ZIG_AARCH64_TARBALL_SHA256}"' "${vm_harness}" \
    || fail "run_vm_cluster_e2e.sh does not select ZIG_AARCH64_TARBALL_SHA256 for aarch64 guests"
if grep -Fq 'zig-x86_64-linux-' "${vm_harness}"; then
    fail "run_vm_cluster_e2e.sh hardcodes the Zig tarball arch past HOST_ARCH"
fi

# static_test_flags and build_static_flags must emit the exact shipped recipe for both targets.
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

# Forbid inlined static flags in build scripts; callers must use lib.sh helpers.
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

# Workflows must invoke static_test_flags inside block scalars; CONTRIBUTING.md verbatim.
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

# Extracted CI shell must preserve the static test command whole and pass shellcheck.
ci_shell="$(awk -f "${ROOT_DIR}/scripts/ci_run_steps.awk" \
    "${ROOT_DIR}/.github/workflows/ci.yml" \
    "${ROOT_DIR}/.github/workflows/release.yml" \
    "${ROOT_DIR}/.github/actions/zig-toolchain/action.yml" \
    "${ROOT_DIR}/.github/actions/setup-gate-tooling/action.yml")"
# shellcheck disable=SC2016 # literal extracted shell, not an expansion here
[[ "${ci_shell}" == *'zig build test "${STATIC_TEST_FLAGS[@]}"'* ]] \
    || fail "ci_run_steps.awk truncated the static test step; the gate would lint a different command than CI runs"
# shellcheck disable=SC2016 # the guard line is literal shell for the linted stdin, not an expansion here
printf '%s\n%s\n' ': "${TAG:=}" "${GITHUB_OUTPUT:=}" "${GITHUB_ENV:=}"' "${ci_shell}" | shellcheck \
    --external-sources --source-path="${ROOT_DIR}" \
    -s bash - >/dev/null \
    || fail "shellcheck reported violations in the extracted CI run steps"

# CI run-step lint must keep SC2154 on: external YAML vars are declared by
# `: "${VAR:=}"` guards in check.sh/test_static_recipe.sh, never by a
# blanket -e SC2154 that would also hide a future unassigned var.
# shellcheck disable=SC2016 # literal lint-flag text, not an expansion here
drop_pat='-e SC''2154'
if grep -Fq -- "${drop_pat}" "${ROOT_DIR}/scripts/check.sh"; then
    fail "check.sh CI run-step shellcheck drops SC2154; declare external vars (TAG, GITHUB_OUTPUT, GITHUB_ENV) explicitly instead"
fi
# shellcheck disable=SC2016 # literal guard line, not an expansion here
grep -Fq ': "${TAG:=}" "${GITHUB_OUTPUT:=}" "${GITHUB_ENV:=}"' "${ROOT_DIR}/scripts/check.sh" \
    || fail "check.sh CI lint omits the TAG/GITHUB_OUTPUT/GITHUB_ENV guards that keep SC2154 meaningful"
# .shellcheckrc must enable the full optional surface at the pinned version
# (check.sh enforces both directions against --list-optional).
grep -Fq 'enable=require-double-brackets' "${ROOT_DIR}/.shellcheckrc" \
    || fail ".shellcheckrc drops require-double-brackets; enable every optional at the pinned version"
grep -Fq 'enable=require-variable-braces' "${ROOT_DIR}/.shellcheckrc" \
    || fail ".shellcheckrc drops require-variable-braces; enable every optional at the pinned version"

# Require weekly scheduled CI run so pin/snapshot drift surfaces before release time.
# shellcheck disable=SC2016 # literal workflow text, not an expansion here
grep -Eq '^[[:space:]]+schedule:' "${ROOT_DIR}/.github/workflows/ci.yml" \
    || fail "ci.yml has no scheduled run; a quiet branch meets pin/snapshot drift only at release time"
# shellcheck disable=SC2016 # literal workflow text, not an expansion here
grep -Fq 'cron:' "${ROOT_DIR}/.github/workflows/ci.yml" \
    || fail "ci.yml schedule names no cron"

# Every upload-artifact step needs overwrite: true (v7 re-run safety) and retention-days
# (avoid 90-day default accumulation).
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

# Both gate-timings uploads must use if-no-files-found: error (not ignore) so failures
# before check.sh writes .scratch/gate-timings.txt do not silently report upload success.
for timings_name in gate-timings-x86_64 gate-timings-aarch64; do
    # shellcheck disable=SC2016 # literal workflow text, not an expansion here
    grep -Fq "name: ${timings_name}" "${ROOT_DIR}/.github/workflows/ci.yml" \
        || fail "ci.yml has no ${timings_name} upload step"
done
# shellcheck disable=SC2016 # literal workflow text, not an expansion here
if grep -Eq '^[[:space:]]+if-no-files-found: ignore' "${ROOT_DIR}/.github/workflows/ci.yml"; then
    fail "ci.yml gate-timings upload ignores a missing timings file; a job that died before check.sh wrote it would upload nothing successfully (use error, as release.yml does)"
fi
# Anchor to value lines so comments mentioning the key do not inflate the count.
timings_error_count="$(grep -cE '^[[:space:]]+if-no-files-found: error' "${ROOT_DIR}/.github/workflows/ci.yml" || true)"
[[ "${timings_error_count}" -eq 2 ]] \
    || fail "ci.yml must carry exactly two gate-timings uploads with if-no-files-found: error (found ${timings_error_count}); a dropped or ignore-spelled upload loses the silent-skip guard"

# Native smoke-runs: `version` proves startup without /dev/fuse, origin, or network.
# shellcheck disable=SC2016 # literal workflow text, not an expansion here
grep -Fq 'run: .scratch/static/modelfs-${{ matrix.target }} version' "${ROOT_DIR}/.github/workflows/ci.yml" \
    || fail "ci.yml static-linux lost its native smoke-run"

# Release parity: tag pushes do not trigger ci.yml and publish smoke-runs only
# x86_64, so the release build leg must smoke-run natively before upload.
# shellcheck disable=SC2016 # literal workflow text, not an expansion here
grep -Fq 'run: .scratch/release/modelfs-${{ matrix.target }} version' "${ROOT_DIR}/.github/workflows/release.yml" \
    || fail "release.yml build lost its native smoke-run"

# ── Hermetic build pins (zig-toolchain explicit version, tree-local caches, SDE) ──
zig_toolchain="${ROOT_DIR}/.github/actions/zig-toolchain/action.yml"
grep -Fq 'id: zig' "${zig_toolchain}" \
    || fail "zig-toolchain does not read the Zig pin (steps.zig); empty-version fallback to latest would float the toolchain"
grep -Fq 'minimum_zig_version' "${zig_toolchain}" \
    || fail "zig-toolchain does not name minimum_zig_version in build.zig.zon"
# shellcheck disable=SC2016 # literal YAML text, not an expansion here
grep -Fq 'version: ${{ steps.zig.outputs.version }}' "${zig_toolchain}" \
    || fail "zig-toolchain does not pass the explicit Zig version to setup-zig"
# shellcheck disable=SC2016 # literal lib.sh text, not an expansion here
grep -Fq 'ZIG_GLOBAL_CACHE_DIR="${ROOT_DIR}/.zig-global-cache"' "${ROOT_DIR}/scripts/lib.sh" \
    || fail "lib.sh pin_zig_caches does not pin ZIG_GLOBAL_CACHE_DIR under the tree"
# shellcheck disable=SC2016 # literal lib.sh text, not an expansion here
grep -Fq 'ZIG_LOCAL_CACHE_DIR="${ROOT_DIR}/.zig-cache"' "${ROOT_DIR}/scripts/lib.sh" \
    || fail "lib.sh pin_zig_caches does not pin ZIG_LOCAL_CACHE_DIR under the tree"
# shellcheck disable=SC2016 # literal lib.sh text, not an expansion here
grep -Fq 'SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"' "${ROOT_DIR}/scripts/lib.sh" \
    || fail "lib.sh pin_source_date_epoch does not pin SOURCE_DATE_EPOCH; Zig 0.17 embeds a wall-clock timestamp"
grep -Fq 'pin_source_date_epoch' "${ROOT_DIR}/scripts/lib.sh" \
    || fail "lib.sh does not define pin_source_date_epoch"
# A second definition would shadow the first (SC2329 in the gate caught one);
# pin exactly one so a duplicate cannot hide behind the later definition.
pin_epoch_defs="$(grep -c '^pin_source_date_epoch() {' "${ROOT_DIR}/scripts/lib.sh" || true)"
[[ "${pin_epoch_defs}" -eq 1 ]] \
    || fail "lib.sh defines pin_source_date_epoch ${pin_epoch_defs} times, want exactly 1 (duplicate definition shadows the first)"
for recipe in build_static.sh cross_aarch64.sh; do
    # shellcheck disable=SC2016 # literal recipe text, not an expansion here
    grep -Eq "^require_epoch$" "${ROOT_DIR}/scripts/${recipe}" \
        || fail "${recipe} does not call require_epoch; Zig 0.17 embeds a wall-clock timestamp"
    grep -Fq 'require_zig' "${ROOT_DIR}/scripts/${recipe}" \
        || fail "${recipe} does not call require_zig (which pins SOURCE_DATE_EPOCH); its build would embed wall-clock time"
    grep -Fq 'pin_source_date_epoch' "${ROOT_DIR}/scripts/${recipe}" \
        || fail "${recipe} does not pin SOURCE_DATE_EPOCH; Zig 0.17 embeds a wall-clock timestamp"
done
# shellcheck disable=SC2016 # literal lib.sh text, not an expansion here
grep -Fq 'SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"' "${ROOT_DIR}/scripts/lib.sh" \
    || fail "lib.sh require_epoch/pin_source_date_epoch does not pin SOURCE_DATE_EPOCH to 1704067200"
# pin_source_date_epoch must refuse a malformed ambient value (Zig ignores it and
# would embed wall clock) instead of exporting it verbatim.
# shellcheck disable=SC2016 # literal lib.sh text, not an expansion here
grep -Fq 'SOURCE_DATE_EPOCH must be a whole number of seconds' "${ROOT_DIR}/scripts/lib.sh" \
    || fail "lib.sh pin_source_date_epoch does not validate SOURCE_DATE_EPOCH"
# A malformed SOURCE_DATE_EPOCH must fail before building, not be silently
# dropped by zig into a non-reproducible wall-clock build.
if SOURCE_DATE_EPOCH=abc "${SCRIPTS_DIR}/build_static.sh" x86_64-linux-musl --prefix "${SCRATCH_DIR}/sde-bad" 2>"${SCRATCH_DIR}/sde-bad.log"; then
    fail "build_static.sh accepted SOURCE_DATE_EPOCH=abc"
fi
grep -q "SOURCE_DATE_EPOCH must be" "${SCRATCH_DIR}/sde-bad.log" \
    || fail "build_static.sh hid the rejected SOURCE_DATE_EPOCH; see sde-bad.log"
grep -Fq 'pin_source_date_epoch' "${ROOT_DIR}/scripts/run_vm_cluster_e2e.sh" \
    || fail "run_vm_cluster_e2e.sh does not call pin_source_date_epoch; its in-VM build would embed wall-clock time"
grep -Fq 'pin_source_date_epoch' "${ROOT_DIR}/.github/workflows/release.yml" \
    || fail "release.yml publish job does not pin SOURCE_DATE_EPOCH; license tarball mtime would float"
# shellcheck disable=SC2016 # literal lib.sh text, not an expansion here
grep -Fq 'SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"' "${ROOT_DIR}/scripts/lib.sh" \
    || fail "lib.sh pin_source_date_epoch does not default SOURCE_DATE_EPOCH to 1704067200"
# repro leg 1 must pin an explicit epoch distinct from leg 2 (an ambient value
# on either side would make the byte-compare vacuous if Zig ever honors SDE).
# shellcheck disable=SC2016 # literal repro text, not an expansion here
grep -Fq 'SOURCE_DATE_EPOCH=0 zig build' "${ROOT_DIR}/scripts/repro_check.sh" \
    || fail "repro_check.sh build 1 does not pin SOURCE_DATE_EPOCH=0; ambient epoch leaks into the compare"
grep -Fq 'SOURCE_DATE_EPOCH=1234567890 zig build' "${ROOT_DIR}/scripts/repro_check.sh" \
    || fail "repro_check.sh build 2 does not pin SOURCE_DATE_EPOCH=1234567890"
# VM guest build must pin the same default epoch through ssh (no lib.sh there).
# shellcheck disable=SC2016 # literal harness text, not an expansion here
grep -Fq 'SOURCE_DATE_EPOCH=1704067200' "${ROOT_DIR}/scripts/run_vm_cluster_e2e.sh" \
    || fail "run_vm_cluster_e2e.sh guest zig build does not pin SOURCE_DATE_EPOCH"
# Inline CI test steps must pin caches/epoch/locale like require_zig, or the
# test binary floats on runner wall clock, locale, and ~/.cache/zig.
for wf in ".github/workflows/ci.yml" ".github/workflows/release.yml"; do
    grep -Fq 'pin_source_date_epoch' "${ROOT_DIR}/${wf}" \
        || fail "${wf} inline zig build test lacks pin_source_date_epoch"
    grep -Fq 'pin_zig_caches' "${ROOT_DIR}/${wf}" \
        || fail "${wf} inline zig build test lacks pin_zig_caches"
    grep -Fq 'export LC_ALL=C TZ=UTC' "${ROOT_DIR}/${wf}" \
        || fail "${wf} inline zig build test lacks LC_ALL=C/TZ=UTC pin"
done

# A local `uses: ./...` action loads from the workspace, so each job must run
# actions/checkout first or the runner cannot find the action.
for wf in ".github/workflows/ci.yml" ".github/workflows/release.yml"; do
    job="" checked_out=0
    while IFS= read -r line; do
        if [[ "${line}" =~ ^\ \ ([A-Za-z0-9_-]+):$ ]]; then
            job="${BASH_REMATCH[1]}" checked_out=0
        elif [[ "${line}" == *'uses: actions/checkout@'* ]]; then
            checked_out=1
        elif [[ "${line}" == *'uses: ./'* && "${checked_out}" -eq 0 ]]; then
            fail "${wf} job ${job} uses a local action before actions/checkout"
        fi
    done < "${ROOT_DIR}/${wf}"
done
for action in "${ROOT_DIR}"/.github/actions/*/action.yml; do
    if grep -Fq 'uses: actions/checkout@' "${action}"; then
        fail "${action#"${ROOT_DIR}/"} checks out the repo, but the runner loads it only after a checkout"
    fi
done

# Runner apt shellcheck (0.9.0) is below the gate window; CI must install the pinned binary.
gate_tooling="${ROOT_DIR}/.github/actions/setup-gate-tooling/action.yml"
grep -Fq 'releases/download/v0.11.0/' "${gate_tooling}" \
    || fail "setup-gate-tooling does not install shellcheck 0.11.0; CI check jobs fail preflight on apt 0.9.0"
grep -Fq 'sha256sum -c -' "${gate_tooling}" \
    || fail "setup-gate-tooling installs shellcheck without a digest check"

echo "=== static test recipe pinned ok ==="
