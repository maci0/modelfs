#!/usr/bin/env bash
# Blocking static gate: fmt, unit/sanitizer tests, restore-drill stub, review-guide gates,
# vendored libfuse3 digests/extract, shellcheck, ruff, ty, and CycloneDX SBOM.
set -euo pipefail
shopt -s inherit_errexit
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "${ROOT_DIR}"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/check.sh

The blocking static gate: zig fmt, changelog headings and tag links
versus build.zig.zon, src/root.zig imports, unit tests, the restore-drill
stub suite, vendored libfuse3 digests and extract, review-guide applicability
gates, shellcheck, ruff, ty, sbom. Same command the CI `check` job runs.
Requires the pinned .venv from setup (python3/ruff/ty inside .venv/bin,
interpreter matching .python-version).

Contributor commands (also listed by `zig build --help`; each script
answers --help):
  zig build                                 build the binary
  zig build fmt                             apply zig fmt
  .venv/bin/ruff format                     apply pinned ruff format
  zig build test                            unit tests
  zig build test -Dtest-filter=relOk        tests whose names contain this substring
  zig build test -Dtest-filter=peer.test    tests declared in src/peer.zig (file-qualified name)
  zig build test --watch                    rebuild and re-run on change (stays running; Ctrl-C to stop)
  zig build check                           this script
  zig build ci / ./scripts/ci.sh            host-runnable CI jobs (this, aarch64 cross, this host's static leg, repro; see ci.sh --help)
  ./scripts/cross_aarch64.sh                aarch64 ReleaseFast (extracts vendored libfuse3)
  ./scripts/install_libfuse3_dev.sh         install libfuse3-dev via apt (CI setup; see CONTRIBUTING)
  ./scripts/run_e2e_tests.sh                CLI and peer protocol; no FUSE
  ./scripts/run_cluster_e2e_9nodes.sh       9 FUSE mounts (/dev/fuse + fusermount3)
  ./scripts/test_hot_reload.sh              modelfs update on a live mount (/dev/fuse + fusermount3)
  ./scripts/run_vm_cluster_e2e.sh           4 VMs (NFS origin + 3 clients) on libvirt/KVM
  ./scripts/test_fault_tolerance.sh         peer loss and lease expiry
  ./scripts/test_dr_restore_drill.sh        restore drill against stub zfs (also in this script)
  ./scripts/test_nas_unit_policy.sh         NAS unit policy scan, units and drop-ins (also in this script)
  ./scripts/check_drill_log.sh              alarm if the monthly drill log is stale
  ./scripts/check_offsite.sh                alarm if the site-loss copy is missing or older than 8 days
  ./scripts/dr_pool_restore.sh              pool-loss recv (dry-run; --execute pulls from the replica)
  ./scripts/dr_point_restore.sh SNAP --copy REL
                                           copy one path back from a known-good snapshot (--execute)
  ./scripts/dr_restore_drill.sh --age-only  alarm if newest snapshot is older than 25 h
  ./scripts/hold_monthlies.sh               hold monthly snapshots (syncoid ExecStartPost)
  ./scripts/install_nas_backup.sh           copy NAS snapshot/replica/drill units (dry-run by default)
  ./scripts/repro_check.sh                  two ReleaseFast builds, compare bytes
  ./scripts/build_static.sh <target>        static musl release build (also run by release.yml)
  ./scripts/package_release.sh --dist DIR   flatten, bundle licenses, checksum release assets
  ./scripts/check_release_tag.sh [TAG]      assert the tag names build.zig.zon's version (release.yml)

Setup, once per clone: see CONTRIBUTING.md.
EOF

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# Per-step timings in .scratch/gate-timings.txt (`STEP<TAB>SECONDS<TAB>ok|failed`).
# Uses monotonic whole seconds (mono_now_s / CLOCK_BOOTTIME via /proc/uptime) instead of
# wall-clock SECONDS to avoid NTP step skew. Pass summary flushes the final step; EXIT
# trap records any failing step, preflight included (first gate_step precedes it, so a
# preflight failure leaves a failed row, not an empty file CI uploads as a clean artifact).
# Elapsed clamps at 0 (mono_now_s falls back to 0 on an unreadable /proc/uptime).
# Sub-checks a checkout cannot run call gate_skipped,
# which announces the skip and carries it to the pass summary (never silent).
GATE_TIMINGS_FILE="${SCRATCH_DIR}/gate-timings.txt"
GATE_STEP_START="$(mono_now_s)"
GATE_STEP_NAME=""
GATE_STEPS_OK=0
GATE_SKIPPED=""
gate_skipped() {
    GATE_SKIPPED="${GATE_SKIPPED} $1"
    echo "SKIP: $1 -- $2"
}
gate_step() {
    local elapsed=$(( $(mono_now_s) - GATE_STEP_START ))
    if (( elapsed < 0 )); then
        elapsed=0
    fi
    if [[ -n "${GATE_STEP_NAME}" ]]; then
        printf '%s\t%s\tok\n' "${GATE_STEP_NAME}" "${elapsed}" >>"${GATE_TIMINGS_FILE}"
        GATE_STEPS_OK=$((GATE_STEPS_OK + 1))
    fi
    GATE_STEP_NAME="$1"
    GATE_STEP_START="$(mono_now_s)"
    echo "=== $1 ==="
}
gate_fail() {
    local elapsed=$(( $(mono_now_s) - GATE_STEP_START ))
    if (( elapsed < 0 )); then
        elapsed=0
    fi
    [[ -n "${GATE_STEP_NAME}" ]] || return 0
    printf '%s\t%s\tfailed\n' "${GATE_STEP_NAME}" "${elapsed}" >>"${GATE_TIMINGS_FILE}"
    echo "=== step failed: ${GATE_STEP_NAME} (${elapsed}s); timings in ${GATE_TIMINGS_FILE} ===" >&2
}
trap gate_fail EXIT
mkdir -p "${SCRATCH_DIR}"
: >"${GATE_TIMINGS_FILE}"

gate_step "gate preflight"

# Require python3/ruff/ty from pinned .venv/bin, not PATH (an empty .venv/bin
# would otherwise fall through to OS tools that disagree with uv.lock).
venv_bin="${ROOT_DIR}/.venv/bin"
if [[ ! -d "${venv_bin}" ]]; then
    fail "pinned .venv not found; install it with: uv sync --frozen (see CONTRIBUTING.md)"
fi
export PATH="${venv_bin}:${PATH}"
for tool in python3 ruff ty; do
    resolved="$(command -v "${tool}" || true)"
    case "${resolved}" in
        "${venv_bin}"/*) ;;
        *)
            fail "pinned .venv is missing ${tool}; install it with: uv sync --frozen (see CONTRIBUTING.md)"
            ;;
    esac
done

# Enforce exact X.Y.Z patch from .python-version (matches CI setup-uv so scripts
# run on the exact stdlib ty checks against).
py_want="$(tr -d '[:space:]' < "${ROOT_DIR}/.python-version")"
[[ -n "${py_want}" ]] || fail "empty .python-version"
py_need="$(awk -v v="${py_want}" 'BEGIN { n = split(v, a, /[^0-9]+/); if (n < 2) exit 1; print a[1] "." a[2] }')" \
    || fail "cannot parse .python-version (${py_want})"
[[ "${py_want}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || fail ".python-version must pin an exact patch (X.Y.Z), got ${py_want}; see CONTRIBUTING.md"
py_got="$(python3 -c 'import sys; print("%d.%d.%d" % (sys.version_info[0], sys.version_info[1], sys.version_info[2]))')" \
    || fail "venv python3 is not a working interpreter"
if [[ "${py_got}" != "${py_want}" ]]; then
    fail "venv python is ${py_got}, want ${py_want} from .python-version; recreate with: uv sync --frozen (see CONTRIBUTING.md)"
fi

# Keep pyproject.toml ty python-version and ruff target-version aligned with
# .python-version (neither reads .python-version directly).
ty_py="$(sed -n 's/^[[:space:]]*python-version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${ROOT_DIR}/pyproject.toml")"
[[ -n "${ty_py}" && "${ty_py}" != *$'\n'* ]] \
    || fail "cannot read ty python-version from pyproject.toml"
if [[ "${ty_py}" != "${py_need}" ]]; then
    fail "pyproject.toml ty python-version is ${ty_py}, want ${py_need} from .python-version"
fi
ruff_target="$(sed -n 's/^[[:space:]]*target-version[[:space:]]*=[[:space:]]*"py\([^"]*\)".*/\1/p' "${ROOT_DIR}/pyproject.toml")"
[[ -n "${ruff_target}" && "${ruff_target}" != *$'\n'* ]] \
    || fail "cannot read ruff target-version from pyproject.toml"
# ruff omits the dot (py312 for 3.12).
ruff_need="${py_need//./}"
if [[ "${ruff_target}" != "${ruff_need}" ]]; then
    fail "pyproject.toml ruff target-version is py${ruff_target}, want py${ruff_need} from .python-version"
fi
# Pin ty strictness: all rules at error + strict-generic-narrowing +
# linux platform, so a config edit cannot silently downgrade to defaults.
grep -Fq 'all = "error"' "${ROOT_DIR}/pyproject.toml" \
    || fail "pyproject.toml [tool.ty.rules] must set all = \"error\" (see pyproject.toml ty strictness)"
grep -Fq 'strict-generic-narrowing = true' "${ROOT_DIR}/pyproject.toml" \
    || fail "pyproject.toml [tool.ty.analysis] must set strict-generic-narrowing = true"
grep -Fq 'python-platform = "linux"' "${ROOT_DIR}/pyproject.toml" \
    || fail "pyproject.toml [tool.ty.environment] must set python-platform = \"linux\""

# Report all missing tools up front (sources documented in CONTRIBUTING.md).
missing=""
for tool in zig shellcheck ruff ty python3 sha256sum timeout od; do
    command -v "${tool}" >/dev/null 2>&1 || missing="${missing} ${tool}"
done
if [[ -n "${missing}" ]]; then
    fail "required tools not found on PATH:${missing} -- see CONTRIBUTING.md (setup section)"
fi

shellcheck_have="$(shellcheck --version | sed -n 's/^version:[[:space:]]*//p')"
# shellcheck disable=SC2310 # version_ge is a pure awk compare; it never relies on set -e
version_ge "${shellcheck_have}" "0.11.0" \
    || fail "shellcheck is ${shellcheck_have:-unknown}, want >=0.11.0,<0.12.0; Ubuntu 24.04 apt ships only 0.9.0 -- install a newer binary ahead of it (see CONTRIBUTING.md setup)"
# shellcheck disable=SC2310 # version_ge is a pure awk compare; ceiling fails closed on unvetted major drift
if version_ge "${shellcheck_have}" "0.12.0"; then
    fail "shellcheck is ${shellcheck_have:-unknown}, want >=0.11.0,<0.12.0; Ubuntu 24.04 apt ships only 0.9.0 -- install a newer binary ahead of it (see CONTRIBUTING.md setup)"
fi
# Shellcheck silently ignores unknown enable= names in .shellcheckrc. Verify
# every enabled optional check exists in `shellcheck --list-optional` so an
# older/divergent install fails closed even at the right version.
optional_checks="$(shellcheck --list-optional | sed -n 's/^name:[ \t]*//p')" \
    || fail "shellcheck --list-optional failed; install a newer shellcheck (see CONTRIBUTING.md)"
[[ -n "${optional_checks}" ]] \
    || fail "shellcheck --list-optional listed no checks; install a newer shellcheck (see CONTRIBUTING.md)"
enabled_optional="$(sed -n 's/^enable=//p' "${ROOT_DIR}/.shellcheckrc")" \
    || fail "cannot read the enable= checks from .shellcheckrc"
unknown_optional=""
while IFS= read -r opt; do
    [[ -n "${opt}" ]] || continue
    grep -qxF -- "${opt}" <<<"${optional_checks}" || unknown_optional="${unknown_optional} ${opt}"
done <<<"${enabled_optional}"
[[ -z "${unknown_optional}" ]] \
    || fail "shellcheck on PATH (${shellcheck_have}) does not define the optional checks${unknown_optional} enabled in .shellcheckrc; install ShellCheck >=0.11.0,<0.12.0 ahead of any distro copy, e.g. a newer binary ahead of the Ubuntu 24.04 apt 0.9.0 (see CONTRIBUTING.md setup)"

# README Requirements must name the gated ShellCheck window, not a stale floor
# that admits versions check.sh refuses (0.10 sat below the 0.11.0+ optional-checks floor).
grep -Fq 'shellcheck >=0.11.0,<0.12.0' "${ROOT_DIR}/README.md" \
    || fail "README.md Requirements must name shellcheck >=0.11.0,<0.12.0 (the gated window in check.sh)"
# Every listed optional must be enabled: an optional silently dropped from
# .shellcheckrc (or newly added upstream) would otherwise weaken the gate
# with no failure. Only a name in `--list-optional` with no `enable=` line
# is a gap; keep .shellcheckrc's full-surface comment in sync.
disabled_optional=""
while IFS= read -r opt; do
    [[ -n "${opt}" ]] || continue
    grep -qxF -- "${opt}" <<<"${enabled_optional}" || disabled_optional="${disabled_optional} ${opt}"
done <<<"${optional_checks}"
[[ -z "${disabled_optional}" ]] \
    || fail "optional ShellCheck checks${disabled_optional} are not enabled in .shellcheckrc; enable every optional at the pinned version or record a refusal there (see .shellcheckrc)"

# Local uv floor must still bound the CI pin: pyproject [tool.uv] floor vs
# setup-gate-tooling exact version (sbom.py inventories the CI pin; drift --
# e.g. floor raised past CI -- fails here instead of silently diverging).
uv_req_floor="$(sed -n 's/^[[:space:]]*required-version[[:space:]]*=[[:space:]]*">=\([0-9.]*\)".*/\1/p' "${ROOT_DIR}/pyproject.toml" | head -n 1)"
[[ -n "${uv_req_floor}" ]] || fail "cannot read [tool.uv] required-version floor from pyproject.toml"
uv_ci="$(sed -n 's/^[[:space:]]*version:[[:space:]]*"\([0-9.]*\)".*/\1/p' "${ROOT_DIR}/.github/actions/setup-gate-tooling/action.yml")"
[[ -n "${uv_ci}" && "${uv_ci}" != *$'\n'* ]] || fail "cannot read uv version from .github/actions/setup-gate-tooling/action.yml"
# shellcheck disable=SC2310 # version_ge is a pure awk compare; it never relies on set -e
version_ge "${uv_ci}" "${uv_req_floor}" \
    || fail "setup-gate-tooling uv ${uv_ci} is below pyproject [tool.uv] floor; align CI pin and floor (see CONTRIBUTING.md)"

# Pin venv ruff/ty versions against uv.lock (ruff checks required-version itself,
# but ty has no equivalent).
lock_pin() {
    local name="$1" ver
    # In uv.lock, each [[package]] puts version = "..." directly after name = "...".
    ver="$(awk -v want="name = \"${name}\"" '
        found { if (sub(/^version = "/, "") && sub(/"$/, "")) print; found = 0 }
        $0 == want { found = 1 }
    ' "${ROOT_DIR}/uv.lock")"
    if [[ -z "${ver}" || "${ver}" == *$'\n'* ]]; then
        fail "cannot read a single ${name} version from uv.lock"
    fi
    printf '%s' "${ver}"
}
ruff_want="$(lock_pin ruff)"
ruff_have="$(ruff --version)"
if [[ "${ruff_have}" != "ruff ${ruff_want}" ]]; then
    fail "ruff is ${ruff_have}, lock pins ${ruff_want}; reinstall .venv with: uv sync --frozen"
fi
ty_want="$(lock_pin ty)"
ty_have="$(ty --version)"
case "${ty_have}" in
    "ty ${ty_want}" | "ty ${ty_want} "*) ;;
    *)
        fail "ty is ${ty_have}, lock pins ${ty_want}; reinstall .venv with: uv sync --frozen"
        ;;
esac

# zig fmt ignores build.zig.zon; verify toolchain version up front.
require_zig
# ELF header checks (assert_aarch64_elf/assert_static_elf via test_extract_fuse3_arm64.sh)
# need GNU od (-An -t x1|u2|u8 -j -N); probe capabilities, not just presence.
require_gnu_od

# Dynamic builds need distro libfuse3 headers (build.zig defaults to
# /usr/include/fuse3); name the install up front instead of failing minutes
# into the gate at translate-c. Static builds compile the vendored copy.
[[ -f /usr/include/fuse3/fuse.h ]] \
    || fail "libfuse3 headers not found at /usr/include/fuse3/fuse.h; install libfuse3-dev (Debian/Ubuntu: ./scripts/install_libfuse3_dev.sh; Fedora/RHEL: fuse3-devel) or pass -Dfuse-include=<dir> (see CONTRIBUTING.md)"

# Ensure CONTRIBUTING.md manual Zig install still instructs verifying against
# lib.sh's ZIG_TARBALL_SHA256 / ZIG_AARCH64_TARBALL_SHA256 digests (also in SBOM).
grep -Fq 'ZIG_TARBALL_SHA256' "${ROOT_DIR}/CONTRIBUTING.md" \
    || fail "CONTRIBUTING.md manual Zig install no longer names ZIG_TARBALL_SHA256; verify the tarball against the lib.sh digest (see scripts/sbom.py)"
grep -Fq 'Verify the tarball for your host against' "${ROOT_DIR}/CONTRIBUTING.md" \
    || fail "CONTRIBUTING.md manual Zig install no longer instructs verifying the tarball against ZIG_TARBALL_SHA256"
grep -Fq 'ZIG_AARCH64_TARBALL_SHA256' "${ROOT_DIR}/CONTRIBUTING.md" \
    || fail "CONTRIBUTING.md manual Zig install no longer names ZIG_AARCH64_TARBALL_SHA256; verify the tarball against the lib.sh digest (see scripts/sbom.py)"

# Run before any suite: a missing --help handler could trigger e2e/FUSE/build work
# (test_scripts_help.sh enforces timeout and usage output).
gate_step "script --help"
"${SCRIPTS_DIR}/test_scripts_help.sh" || fail "contributor script --help handlers failed"

gate_step "zig fmt --check"
zig fmt --check src/ build.zig build.zig.zon || fail "zig fmt --check reported unformatted files; fix with: zig build fmt"

# Validate CHANGELOG.md: [Unreleased] first, unique strictly descending dated
# semver ## headings (dated notes nest as ### per CONTRIBUTING.md), matching
# [name]: footer links, and current v<zon_ver> mentions in README/SECURITY/threat-model.
gate_step "changelog headings"
zon_ver="$(zon_version)"
saw_unreleased=0
saw_current=0
first_h2=""
versions=()
while IFS= read -r line; do
    case "${line}" in
        '## [Unreleased]')
            if [[ -z "${first_h2}" ]]; then
                first_h2="Unreleased"
            fi
            if [[ "${saw_unreleased}" -eq 1 ]]; then
                fail "CHANGELOG.md has more than one ## [Unreleased]"
            fi
            saw_unreleased=1
            ;;
        '## ['*)
            name="${line#\#\# \[}"
            name="${name%%]*}"
            if [[ -z "${first_h2}" ]]; then
                first_h2="${name}"
            fi
            if [[ ! "${name}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.]+)*$ ]]; then
                fail "changelog heading is not Unreleased or semver: ${line}"
            fi
            case "${line}" in
                "## [${name}] - "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9])
                    ;;
                *)
                    fail "changelog version heading must be ## [x.y.z] - YYYY-MM-DD: ${line}"
                    ;;
            esac
            if [[ "${name}" == "${zon_ver}" ]]; then
                saw_current=1
            fi
            versions+=("${name}")
            ;;
        *)
            ;;
    esac
done < "${ROOT_DIR}/CHANGELOG.md"
[[ "${saw_unreleased}" -eq 1 ]] || fail "CHANGELOG.md missing ## [Unreleased]"
[[ "${first_h2}" == "Unreleased" ]] || fail "CHANGELOG.md first ## heading must be [Unreleased] (got ${first_h2:-none})"
[[ "${saw_current}" -eq 1 ]] || fail "CHANGELOG.md missing ## [${zon_ver}] (build.zig.zon .version)"

# Set changelog_lt=0 if $1 < $2 as x.y.z (ignoring pre-release/build), else 1.
# Uses a global instead of return status to avoid SC2310 set -e suppression; 10# prevents octal.
changelog_ver_lt_set() {
    changelog_lt=1
    local a="${1%%[+]*}"
    a="${a%%-*}"
    local b="${2%%[+]*}"
    b="${b%%-*}"
    local a1 a2 a3 rest b1 b2 b3
    IFS=. read -r a1 a2 a3 rest <<<"${a}"
    IFS=. read -r b1 b2 b3 rest <<<"${b}"
    : "${rest}"
    a1="${a1:-0}"
    a2="${a2:-0}"
    a3="${a3:-0}"
    b1="${b1:-0}"
    b2="${b2:-0}"
    b3="${b3:-0}"
    if ((10#${a1} < 10#${b1})); then changelog_lt=0; return; fi
    if ((10#${a1} > 10#${b1})); then return; fi
    if ((10#${a2} < 10#${b2})); then changelog_lt=0; return; fi
    if ((10#${a2} > 10#${b2})); then return; fi
    if ((10#${a3} < 10#${b3})); then changelog_lt=0; return; fi
}
changelog_ver_lt_set "0.4.0" "0.5.0"
[[ "${changelog_lt}" -eq 0 ]] || fail "changelog_ver_lt_set 0.4.0 < 0.5.0"
changelog_ver_lt_set "0.3.1" "0.3.0"
[[ "${changelog_lt}" -ne 0 ]] || fail "changelog_ver_lt_set 0.3.1 < 0.3.0 should be false"
changelog_ver_lt_set "0.5.0" "0.5.0"
[[ "${changelog_lt}" -ne 0 ]] || fail "changelog_ver_lt_set equal should be false"
if [[ "${#versions[@]}" -gt 0 ]]; then
    prev=""
    for ver in "${versions[@]}"; do
        if [[ -n "${prev}" ]]; then
            changelog_ver_lt_set "${ver}" "${prev}"
            [[ "${changelog_lt}" -eq 0 ]] || fail "CHANGELOG.md versions must be strictly descending: ${prev} then ${ver}"
        fi
        prev="${ver}"
    done
fi

if ! grep -q '^\[Unreleased\]:' "${ROOT_DIR}/CHANGELOG.md"; then
    fail "CHANGELOG.md missing [Unreleased] link"
fi
unreleased_link="$(grep '^\[Unreleased\]:' "${ROOT_DIR}/CHANGELOG.md")"
if ! grep -Fq "v${zon_ver}" <<<"${unreleased_link}"; then
    fail "CHANGELOG.md [Unreleased] compare link must name v${zon_ver}"
fi
if [[ "${#versions[@]}" -gt 0 ]]; then
    for ver in "${versions[@]}"; do
        if ! grep -q "^\[${ver}\]:" "${ROOT_DIR}/CHANGELOG.md"; then
            fail "CHANGELOG.md missing [${ver}] link"
        fi
    done
fi

for f in README.md SECURITY.md docs/threat-model.md; do
    if ! grep -Fq "v${zon_ver}" "${ROOT_DIR}/${f}"; then
        fail "${f} does not mention v${zon_ver} (build.zig.zon .version)"
    fi
done

# Verify every CHANGELOG.md heading >= zon_ver has a matching v* git tag, unless
# its section explicitly records `No \`vX.Y.Z\` tag` (e.g. commit-only 0.22.0 and
# 0.25.0). Tagless checkouts (tarballs, shallow clones) skip via gate_skipped,
# announced in the pass summary; CI fetches tags (checkout-zig) so it runs there.
if git -C "${ROOT_DIR}" rev-parse --git-dir >/dev/null 2>&1; then
    known_tags="$(git -C "${ROOT_DIR}" tag -l 'v*')"
    if [[ -n "${known_tags}" ]]; then
        for ver in "${versions[@]}"; do
            changelog_ver_lt_set "${ver}" "${zon_ver}"
            if [[ "${changelog_lt}" -eq 0 ]]; then
                continue
            fi
            if grep -Fxq "v${ver}" <<<"${known_tags}"; then
                continue
            fi
            section="$(awk -v heading="## [${ver}] - " '
                index($0, heading) == 1 { found = 1; next }
                found && /^## / { exit }
                found { print }
            ' "${ROOT_DIR}/CHANGELOG.md")"
            if grep -Fq "No \`v${ver}\` tag" <<<"${section}"; then
                continue
            fi
            fail "CHANGELOG.md heading [${ver}] has no v${ver} tag; tag the release, correct the heading, or record under [${ver}] that no tag exists"
        done
    else
        gate_skipped "changelog/tag parity" "no v* tags in this checkout (tarball or shallow clone); heading/tag parity not checked"
    fi
else
    gate_skipped "changelog/tag parity" "not a git checkout; heading/tag parity not checked"
fi

# Every src/*.zig must be imported by src/root.zig so `zig build test` runs its
# tests (CONTRIBUTING.md); c.zig is a build module, not imported here.
gate_step "src modules in root.zig"
shopt -s nullglob
src_mods=(src/*.zig)
shopt -u nullglob
[[ "${#src_mods[@]}" -gt 0 ]] || fail "no Zig sources under src/"
missing_mods=""
for srcf in "${src_mods[@]}"; do
    base="${srcf##*/}"
    case "${base}" in
        root.zig | c.zig) continue ;;
        *)
            if ! grep -Fq "@import(\"${base}\")" src/root.zig; then
                missing_mods="${missing_mods} ${base}"
            fi
            ;;
    esac
done
if [[ -n "${missing_mods}" ]]; then
    fail "src/root.zig does not import:${missing_mods} -- zig build test will not run that file's tests (see CONTRIBUTING.md)"
fi

gate_step "vendored fuse3 hashes"
(
    cd "${ROOT_DIR}/.deps/fuse3-arm64"
    sha256sum -c SHA256SUMS
) || fail "vendored libfuse3 sha256 mismatch; refresh per .deps/fuse3-arm64/README.md"

# Keep install_libfuse3_dev.sh FUSE_DEV_VERSION equal to the vendored arm64
# libfuse3-dev .deb version (build.zig.zon carries no libfuse3 version).
gate_step "libfuse3-dev pin parity"
installer_pin="$(sed -n 's/^FUSE_DEV_VERSION="\([^"]*\)".*/\1/p' "${SCRIPTS_DIR}/install_libfuse3_dev.sh")"
[[ -n "${installer_pin}" && "${installer_pin}" != *$'\n'* ]] \
    || fail "cannot read FUSE_DEV_VERSION from scripts/install_libfuse3_dev.sh"
shopt -s nullglob
vendored_debs=("${ROOT_DIR}/.deps/fuse3-arm64"/libfuse3-dev_*_arm64.deb)
shopt -u nullglob
[[ "${#vendored_debs[@]}" -eq 1 ]] \
    || fail "expected exactly one libfuse3-dev .deb in .deps/fuse3-arm64, found ${#vendored_debs[@]}"
vendored_deb="${vendored_debs[0]}"
vendored_ver="${vendored_deb##*/libfuse3-dev_}"
vendored_ver="${vendored_ver%%_arm64.deb}"
[[ "${installer_pin}" == "${vendored_ver}" ]] \
    || fail "install_libfuse3_dev.sh pins libfuse3-dev=${installer_pin} but .deps/fuse3-arm64 carries libfuse3-dev_${vendored_ver}_arm64.deb; bump both together"

# Refuse an empty/live-archive APT_SNAPSHOT_DATE default in install_libfuse3_dev.sh
# (inventoried by scripts/sbom.py).
# shellcheck disable=SC2016 # the sed pattern names a literal ${...} in the installer line, not an expansion here
snapshot_pin="$(sed -n 's/^APT_SNAPSHOT_DATE="\${MF_APT_SNAPSHOT_DATE-\([^"]*\)}".*/\1/p' "${SCRIPTS_DIR}/install_libfuse3_dev.sh")"
[[ -n "${snapshot_pin}" && "${snapshot_pin}" != *$'\n'* ]] \
    || fail "cannot read the APT_SNAPSHOT_DATE default from scripts/install_libfuse3_dev.sh; CI must pin the apt archive snapshot"
[[ "${snapshot_pin}" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] \
    || fail "APT_SNAPSHOT_DATE default must be a pinned snapshot stamp (YYYYMMDDTHHMMSSZ), got ${snapshot_pin}; an empty value reads the live archive"

gate_step "vendored libfuse3 static-source hashes"
(
    cd "${ROOT_DIR}/.deps/libfuse3-3.16.2"
    sha256sum -c SHA256SUMS || exit 1
    # Two-way coverage: catch files added to the tree but omitted from SHA256SUMS
    # (build.zig only validates listed entries).
    listed="$(grep -c '^[0-9a-f]\{64\}' SHA256SUMS)"
    present="$(find . -type f ! -name SHA256SUMS | wc -l)"
    if [[ "${listed}" -ne "${present}" ]]; then
        echo "SHA256SUMS lists ${listed} files but the tree holds ${present}; regenerate per README.md" >&2
        exit 1
    fi
) || fail "vendored libfuse3 static-source integrity failed; refresh per .deps/libfuse3-3.16.2/README.md"

gate_step "shellcheck"
# Optional checks live in .shellcheckrc (every optional at the pinned version on;
# avoid-negated-conditions and useless-use-of-cat on). Recurse via globstar.
shopt -s globstar nullglob
sh_files=(scripts/**/*.sh)
shopt -u nullglob
[[ "${#sh_files[@]}" -gt 0 ]] || fail "no shell scripts found under scripts/"
shellcheck "${sh_files[@]}" || fail "shellcheck reported violations"

# Extract every CI `run:` step via scripts/ci_run_steps.awk and lint as bash,
# asserting extracted count == declared `run:` keys so extractor drift fails.
# External YAML vars (TAG from `env:`, GITHUB_OUTPUT/GITHUB_ENV from the runner) are
# declared with `: "${VAR:=}"` guards below, so SC2154 stays on: a future
# unassigned var in any run: step fails here instead of passing under a
# blanket SC2154 exclusion. STATIC_TEST_FLAGS is assigned by lib.sh's
# static_test_flags (sourced inside the step); --external-sources follows it.
gate_step "shellcheck (CI run steps)"
ci_shell_files=(.github/workflows/*.yml .github/actions/*/action.yml)
[[ "${#ci_shell_files[@]}" -gt 0 ]] || fail "no CI workflow or composite action files found"
ci_runs="$(awk '/^[[:space:]]*run:/ { n++ } END { print n + 0 }' "${ci_shell_files[@]}")"
[[ "${ci_runs}" -gt 0 ]] || fail "no CI run: steps found to lint"
ci_shell="$(awk -f "${SCRIPTS_DIR}/ci_run_steps.awk" "${ci_shell_files[@]}")"
ci_steps="$(awk '/^# modelfs-ci-run-step$/ { n++ } END { print n + 0 }' <<<"${ci_shell}")"
[[ "${ci_steps}" -eq "${ci_runs}" ]] \
    || fail "extracted ${ci_steps} CI run steps but the workflows declare ${ci_runs} (scripts/ci_run_steps.awk stopped matching)"
# shellcheck disable=SC2016 # the guard line is literal shell for the linted stdin, not an expansion here
printf '%s\n%s\n' ': "${TAG:=}" "${GITHUB_OUTPUT:=}" "${GITHUB_ENV:=}"' "${ci_shell}" | shellcheck --external-sources --source-path="${ROOT_DIR}" -s bash - \
    || fail "shellcheck reported violations in the CI run steps"

# Harness invariants not caught by linters: no /tmp payloads, lib.sh sourcing,
# NAS unit policy, MF_ knob registry, and .env.example parity.
gate_step "harness policy"

# Every mktemp call must target SCRATCH_DIR (avoiding tmpfs RAM payloads), except
# install_nas_backup.sh (same-fs atomic rename via dest_path) and
# run_vm_cluster_e2e.sh (/var/lib/libvirt/images). Matches any flag/arg form
# including bare `mktemp -d`; skips `for ... in ...` tool-preflight loops.
unscoped_mktemp=""
for sh in "${sh_files[@]}"; do
    # Distinguish grep rc=1 (no match) from rc>=2 (error); never mask with `|| true`.
    mktemp_rc=0
    mktemp_hits="$(grep -nE '^[^#]*\bmktemp\b' "${sh}")" || mktemp_rc=$?
    if [[ "${mktemp_rc}" -gt 1 ]]; then
        fail "the tmpfs-payload scan of ${sh} failed (rc=${mktemp_rc}); that check did not run"
    fi
    while IFS= read -r hit; do
        [[ -n "${hit}" ]] || continue
        line="${hit#*:}"
        if [[ "${line}" == for\ *\ in\ * ]]; then
            continue
        fi
        if [[ "${line}" != *SCRATCH_DIR* && "${line}" != *dest_path* \
            && "${line}" != */var/lib/libvirt/images/* ]]; then
            unscoped_mktemp="${unscoped_mktemp} ${hit}"
        fi
    done <<<"${mktemp_hits}"
done
[[ -z "${unscoped_mktemp}" ]] \
    || fail "mktemp without a SCRATCH_DIR template (tmpfs payload):${unscoped_mktemp//$'\n'/, }"

# Python tempfile calls must pass dir= (default gettempdir() is /tmp tmpfs).
# Multi-line calls are scanned to their closing paren.
unscoped_py_temp=""
shopt -s nullglob
py_files=("${SCRIPTS_DIR}"/*.py)
shopt -u nullglob
[[ "${#py_files[@]}" -gt 0 ]] \
    || fail "no Python scripts under scripts/; the tempfile scan did not run against anything"
for py in "${py_files[@]}"; do
    # Fail on non-zero awk rc so parse/read errors never look like a clean scan.
    py_rc=0
    py_hits="$(awk '
        # Read the whole file once, then walk it with an index, so a
        # multi-line call is read to its closing paren without consuming
        # the lines after it: a getline lookahead would swallow the next
        # tempfile call and miss it.
        { line[FNR] = $0 }
        END {
            i = 1
            while (i <= FNR) {
                text = line[i]
                if (text ~ /^[[:space:]]*#/) { i++; continue }
                if (text !~ /(^|[^A-Za-z0-9_])(mkdtemp|mkstemp|TemporaryDirectory|NamedTemporaryFile)\(/) { i++; continue }
                start = i
                depth = opens(text) - closes(text)
                while (depth > 0 && i < FNR) { i++; text = text " " line[i]; depth += opens(line[i]) - closes(line[i]) }
                if (text !~ /dir=/) { print FILENAME ":" start ":" line[start] }
                i++
            }
        }
        function opens(s) { return gsub(/\(/, "(", s) }
        function closes(s) { return gsub(/\)/, ")", s) }
    ' "${py}")" || py_rc=$?
    [[ "${py_rc}" -eq 0 ]] \
        || fail "the tempfile scan of ${py##*/} failed (rc=${py_rc}); the tmpfs-payload check did not run"
    [[ -z "${py_hits}" ]] || unscoped_py_temp="${unscoped_py_temp} ${py_hits}"
done
[[ -z "${unscoped_py_temp}" ]] \
    || fail "tempfile call without dir= (tmpfs payload):${unscoped_py_temp//$'\n'/, }"

# Scripts reading ROOT_DIR/SCRATCH_DIR/SCRIPTS_DIR must source lib.sh; scripts
# reading none must be explicitly listed in no_lib_sh.
no_lib_sh=(
    backup_config.sh
    check_drill_log.sh
    check_offsite.sh
    check_release_tag.sh
    dr_point_restore.sh
    dr_pool_restore.sh
    hold_monthlies.sh
    install_libfuse3_dev.sh
)
lib_sh_violations=""
unsourced=""
unnamed=""
for sh in "${sh_files[@]}"; do
    base="${sh##*/}"
    if [[ "${base}" == "lib.sh" ]]; then
        continue
    fi
    sources_lib_sh=0
    if grep -q 'lib\.sh' "${sh}"; then
        sources_lib_sh=1
    fi
    uses_lib_sh=0
    if grep -qE '(^|[^A-Za-z0-9_])(ROOT_DIR|SCRATCH_DIR|SCRIPTS_DIR)' "${sh}"; then
        uses_lib_sh=1
    fi
    listed=0
    for exempt in "${no_lib_sh[@]}"; do
        if [[ "${exempt}" == "${base}" ]]; then
            listed=1
        fi
    done
    if [[ "${uses_lib_sh}" -eq 1 && "${sources_lib_sh}" -eq 0 ]]; then
        unsourced="${unsourced} ${base}"
    fi
    if [[ "${uses_lib_sh}" -eq 0 && "${listed}" -eq 0 ]]; then
        unnamed="${unnamed} ${base}"
    fi
done
[[ -z "${unsourced}" ]] \
    || fail "scripts read ROOT_DIR/SCRATCH_DIR/SCRIPTS_DIR without sourcing lib.sh:${unsourced}"
[[ -z "${unnamed}" ]] \
    || fail "scripts using neither lib.sh nor a named exemption:${unnamed}; add the name to no_lib_sh in check.sh or source lib.sh"
for exempt in "${no_lib_sh[@]}"; do
    if [[ ! -e "${SCRIPTS_DIR}/${exempt}" ]]; then
        lib_sh_violations="${lib_sh_violations} ${exempt}"
    fi
done
[[ -z "${lib_sh_violations}" ]] \
    || fail "no_lib_sh in check.sh names scripts that no longer exist:${lib_sh_violations}"

# Enforce NAS unit + drop-in policy (nas/*.service and nas/drop-ins/*/*.conf):
# no MODELFS_* Environment= (daemon rejects unknown names), no secrets on
# ExecStart (/proc/<pid>/cmdline is world-readable), and no /tmp payloads.
# test_nas_unit_policy.sh extracts and runs the marked block verbatim against a
# scratch nas/ tree; keep the markers and only reference SCRIPTS_DIR inside.
# nas-unit-policy: scan start
shopt -s nullglob
nas_unit_files=("${SCRIPTS_DIR}"/nas/*.service "${SCRIPTS_DIR}"/nas/drop-ins/*/*.conf)
shopt -u nullglob
nas_unit_violations=""
# Fail closed if the glob matches nothing (moved nas/ or wrong SCRIPTS_DIR).
if [[ "${#nas_unit_files[@]}" -eq 0 ]]; then
    nas_unit_violations="no nas/*.service or nas/drop-ins/*/*.conf found under ${SCRIPTS_DIR}/nas"
fi
for unit in "${nas_unit_files[@]}"; do
    [[ -e "${unit}" ]] || continue
    if grep -qE '^[[:space:]]*Environment=.*MODELFS_' "${unit}"; then
        nas_unit_violations="${nas_unit_violations} ${unit#*"${SCRIPTS_DIR}"/nas/}:Environment=MODELFS_"
    fi
    if grep -qiE '^[[:space:]]*ExecStart(Post|Pre)?=.*(psk|token|secret)' "${unit}"; then
        nas_unit_violations="${nas_unit_violations} ${unit#*"${SCRIPTS_DIR}"/nas/}:secret on ExecStart"
    fi
    if grep -qE '^[[:space:]]*(Environment|ExecStart(Post|Pre)?)=.*[^A-Za-z0-9_]/tmp(/|[^A-Za-z0-9_])' "${unit}"; then
        nas_unit_violations="${nas_unit_violations} ${unit#*"${SCRIPTS_DIR}"/nas/}:/tmp payload"
    fi
done
# nas-unit-policy: scan end
[[ -z "${nas_unit_violations}" ]] \
    || fail "NAS unit policy (harness knobs stay MF_, no secret on ExecStart, no /tmp payload):${nas_unit_violations}"

# Every MF_* knob read/assigned under scripts/ must be listed in lib.sh's Environment namespaces block.
documented_mf="$(sed -n '/^# Environment namespaces/,/^$/p' "${SCRIPTS_DIR}/lib.sh" \
    | grep -oE 'MF_[A-Z0-9_]+' | sort -u)"
[[ -n "${documented_mf}" ]] \
    || fail "no MF_ member list read out of lib.sh's Environment namespaces block; the documented-knobs check did not run"
# Fail on grep errors (rc!=0) so unreadable inputs cannot look like an empty set.
mf_read_rc=0
mf_raw="$({ grep -rhoE '\$\{?MF_[A-Z0-9_]+' "${sh_files[@]}"; grep -rhoE 'MF_[A-Z0-9_]+=' "${sh_files[@]}"; } \
    | grep -oE 'MF_[A-Z0-9_]+' | sort -u)" || mf_read_rc=$?
[[ "${mf_read_rc}" -eq 0 ]] \
    || fail "the MF_ knob scan of scripts/ failed (rc=${mf_read_rc}); the documented-knobs check did not run"
read_mf="${mf_raw}"
undocumented_mf="$(comm -23 <(printf '%s\n' "${read_mf}") <(printf '%s\n' "${documented_mf}") | tr '\n' ' ')"
[[ -z "${undocumented_mf}" ]] \
    || fail "MF_ knobs read under scripts/ but absent from the lib.sh member list:${undocumented_mf}"

# Two-way parity between src/main.zig env_knobs and .env.example (daemon refuses
# unknown MODELFS_* names).
env_example="${ROOT_DIR}/.env.example"
knob_mf="$(sed -n '/^const env_knobs/,/^};/p' src/main.zig \
    | grep -oE 'MODELFS_[A-Z0-9_]+' | sort -u)"
[[ -n "${knob_mf}" ]] \
    || fail "no MODELFS_ knob read out of the env_knobs table in src/main.zig"
example_mf="$(grep -oE 'MODELFS_[A-Z0-9_]+' "${env_example}" | sort -u)"
undocumented_knob="$(comm -23 <(printf '%s\n' "${knob_mf}") <(printf '%s\n' "${example_mf}") | tr '\n' ' ')"
[[ -z "${undocumented_knob}" ]] \
    || fail "MODELFS_ knobs in env_knobs but absent from .env.example:${undocumented_knob}"
stale_knob="$(comm -13 <(printf '%s\n' "${knob_mf}") <(printf '%s\n' "${example_mf}") | tr '\n' ' ')"
[[ -z "${stale_knob}" ]] \
    || fail ".env.example documents MODELFS_ names the daemon refuses:${stale_knob}"

# Require every docs/review-guides/*.md prompt to declare its applicability gate (AGENTS.md).
gate_step "review guide applicability gates"
shopt -s nullglob
guide_files=(docs/review-guides/*.md)
shopt -u nullglob
[[ "${#guide_files[@]}" -gt 0 ]] || fail "no review guides under docs/review-guides/"
ungated_guides=""
for guide in "${guide_files[@]}"; do
    grep -qi 'applicability gate' "${guide}" \
        || ungated_guides="${ungated_guides} ${guide##*/}"
done
[[ -z "${ungated_guides}" ]] \
    || fail "review guide without an applicability gate:${ungated_guides}"

# Stub-zfs restore drill (no zfs pool here; guards against clone-onto-live / empty-snapshot regressions).
gate_step "restore drill (stub zfs)"
"${SCRIPTS_DIR}/test_dr_restore_drill.sh" || fail "restore drill stub tests failed"

# Re-verify digests and exercise unpack so extract/unpack regressions fail here, not only in aarch64 CI.
gate_step "vendored libfuse3 extract"
"${SCRIPTS_DIR}/test_extract_fuse3_arm64.sh" || fail "vendored libfuse3 extract tests failed"

# The release job is re-runnable, so the packaging step has to be too.
gate_step "release packaging rerun"
"${SCRIPTS_DIR}/test_package_release.sh" || fail "release packaging rerun tests failed"

gate_step "static test recipe"
"${SCRIPTS_DIR}/test_static_recipe.sh" || fail "static test recipe pin tests failed"

# Negative tests for the NAS unit/drop-in policy scan above.
gate_step "NAS unit policy"
"${SCRIPTS_DIR}/test_nas_unit_policy.sh" || fail "NAS unit policy tests failed"

gate_step "ruff"
# Pathless so pyproject.toml and any Python outside scripts/ are included.
ruff check || fail "ruff check reported violations"

gate_step "ruff format --check"
ruff format --check || fail "ruff format --check reported unformatted files; fix with: .venv/bin/ruff format"

gate_step "ty"
ty check || fail "ty reported errors"

gate_step "sbom"
python3 "${SCRIPTS_DIR}/sbom.py" --self-test || fail "sbom self-test failed"
python3 "${SCRIPTS_DIR}/sbom.py" --check || fail "sbom.cdx.json is out of date; regenerate with: python3 scripts/sbom.py --write"

# Slowest steps last so lint failures exit immediately; sanitize-c (-Doptimize=safe
# -Dsanitize-c=full) runs final with zero filtered/tolerated findings.
gate_step "zig build test"
zig build test || fail "zig build test failed"

gate_step "zig build test (sanitize-c)"
zig build test -Doptimize=safe -Dsanitize-c=full || fail "sanitize-c test failed"

# Flush final step timing and clear GATE_STEP_NAME so EXIT trap does not log failure.
# shellcheck disable=SC2312 # mono_now_s falls back to 0 on an unreadable /proc/uptime (see lib.sh)
final_elapsed=$(( $(mono_now_s) - GATE_STEP_START ))
if (( final_elapsed < 0 )); then
    final_elapsed=0
fi
printf '%s\t%s\tok\n' "${GATE_STEP_NAME}" "${final_elapsed}" >>"${GATE_TIMINGS_FILE}"
GATE_STEPS_OK=$((GATE_STEPS_OK + 1))
GATE_STEP_NAME=""
echo "=== All static analysis checks passed ==="
echo "gate: ${GATE_STEPS_OK} steps passed; timings in ${GATE_TIMINGS_FILE}"
if [[ -n "${GATE_SKIPPED}" ]]; then
    echo "SKIPPED (not passed):${GATE_SKIPPED} -- a green gate here is not a green full gate"
fi
