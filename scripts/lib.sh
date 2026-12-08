#!/usr/bin/env bash
# Sourced by the scripts here that use ROOT_DIR/SCRATCH_DIR (the standalone
# alarm and installer scripts run without it). Locates the project root by
# walking up for build.zig.zon, so no script hardcodes how deep below the
# root it sits, and names the one place run artifacts may be written.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
while [[ ! -f "${ROOT_DIR}/build.zig.zon" ]]; do
    if [[ "${ROOT_DIR}" == "/" || -z "${ROOT_DIR}" ]]; then
        echo "cannot find build.zig.zon above ${BASH_SOURCE[0]}" >&2
        exit 1
    fi
    _mf_parent="$(dirname "${ROOT_DIR}")"
    if [[ "${_mf_parent}" == "${ROOT_DIR}" ]]; then
        echo "cannot find build.zig.zon above ${BASH_SOURCE[0]}" >&2
        exit 1
    fi
    ROOT_DIR="${_mf_parent}"
done
unset _mf_parent

# shellcheck disable=SC2034 # used by the scripts that source this file
SCRIPTS_DIR="${ROOT_DIR}/scripts"

# Run artifacts (mount points, origins, caches, logs) go here, never /tmp:
# /tmp is tmpfs on these hosts, so a multi-gigabyte piece cache written there
# is charged to RAM and disappears on reboot. Gitignored.
# shellcheck disable=SC2034 # used by the scripts that source this file
SCRATCH_DIR="${ROOT_DIR}/.scratch"

# Environment namespaces: every MODELFS_* variable belongs to the modelfs
# binary alone, which refuses any other member of that prefix as a typo'd
# knob rather than silently dropping it. Harness knobs exported into this
# environment (test endpoints, drill paths) therefore live under MF_: an
# exported MODELFS_-spelled knob would make every modelfs invocation in these
# scripts die with "unknown environment variable" before its command ever
# ran. Current members: MF_TEST_HOST, MF_TEST_PORT (test_fault_tolerance.sh),
# MF_DRILL_LOG, MF_DRILL_LIVE, MF_DRILL_CLONE_MP, MF_DRILL_KEEP,
# MF_DRILL_MAX_SNAP_AGE, MF_DRILL_MAX_REPLICA_AGE, MF_DRILL_REPLICA,
# MF_DRILL_SCRATCH (dr_restore_drill.sh; --age-only is the hourly
# snapshot-age alarm), MF_DRILL_LOG_MAX_AGE (check_drill_log.sh),
# MF_NAS_DEST (install_nas_backup.sh), MF_OFFSITE_DATASET,
# MF_OFFSITE_MAX_AGE (check_offsite.sh), MF_RESTORE_FROM,
# MF_RESTORE_LOCAL_FROM, MF_RESTORE_MOUNTPOINT, MF_RESTORE_SHARENFS,
# MF_RESTORE_LOG (dr_pool_restore.sh), MF_POINT_DATASET, MF_POINT_LIVE,
# MF_POINT_CLONE, MF_POINT_CLONE_MP (dr_point_restore.sh),
# MF_HOTRELOAD_PORT
# (test_hot_reload.sh), MF_CLUSTER_BASE_PORT
# (run_cluster_e2e_9nodes.sh), MF_SYNCOID_SRC, MF_SYNCOID_DEST
# (nas/syncoid-models.service), MF_DRILL_DATASET (nas/modelfs-drill.service,
# nas/modelfs-snap-age.service), MF_STUB_CLONE_RACE, MF_STUB_DESTROY_FAIL,
# MF_STUB_UNMOUNT_FAIL (test_dr_restore_drill.sh's stub zfs),
# MF_APT_SNAPSHOT_DATE (install_libfuse3_dev.sh). check.sh
# compares the members read under scripts/ against this list.

# Dotted numeric compare: 0.16.1 >= 0.16.0, 3.12.4 >= 3.12, 0.15.99 < 0.16.0.
# Extra trailing components on cur count as 0 against a longer min.
version_ge() {
    awk -v cur="$1" -v min="$2" 'BEGIN {
        ncur = split(cur, c, /[^0-9]+/)
        nmin = split(min, t, /[^0-9]+/)
        for (i = 1; i <= nmin; i++) {
            ci = (i <= ncur) ? (c[i] + 0) : 0
            ti = t[i] + 0
            if (ci < ti) exit 1
            if (ci > ti) exit 0
        }
        exit 0
    }'
}

# The released version, as the changelog gate, the docs gate, and
# scripts/check_release_tag.sh read it. A manifest that names no version, or
# more than one, is a manifest the checks cannot reason about: fail by name
# rather than let a caller compare an empty string.
zon_version() {
    local v
    v="$(sed -n 's/^[[:space:]]*\.version *= *"\([^"]*\)".*/\1/p' "${ROOT_DIR}/build.zig.zon")"
    [[ -n "${v}" && "${v}" != *$'\n'* ]] || {
        echo "cannot read a single .version from ${ROOT_DIR}/build.zig.zon" >&2
        return 1
    }
    printf '%s' "${v}"
}

# The spark-node deploy ABI and the one place its cross-build flags live.
# scripts/cross_aarch64.sh builds the binary and scripts/repro_check.sh
# proves it byte-identical; both take the flags from here so the two cannot
# drift into testing a recipe the release does not ship.
CROSS_TARGET="aarch64-linux-gnu.2.39"

# The vendored arm64 libfuse3 paths cross_aarch64.sh extracts, exported as
# FUSE_INC and FUSE_LIB. Call scripts/extract_fuse3_arm64.sh first.
fuse_arm64_paths() {
    FUSE_INC="${SCRATCH_DIR}/fuse3-arm64/root/usr/include/fuse3"
    FUSE_LIB="${SCRATCH_DIR}/fuse3-arm64/lib"
}

# The spark cross-build's -D flags, as the global array
# CROSS_AARCH64_FLAGS: the same set the sparks CI job and release.yml build
# with. An array rather than printed lines so callers splice it directly and
# a failed subshell cannot be masked by a process substitution.
# shellcheck disable=SC2034 # read by the scripts that source this file
CROSS_AARCH64_FLAGS=()
cross_aarch64_flags() {
    # shellcheck disable=SC2034 # read by the callers of this function
    CROSS_AARCH64_FLAGS=(
        "-Dtarget=${CROSS_TARGET}"
        "-Doptimize=fast"
        "-Dfuse-include=${FUSE_INC}"
        "-Dfuse-lib=${FUSE_LIB}"
    )
}

# The shipped musl static recipe's -D flags, as the global arrays
# STATIC_TEST_FLAGS / STATIC_BUILD_FLAGS, set by static_test_flags /
# build_static_flags <target>: the same set the static-linux CI job,
# release.yml, and scripts/ci.sh test with, and scripts/build_static.sh
# ships. The two helpers set the identical flags (one recipe, tested then
# built), kept as two names so call sites read as test vs release build;
# an array rather than printed lines so callers splice it directly and a
# failed subshell cannot be masked by a process substitution.
# scripts/build_static.sh wraps the flags with identity checks (target,
# native machine) on its own line.
# shellcheck disable=SC2034 # read by the scripts that source this file
STATIC_TEST_FLAGS=()
static_test_flags() {
    # shellcheck disable=SC2034 # read by the callers of this function
    STATIC_TEST_FLAGS=(
        "-Dtarget=${1}"
        "-Doptimize=fast"
        "-Dfuse-static"
    )
}

# shellcheck disable=SC2034 # read by the scripts that source this file
STATIC_BUILD_FLAGS=()
build_static_flags() {
    # shellcheck disable=SC2034 # read by the callers of this function
    STATIC_BUILD_FLAGS=(
        "-Dtarget=${1}"
        "-Doptimize=fast"
        "-Dfuse-static"
    )
}

# sha256 of the official zig-x86_64-linux tarball for the
# minimum_zig_version in build.zig.zon. A version names a download, not the
# bytes behind it, so the toolchain artifact is pinned by digest and the pin
# is bumped together with minimum_zig_version. run_vm_cluster_e2e.sh
# verifies the tarball it fetches with it; scripts/sbom.py carries it as the
# zig component's hash, so an inventory consumer sees which compiler bytes
# this tree builds with. The aarch64 native gate installs the aarch64
# Linux tarball instead, so its digest is pinned beside the x86_64 one:
# otherwise an aarch64 contributor verifies a tarball this tree never
# checks, and a bumped minimum_zig_version silently leaves the native
# gate on unverified bytes.
# shellcheck disable=SC2034 # read by run_vm_cluster_e2e.sh and scripts/sbom.py
ZIG_TARBALL_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
# shellcheck disable=SC2034 # read by scripts/sbom.py
ZIG_AARCH64_TARBALL_SHA256="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795"

# Named preflight for scripts that invoke `zig build`: a missing toolchain
# otherwise dies as bash "command not found" with no pointer at setup.
require_zig() {
    local min_zig zig_ver
    min_zig="$(sed -n 's/^[[:space:]]*\.minimum_zig_version *= *"\([^"]*\)".*/\1/p' "${ROOT_DIR}/build.zig.zon")"
    if [[ -z "${min_zig}" ]]; then
        echo "cannot run: cannot read minimum_zig_version from build.zig.zon" >&2
        exit 1
    fi
    if ! command -v zig >/dev/null 2>&1; then
        echo "cannot run: zig not found on PATH (need ${min_zig} from build.zig.zon; see CONTRIBUTING.md setup for install)" >&2
        exit 1
    fi
    zig_ver="$(zig version)"
    if [[ "${zig_ver}" != "${min_zig}" ]]; then
        echo "cannot run: zig ${zig_ver} does not match minimum_zig_version ${min_zig} in build.zig.zon (install ${min_zig}; see CONTRIBUTING.md setup)" >&2
        exit 1
    fi
}

# Named preflight for harnesses that run the repo's Python CLIs. The floor
# is .python-version (exact patch, the same pin CI installs); an older
# interpreter used to die as a SyntaxError inside 3.10+ type hints. Harnesses
# only require >= that floor; scripts/check.sh pins the venv to the exact patch.
# A pinned .venv from `uv sync --frozen` wins over PATH's python3: CONTRIBUTING
# tells contributors to use .venv/bin/python3, and a distro 3.12.3 beside a
# correct 3.12.16 venv used to fail here while the gate passed.
require_python() {
    if [[ -x "${ROOT_DIR}/.venv/bin/python3" ]]; then
        export PATH="${ROOT_DIR}/.venv/bin:${PATH}"
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        echo "cannot run: python3 not found on PATH -- see CONTRIBUTING.md (setup section)" >&2
        exit 1
    fi
    local min_py py_ver
    min_py="$(tr -d '[:space:]' < "${ROOT_DIR}/.python-version")"
    if [[ -z "${min_py}" ]]; then
        echo "cannot read .python-version" >&2
        exit 1
    fi
    py_ver="$(python3 -c 'import sys; print("%d.%d.%d" % (sys.version_info[0], sys.version_info[1], sys.version_info[2]))')" || {
        echo "cannot run: python3 is not a working interpreter -- see CONTRIBUTING.md (setup section)" >&2
        exit 1
    }
    local ge_rc=0
    # shellcheck disable=SC2310 # version_ge is a pure awk compare; it never relies on set -e
    version_ge "${py_ver}" "${min_py}" && ge_rc=0 || ge_rc=$?
    if [[ "${ge_rc}" -ne 0 ]]; then
        echo "cannot run: python3 ${py_ver} is older than ${min_py} in .python-version -- see CONTRIBUTING.md (setup section)" >&2
        exit 1
    fi
}

# Usage text is read from stdin so each script keeps its own --help body.
# -h/--help prints it on stdout and exits 0; any other argument prints it
# on stderr and exits 2, so `./scripts/foo.sh --help` cannot start a build,
# a FUSE mount, or a test run.
usage_no_args() {
    local text
    text="$(cat)" || exit 1
    if [[ $# -eq 1 && ( "$1" == "-h" || "$1" == "--help" ) ]]; then
        printf '%s\n' "${text}"
        exit 0
    fi
    if [[ $# -gt 0 ]]; then
        printf '%s\n' "${text}" >&2
        exit 2
    fi
}

# FUSE-mounting harnesses call this before spawning daemons so a missing
# /dev/fuse or helper fails with a named install hint instead of nine
# "fusermount: mount failed" lines after the cluster is already half up.
require_fuse() {
    local problems=()
    if [[ ! -e /dev/fuse ]]; then
        problems+=("/dev/fuse is missing")
    fi
    if ! command -v fusermount3 >/dev/null 2>&1; then
        problems+=("no fusermount3 helper on PATH")
    fi
    if ((${#problems[@]} > 0)); then
        local joined
        joined="$(printf '%s; ' "${problems[@]}")"
        echo "cannot run: ${joined%; } -- this suite mounts a live FUSE filesystem (install fuse3 / fuse; see CONTRIBUTING.md)" >&2
        exit 1
    fi
}

# True when tar on PATH speaks the GNU dialect the build/release recipes
# need (--format/--sort/--mtime normalization for the licenses tarball,
# --null/--ignore-failed-read for the repro tree copy,
# --warning/--no-same-* for the vendored-.deb unpack). Probed by
# capability, not tar --version text (GNU and BusyBox phrasing differ) or
# OS name: BusyBox tar, the default tar on the musl/Alpine hosts the
# shipped static binaries run on, rejects every one of these flags and
# used to die mid-recipe with usage text. Exits 1 by name, like
# require_zig/require_fuse, so --help handling above the call site is
# unaffected.
require_gnu_tar() {
    if ! command -v tar >/dev/null 2>&1; then
        echo "cannot run: tar not found on PATH (need GNU tar; see CONTRIBUTING.md setup)" >&2
        exit 1
    fi
    if ! tar --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=0644 -cf /dev/null -T /dev/null >/dev/null 2>&1; then
        echo "cannot run: tar on PATH lacks GNU options (--format/--sort/--mtime); install GNU tar (see CONTRIBUTING.md setup)" >&2
        exit 1
    fi
    if ! tar --null --ignore-failed-read -T /dev/null -cf /dev/null >/dev/null 2>&1; then
        echo "cannot run: tar on PATH lacks GNU options (--null/--ignore-failed-read); install GNU tar (see CONTRIBUTING.md setup)" >&2
        exit 1
    fi
    if ! tar --warning=no-unknown-keyword --no-same-owner --no-same-permissions -cf /dev/null -T /dev/null >/dev/null 2>&1; then
        echo "cannot run: tar on PATH lacks GNU options (--warning/--no-same-*); install GNU tar (see CONTRIBUTING.md setup)" >&2
        exit 1
    fi
}

# Release and repro recipes need more than GNU tar: gzip -n (no name or
# timestamp in the stream), sha256sum, cmp, and od are coreutils-class
# tools BusyBox/BSD variants lack or spell differently (BusyBox dd has no
# status=none; BusyBox sha256sum exists but coreutils is what CI pins).
# Probed by capability so a missing tool fails by name before any work,
# like require_gnu_tar, instead of a bare "command not found" mid-recipe.
# Callers that only need one tool keep their own command -v probe.
require_gnu_tools() {
    local tool
    for tool in gzip sha256sum cmp od; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            echo "cannot run: ${tool} not found on PATH (need GNU coreutils/gzip; see CONTRIBUTING.md setup)" >&2
            exit 1
        fi
    done
    if ! gzip -n -c /dev/null >/dev/null 2>&1; then
        echo "cannot run: gzip on PATH lacks -n (no name/timestamp); install GNU gzip" >&2
        exit 1
    fi
    if ! printf '' | sha256sum >/dev/null 2>&1; then
        echo "cannot run: sha256sum on PATH does not hash stdin; install GNU coreutils" >&2
        exit 1
    fi
}

# Harnesses generate fixtures with coreutils dd status=none, which
# BusyBox dd rejects. Probe the capability once so a BusyBox host fails
# by name instead of dying mid-fixture with usage text.
require_gnu_dd() {
    if ! command -v dd >/dev/null 2>&1; then
        echo "cannot run: dd not found on PATH (need GNU coreutils dd; see CONTRIBUTING.md setup)" >&2
        exit 1
    fi
    if ! dd if=/dev/zero of=/dev/null bs=1 count=1 status=none >/dev/null 2>&1; then
        echo "cannot run: dd on PATH lacks status=none; install GNU coreutils" >&2
        exit 1
    fi
}

# True when path is a 64-bit little-endian ELF with e_machine EM_AARCH64.
# Reads header bytes via POSIX od instead of file(1) text, which changes
# across GNU file versions, locales, and busybox. Does not rely on set -e
# (callers use the status in &&/||).
assert_aarch64_elf() {
    local bin="$1" ident machine
    ident="$(od -An -t x1 -N 6 "${bin}")" || return 1
    ident="${ident//[[:space:]]/}"
    ident="$(printf '%s' "${ident}" | tr '[:upper:]' '[:lower:]')"
    machine="$(od -An -t x1 -N 2 -j 18 "${bin}")" || return 1
    machine="${machine//[[:space:]]/}"
    machine="$(printf '%s' "${machine}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${ident}" != "7f454c460201" ]]; then
        echo "not a 64-bit little-endian ELF: ${bin} (e_ident ${ident})" >&2
        return 1
    fi
    if [[ "${machine}" != "b700" ]]; then
        echo "not ARM aarch64 (e_machine ${machine}, want b700): ${bin}" >&2
        return 1
    fi
    return 0
}

# True when path is a fully static 64-bit little-endian ELF of the given
# machine ("3e00" = x86-64, "b700" = aarch64): ET_DYN (static-PIE, the
# release binaries keep ASLR), a program header table with no PT_INTERP, a
# dynamic table with no DT_NEEDED, eager binding (DT_BIND_NOW or DF_BIND_NOW
# in DT_FLAGS, plus DF_1_NOW in DT_FLAGS_1) and DF_1_PIE in DT_FLAGS_1 --
# the same full-RELRO/PIE assertions checkHardenedElf (src/elf_check.zig)
# runs on the host-linked binary, so the static release binaries this
# verifier alone gates cannot ship lazy binding or a non-PIE ET_DYN -- a
# PT_GNU_RELRO entry, and a PT_GNU_STACK whose flags are RW
# (non-executable). Reads raw header bytes (POSIX od) like
# assert_aarch64_elf, not file(1) text. Does not rely on set -e (callers
# use the status in &&/||).
assert_static_elf() {
    local bin="$1" machine_want="$2"
    local ident etype machine phoff phentsize phnum i off ptype pflags saw_relro=0 saw_interp=0 saw_dyn=0 saw_stack=0 saw_bindnow=0 saw_pie=0 dyn_off dtag dval
    ident="$(od -An -t x1 -N 6 "${bin}")" || return 1
    ident="$(printf '%s' "${ident}" | tr -d '[:space:]')"
    if [[ "${ident}" != "7f454c460201" ]]; then
        echo "not a 64-bit little-endian ELF: ${bin} (e_ident ${ident})" >&2
        return 1
    fi
    etype="$(od -An -t x1 -N 2 -j 16 "${bin}")" || return 1
    etype="$(printf '%s' "${etype}" | tr -d '[:space:]')"
    if [[ "${etype}" != "0300" ]]; then
        echo "not ET_DYN static-PIE: ${bin} (e_type ${etype})" >&2
        return 1
    fi
    machine="$(od -An -t x1 -N 2 -j 18 "${bin}")" || return 1
    machine="$(printf '%s' "${machine}" | tr -d '[:space:]')"
    if [[ "${machine}" != "${machine_want}" ]]; then
        echo "wrong machine (e_machine ${machine}, want ${machine_want}): ${bin}" >&2
        return 1
    fi
    phoff="$(od -An -t u8 -j 32 -N 8 "${bin}")" || return 1
    phoff="${phoff//[[:space:]]/}"
    phentsize="$(od -An -t u2 -j 54 -N 2 "${bin}")" || return 1
    phentsize="${phentsize//[[:space:]]/}"
    phnum="$(od -An -t u2 -j 56 -N 2 "${bin}")" || return 1
    phnum="${phnum//[[:space:]]/}"
    for ((i = 0; i < phnum; i++)); do
        off=$(( phoff + i * phentsize ))
        ptype="$(od -An -t x1 -j "${off}" -N 4 "${bin}")" || return 1
        ptype="$(printf '%s' "${ptype}" | tr -d '[:space:]')"
        case "${ptype}" in
            03000000) saw_interp=1 ;;
            52e57464) saw_relro=1 ;;
            51e57464)
                # PT_GNU_STACK. p_flags is the little-endian u32 at +4, so
                # its low byte, which holds PF_X in bit 0, is the first
                # byte od prints. An executable stack starts with an odd
                # nibble; matching the last byte would read the high byte,
                # which is zero for every real flag combination.
                saw_stack=1
                pflags="$(od -An -t x1 -j $(( off + 4 )) -N 1 "${bin}")" || return 1
                pflags="$(printf '%s' "${pflags}" | tr -d '[:space:]')"
                case "${pflags}" in
                    00|02|04|06|08|0a|0c|0e) ;;
                    *)
                        echo "executable stack: PT_GNU_STACK flags ${pflags} (want RW, no PF_X): ${bin}" >&2
                        return 1
                        ;;
                esac
                ;;
            02000000)
                saw_dyn=1
                dyn_off="$(od -An -t u8 -j $(( off + 8 )) -N 8 "${bin}")" || return 1
                dyn_off="${dyn_off//[[:space:]]/}"
                ;;
            *) ;;
        esac
    done
    if [[ ${saw_interp} -ne 0 ]]; then
        echo "not static: PT_INTERP present (dynamically linked) : ${bin}" >&2
        return 1
    fi
    if [[ ${saw_dyn} -eq 0 ]]; then
        echo "no PT_DYNAMIC; cannot verify no DT_NEEDED: ${bin}" >&2
        return 1
    fi
    if [[ ${saw_relro} -eq 0 ]]; then
        echo "static ELF without PT_GNU_RELRO: ${bin}" >&2
        return 1
    fi
    if [[ ${saw_stack} -eq 0 ]]; then
        echo "static ELF without PT_GNU_STACK: ${bin}" >&2
        return 1
    fi
    # The dynamic table holds 16-byte entries (d_tag, d_val) and ends at
    # DT_NULL (0). DT_NEEDED is tag 1; a static binary must name no library.
    # DT_BIND_NOW is tag 24; DT_FLAGS is tag 30 (DF_BIND_NOW = 0x8) and
    # DT_FLAGS_1 is tag 0x6ffffffb (DF_1_NOW = 0x1, DF_1_PIE = 0x08000000).
    # Values are read unsigned decimal from od -t u8, so the flag tests are
    # arithmetic on the same integers elf_check.zig masks.
    for ((i = 0; i < 4096; i++)); do
        dtag="$(od -An -t u8 -j $(( dyn_off + i * 16 )) -N 8 "${bin}")" || return 1
        dtag="${dtag//[[:space:]]/}"
        [[ "${dtag}" == "0" ]] && break
        dval="$(od -An -t u8 -j $(( dyn_off + i * 16 + 8 )) -N 8 "${bin}")" || return 1
        dval="${dval//[[:space:]]/}"
        if [[ "${dtag}" == "1" ]]; then
            echo "not static: DT_NEEDED present in the dynamic table: ${bin}" >&2
            return 1
        elif [[ "${dtag}" == "24" ]]; then
            saw_bindnow=1
        elif [[ "${dtag}" == "30" ]]; then
            (( (dval & 8) != 0 )) && saw_bindnow=1
        elif [[ "${dtag}" == "1879048187" ]]; then
            (( (dval & 1) != 0 )) && saw_bindnow=1
            (( (dval & 134217728) != 0 )) && saw_pie=1
        fi
    done
    if [[ "${dtag:-}" != "0" ]]; then
        echo "dynamic table has no DT_NULL within 4096 entries: ${bin}" >&2
        return 1
    fi
    if [[ ${saw_bindnow} -eq 0 ]]; then
        echo "static ELF without eager binding (DT_BIND_NOW/DF_BIND_NOW): ${bin}" >&2
        return 1
    fi
    if [[ ${saw_pie} -eq 0 ]]; then
        echo "static ELF without DF_1_PIE (not a PIE): ${bin}" >&2
        return 1
    fi
    return 0 # checked
}

# Whole monotonic seconds from /proc/uptime (CLOCK_BOOTTIME: advances
# across suspend, immune to NTP steps and admin clock sets). Harness
# deadlines are durations, not wall instants: bash SECONDS and date +%s
# both track the wall clock, so a backward step during a poll loop
# pushes the deadline past its budget (the loop then hangs until an
# outer timeout) and a forward step fails it at once. The dr_* scripts
# already read /proc/uptime for RTO the same way.
mono_now_s() {
    local up
    # shellcheck disable=SC2312 # /proc/uptime always yields a value; an awk/cut failure surfaces as an empty sample below
    up="$(awk '{print $1}' /proc/uptime | cut -d. -f1)" || true
    printf '%s\n' "${up:-0}"
}

mono_deadline_s() {
    local now
    now="$(mono_now_s)"
    printf '%s\n' $(( now + $1 ))
}

mono_deadline_passed() {
    local now
    now="$(mono_now_s)"
    (( now >= $1 ))
}
