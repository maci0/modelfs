#!/usr/bin/env bash
# Shared helper library for scripts using ROOT_DIR/SCRATCH_DIR (standalone alarm/installer
# scripts omit it). Resolves ROOT_DIR by walking up to build.zig.zon.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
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

# Gitignored on-disk scratch dir for run artifacts (never /tmp tmpfs, which charges caches to RAM).
# shellcheck disable=SC2034 # used by the scripts that source this file
SCRATCH_DIR="${ROOT_DIR}/.scratch"

# Environment namespaces: MODELFS_* belongs solely to modelfs (unknown names abort
# startup); harness knobs use MF_* (checked against this list by check.sh):
# test_fault_tolerance.sh: MF_TEST_HOST, MF_TEST_PORT;
# dr_restore_drill.sh (--age-only hourly alarm): MF_DRILL_LOG, MF_DRILL_LIVE,
#   MF_DRILL_CLONE_MP, MF_DRILL_KEEP, MF_DRILL_MAX_SNAP_AGE,
#   MF_DRILL_MAX_REPLICA_AGE, MF_DRILL_REPLICA, MF_DRILL_SCRATCH;
# check_drill_log.sh: MF_DRILL_LOG_MAX_AGE; install_nas_backup.sh: MF_NAS_DEST;
# check_offsite.sh: MF_OFFSITE_DATASET, MF_OFFSITE_MAX_AGE;
# dr_pool_restore.sh: MF_RESTORE_FROM, MF_RESTORE_LOCAL_FROM,
#   MF_RESTORE_MOUNTPOINT, MF_RESTORE_SHARENFS, MF_RESTORE_LOG;
# dr_point_restore.sh: MF_POINT_DATASET, MF_POINT_LIVE, MF_POINT_CLONE, MF_POINT_CLONE_MP;
# test_hot_reload.sh: MF_HOTRELOAD_PORT; run_cluster_e2e_9nodes.sh: MF_CLUSTER_BASE_PORT;
# nas/syncoid-models.service: MF_SYNCOID_SRC, MF_SYNCOID_DEST;
# nas/modelfs-drill.service, nas/modelfs-snap-age.service: MF_DRILL_DATASET;
# test_dr_restore_drill.sh (stub zfs): MF_STUB_CLONE_RACE, MF_STUB_DESTROY_FAIL, MF_STUB_UNMOUNT_FAIL;
# install_libfuse3_dev.sh: MF_APT_SNAPSHOT_DATE.

# Validate SOURCE_DATE_EPOCH (whole seconds) and pin it when unset, so a
# malformed value fails fast instead of being silently dropped by zig/tar
# into a non-reproducible build. Shipped recipes pin 1704067200 (2024-01-01).
require_epoch() {
    if [[ -n "${SOURCE_DATE_EPOCH:-}" && ! "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
        echo "SOURCE_DATE_EPOCH must be a whole number of seconds, got '${SOURCE_DATE_EPOCH}'" >&2
        exit 1
    fi
    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"
}

# Dotted numeric compare (cur >= min); missing trailing components in cur default to 0.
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

# Read single .version from build.zig.zon (used by check.sh and check_release_tag.sh); fail on missing/duplicate.
zon_version() {
    local v
    v="$(sed -n 's/^[[:space:]]*\.version *= *"\([^"]*\)".*/\1/p' "${ROOT_DIR}/build.zig.zon")"
    [[ -n "${v}" && "${v}" != *$'\n'* ]] || {
        echo "cannot read a single .version from ${ROOT_DIR}/build.zig.zon" >&2
        return 1
    }
    printf '%s' "${v}"
}

# Spark deploy ABI shared by cross_aarch64.sh and repro_check.sh so build and repro stay identical.
# The .2.39 glibc floor is the spark fleet's minimum; build.zig refuses other targets.
CROSS_TARGET="aarch64-linux-gnu.2.39"

# Extracted arm64 libfuse3 paths (FUSE_INC, FUSE_LIB); call scripts/extract_fuse3_arm64.sh first.
fuse_arm64_paths() {
    FUSE_INC="${SCRATCH_DIR}/fuse3-arm64/root/usr/include/fuse3"
    FUSE_LIB="${SCRATCH_DIR}/fuse3-arm64/lib"
}

# Spark cross-build -D flags in CROSS_AARCH64_FLAGS (shared by sparks CI/release.yml; array avoids subshell masking).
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

# Shipped musl static -D flags in STATIC_TEST_FLAGS / STATIC_BUILD_FLAGS (identical
# recipe shared by static-linux CI, release.yml, ci.sh, build_static.sh; two names
# distinguish test vs build, arrays avoid subshell masking).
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

# SHA-256 digests of official x86_64 and aarch64 Linux Zig tarballs for
# build.zig.zon minimum_zig_version (bump together). Verified by
# run_vm_cluster_e2e.sh (x86_64) and emitted by scripts/sbom.py (both).
# shellcheck disable=SC2034 # read by run_vm_cluster_e2e.sh and scripts/sbom.py
ZIG_TARBALL_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
# shellcheck disable=SC2034 # read by scripts/sbom.py
ZIG_AARCH64_TARBALL_SHA256="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795"

# Pin SOURCE_DATE_EPOCH for shipped `zig build` recipes (default 1704067200,
# overridable but validated): Zig 0.17 ignores a malformed value and falls back
# to wall clock, so `abc` would ship a non-reproducible binary silently.
# package_release.sh applies the same whole-number refusal to tar --mtime.
pin_source_date_epoch() {
    if [[ -n "${SOURCE_DATE_EPOCH:-}" && ! "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
        echo "cannot run: SOURCE_DATE_EPOCH must be a whole number of seconds, got '${SOURCE_DATE_EPOCH}'" >&2
        exit 1
    fi
    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"
}

# Pin Zig caches to this tree so shipped builds never read or write the ambient
# ~/.cache/zig (repro_check.sh isolates per leg; shipped recipes use one
# tree-local cache). Exported for every `zig build` caller via require_zig.
# Variables, not literals, so a sourced copy in a copied tree stays tree-local.
pin_zig_caches() {
    export ZIG_LOCAL_CACHE_DIR="${ROOT_DIR}/.zig-cache"
    export ZIG_GLOBAL_CACHE_DIR="${ROOT_DIR}/.zig-global-cache"
}

# Pin SOURCE_DATE_EPOCH for reproducible Zig builds: Zig 0.17 embeds a
# wall-clock build timestamp when it is unset, so every `zig build` caller
# gets the fixed default (overridable, malformed refused) via require_zig.
# repro_check.sh varies it per leg on top of this pin. Standalone so
# zig-less jobs (release.yml publish) can pin it too.
pin_source_date_epoch() {
    if [[ -n "${SOURCE_DATE_EPOCH:-}" && ! "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
        echo "cannot run: SOURCE_DATE_EPOCH must be a whole number of seconds, got '${SOURCE_DATE_EPOCH}'" >&2
        exit 1
    fi
    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"
}

# Preflight for scripts running `zig build`; enforces exact minimum_zig_version match.
require_zig() {
    pin_zig_caches
    pin_source_date_epoch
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

# Preflight for Python harnesses: prefers .venv/bin/python3 over PATH and requires
# >= .python-version (check.sh enforces exact patch).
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

# Read usage text from stdin: -h/--help prints to stdout (exit 0); any other args
# print to stderr (exit 2) so bad invocations cannot start mounts/builds.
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

# Preflight for FUSE harnesses: verify /dev/fuse and fusermount3 before spawning daemons.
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

# Probe GNU tar capabilities needed by release/repro/unpack recipes
# (--format/--sort/--mtime, --null/--ignore-failed-read, --warning/--no-same-*);
# probes flags directly rather than --version to reject BusyBox tar cleanly.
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

# Probe GNU od capabilities for ELF header checks (assert_aarch64_elf/assert_static_elf):
# `-An -t x1|u2|u8 -j OFFSET -N BYTES` (BusyBox od lacks -j/-N and the u2/u8 types).
# Probe by reading bytes rather than --version to reject BusyBox/BSD od cleanly.
require_gnu_od() {
    if ! command -v od >/dev/null 2>&1; then
        echo "cannot run: od not found on PATH (need GNU coreutils od; see CONTRIBUTING.md setup)" >&2
        exit 1
    fi
    local probe
    # shellcheck disable=SC2312 # probe reads stdin; non-GNU od failure surfaces as empty probe below
    probe="$(printf '\177ELF\300\000\000\000\000\000' | od -An -t x1 -N 4 - 2>/dev/null | tr -d '[:space:]')" || probe=""
    if [[ "${probe}" != "7f454c46" ]]; then
        echo "cannot run: od on PATH lacks GNU options (-An -t x1 -N; got '${probe:-}'); install GNU coreutils" >&2
        exit 1
    fi
    # shellcheck disable=SC2312 # probe reads stdin; non-GNU od failure surfaces as empty probe below
    probe="$(printf '\001\002\003\004\005\006\007\010' | od -An -t x1 -j 4 -N 4 - 2>/dev/null | tr -d '[:space:]')" || probe=""
    if [[ "${probe}" != "05060708" ]]; then
        echo "cannot run: od on PATH lacks GNU options (-j skip; got '${probe:-}'); install GNU coreutils" >&2
        exit 1
    fi
    # shellcheck disable=SC2312 # probe reads stdin; non-GNU od failure surfaces as empty probe below
    probe="$(printf '\001\002\003\004\005\006\007\010' | od -An -t u8 -N 8 - 2>/dev/null | tr -d '[:space:]')" || probe=""
    # u8 prints a host-endian integer; accept either byte order (value or byte-reversed).
    if [[ "${probe}" != "72623859790382848" && "${probe}" != "578437695752307201" ]]; then
        echo "cannot run: od on PATH lacks GNU options (-t u8; got '${probe:-}'); install GNU coreutils" >&2
        exit 1
    fi
    # shellcheck disable=SC2312 # probe reads stdin; non-GNU od failure surfaces as empty probe below
    probe="$(printf '\001\002\003\004' | od -An -t u2 -N 4 - 2>/dev/null | tr -d '[:space:]')" || probe=""
    if [[ -z "${probe}" ]]; then
        echo "cannot run: od on PATH lacks GNU options (-t u2); install GNU coreutils" >&2
        exit 1
    fi
}

# Probe coreutils/GNU gzip capabilities for release/repro recipes: gzip -n
# (deterministic header), stdin sha256sum, cmp, and od.
require_gnu_tools() {
    require_gnu_od
    local tool
    for tool in gzip sha256sum cmp; do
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

# Probe GNU dd status=none (BusyBox dd rejects it) before generating fixtures.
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

# Print the unsigned little-endian integer of $3 bytes at offset $2 in file $1.
# Assembles `od -t x1` bytes explicitly: `od -t u8/u2` decodes in host byte
# order, so a big-endian host misreads every little-endian ELF field.
elf_le_uint() {
    local file="$1" off="$2" n="$3" hex byte i val=0
    hex="$(od -An -t x1 -j "${off}" -N "${n}" "${file}")" || return 1
    hex="${hex//[[:space:]]/}"
    hex="$(printf '%s' "${hex}" | tr '[:upper:]' '[:lower:]')"
    [[ "${#hex}" -eq $(( 2 * n )) ]] || return 1
    for ((i = 0; i < n; i++)); do
        byte="${hex:$(( 2 * i )):2}"
        val=$(( val + ((16#${byte}) << (8 * i)) ))
    done
    printf '%s\n' "${val}"
}

# Return 0 if $1 is a 64-bit LE ELF with EM_AARCH64 (raw `od -t x1` bytes via
# `elf_le_uint`, not file(1)); safe under &&/|| without set -e.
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

# Return 0 if $1 is a static-PIE 64-bit LE ELF for machine $2 ("3e00"=x86-64,
# "b700"=aarch64): ET_DYN, no PT_INTERP/DT_NEEDED, PT_GNU_RELRO, non-exec
# PT_GNU_STACK, eager binding (DT_BIND_NOW/DF_BIND_NOW/DF_1_NOW), and DF_1_PIE
# (mirrors checkHardenedElf in src/elf_check.zig). Uses od; safe under &&/||.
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
    phoff="$(elf_le_uint "${bin}" 32 8)" || return 1
    phentsize="$(elf_le_uint "${bin}" 54 2)" || return 1
    phnum="$(elf_le_uint "${bin}" 56 2)" || return 1
    for ((i = 0; i < phnum; i++)); do
        off=$(( phoff + i * phentsize ))
        ptype="$(od -An -t x1 -j "${off}" -N 4 "${bin}")" || return 1
        ptype="$(printf '%s' "${ptype}" | tr -d '[:space:]')"
        case "${ptype}" in
            03000000) saw_interp=1 ;;
            52e57464) saw_relro=1 ;;
            51e57464)
                # PT_GNU_STACK: LE u32 p_flags at +4; low byte at +4 holds PF_X
                # (bit 0), so even low byte => non-executable stack.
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
                dyn_off="$(elf_le_uint "${bin}" $(( off + 8 )) 8)" || return 1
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
    # 16-byte Elf64_Dyn entries (d_tag, d_val) ending at DT_NULL (0):
    # DT_NEEDED=1 (forbidden), DT_BIND_NOW=24, DT_FLAGS=30 (DF_BIND_NOW=0x8),
    # DT_FLAGS_1=0x6ffffffb (DF_1_NOW=0x1, DF_1_PIE=0x08000000).
    for ((i = 0; i < 4096; i++)); do
        dtag="$(elf_le_uint "${bin}" $(( dyn_off + i * 16 )) 8)" || return 1
        [[ "${dtag}" == "0" ]] && break
        dval="$(elf_le_uint "${bin}" $(( dyn_off + i * 16 + 8 )) 8)" || return 1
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

# Whole monotonic seconds from /proc/uptime (CLOCK_BOOTTIME; immune to NTP/clock
# steps, unlike wall-clock SECONDS / date +%s). Matches dr_* RTO timing.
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
