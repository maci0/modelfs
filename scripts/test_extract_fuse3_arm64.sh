#!/usr/bin/env bash
# Pin extract_fuse3_arm64.sh hermeticity: SHA256SUMS digests match, stale files do not
# survive, and header/library layout for scripts/cross_aarch64.sh exists.
set -euo pipefail
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "${ROOT_DIR}"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

usage_no_args "$@" <<'EOF'
Usage: ./scripts/test_extract_fuse3_arm64.sh

Hermeticity checks for the vendored arm64 libfuse3 extractor.
EOF

OUT="${SCRATCH_DIR}/extract-fuse3-test"
rm -rf "${OUT}"
mkdir -p "${OUT}/root/leftover-from-previous-extract"
echo stale >"${OUT}/root/STALE"
echo stale >"${OUT}/root/leftover-from-previous-extract/STALE"

"${SCRIPTS_DIR}/extract_fuse3_arm64.sh" --out "${OUT}"

[[ ! -e "${OUT}/root/STALE" ]] || fail "stale file survived extract into ${OUT}/root"
[[ ! -e "${OUT}/root/leftover-from-previous-extract" ]] || fail "stale directory survived extract into ${OUT}/root"
[[ -f "${OUT}/root/usr/include/fuse3/fuse.h" ]] || fail "missing fuse.h after extract"
[[ -L "${OUT}/lib/libfuse3.so" ]] || fail "missing libfuse3.so linker symlink"
[[ -L "${OUT}/lib/libfuse3.so.3" ]] || fail "missing libfuse3.so.3 soname symlink"
# -e follows symlinks (-L accepts dangling links from stale soname targets).
[[ -e "${OUT}/lib/libfuse3.so" ]] || fail "dangling libfuse3.so linker symlink"
[[ -e "${OUT}/lib/libfuse3.so.3" ]] || fail "dangling libfuse3.so.3 soname symlink"

tool_path="${OUT}/tools-without-zstd"
missing_out="${OUT}/missing-tools"
mkdir -p "${tool_path}" "${missing_out}/root"
for tool in bash dirname sha256sum mkdir rm mktemp tar awk; do
    tool_bin="$(command -v "${tool}")"
    ln -s "${tool_bin}" "${tool_path}/${tool}"
done
tool_bin="$(type -P true)"
ln -s "${tool_bin}" "${tool_path}/ar"
printf 'preserve previous extract\n' >"${missing_out}/root/KEEP"
rc=0
PATH="${tool_path}" "${SCRIPTS_DIR}/extract_fuse3_arm64.sh" --out "${missing_out}" >"${OUT}/missing-tools.log" 2>&1 || rc=$?
[[ "${rc}" -eq 1 ]] || fail "missing zstd exited ${rc}, want 1"
output="$(cat "${OUT}/missing-tools.log")"
[[ "${output}" == *"need dpkg-deb, or binutils ar plus tar and zstd"* ]] || fail "missing zstd did not name the required tools: ${output}"
[[ -f "${missing_out}/root/KEEP" ]] || fail "missing tools destroyed the previous extract"
rm -rf "${tool_path}" "${missing_out}" "${OUT}/missing-tools.log"

echo "=== extract_fuse3_arm64 hermetic extract ok ==="

# Exercise assert_aarch64_elf (byte-level ELF machine gate used by cross_aarch64.sh).
echo "=== aarch64 ELF header check ==="
elf_ok="${OUT}/fake-aarch64"
elf_x86="${OUT}/fake-x86_64"
elf_be="${OUT}/fake-be"
# 20-byte ELF prefix: magic, EI_CLASS, EI_DATA, pad to e_machine at 18.
printf '\177ELF\002\001\000\000\000\000\000\000\000\000\000\000\000\000\267\000' >"${elf_ok}"
printf '\177ELF\002\001\000\000\000\000\000\000\000\000\000\000\000\000\076\000' >"${elf_x86}"
printf '\177ELF\002\002\000\000\000\000\000\000\000\000\000\000\000\000\000\267' >"${elf_be}"
# shellcheck disable=SC2310 # assert_aarch64_elf returns explicitly, never relies on set -e
assert_aarch64_elf "${elf_ok}" && ok_rc=0 || ok_rc=$?
[[ "${ok_rc}" -eq 0 ]] || fail "assert_aarch64_elf rejected a 64-bit LE aarch64 header"
# shellcheck disable=SC2310 # assert_aarch64_elf returns explicitly, never relies on set -e
assert_aarch64_elf "${elf_x86}" 2>/dev/null && x86_rc=0 || x86_rc=$?
[[ "${x86_rc}" -ne 0 ]] || fail "assert_aarch64_elf accepted an x86_64 e_machine"
# shellcheck disable=SC2310 # assert_aarch64_elf returns explicitly, never relies on set -e
assert_aarch64_elf "${elf_be}" 2>/dev/null && be_rc=0 || be_rc=$?
[[ "${be_rc}" -ne 0 ]] || fail "assert_aarch64_elf accepted a big-endian ELF ident"
echo "=== aarch64 ELF header check ok ==="

# Exercise assert_static_elf (used by build_static.sh), including PT_GNU_STACK enforcement.
echo "=== static ELF header check ==="
static_dir="${OUT}/static-elf"
mkdir -p "${static_dir}"
# Synthetic ELF64 ET_DYN EM_X86_64 fixtures: good (RW stack + full RELRO/PIE), ok (RWE stack),
# nostack (no PT_GNU_STACK), nobindnow (no BIND_NOW), nopie (no DF_1_PIE). Holds static
# releases to checkHardenedElf's full-RELRO/PIE/NX-stack bar.
python3 - "${static_dir}" <<'PY'
import struct
import sys
from pathlib import Path

dest = Path(sys.argv[1])
PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 2, 0x6474E551, 0x6474E552
PF_R, PF_W, PF_X = 4, 2, 1
DT_FLAGS, DT_FLAGS_1, DT_NULL = 30, 0x6FFFFFFB, 0
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000


def image(phnum: int, stack_flags: int, dyn_entries: list[tuple[int, int]]) -> bytes:
    phoff, phentsize = 64, 56
    dyn_off = phoff + 3 * phentsize
    elf = bytearray(dyn_off + 16 * len(dyn_entries))
    elf[0:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", elf, 16, 3, 0x3E, 1, 0, phoff, 0, 0, 64, phentsize, phnum, 0, 0, 0)

    def phdr(index: int, p_type: int, p_flags: int, p_offset: int, p_filesz: int) -> None:
        struct.pack_into("<IIQQQQQQ", elf, phoff + index * phentsize, p_type, p_flags, p_offset, p_offset, p_offset, p_filesz, p_filesz, 8)

    phdr(0, PT_GNU_RELRO, PF_R, 0, 0)
    phdr(1, PT_DYNAMIC, PF_R | PF_W, dyn_off, 16 * len(dyn_entries))
    if phnum > 2:
        phdr(2, PT_GNU_STACK, stack_flags, 0, 0)
    for i, (tag, val) in enumerate(dyn_entries):
        struct.pack_into("<QQ", elf, dyn_off + i * 16, tag, val)
    return bytes(elf)


hardened = [(DT_FLAGS, DF_BIND_NOW), (DT_FLAGS_1, DF_1_NOW | DF_1_PIE), (DT_NULL, 0)]
(dest / "good").write_bytes(image(3, PF_R | PF_W, hardened))
(dest / "ok").write_bytes(image(3, PF_R | PF_W | PF_X, hardened))
(dest / "nostack").write_bytes(image(2, 0, hardened))
(dest / "nobindnow").write_bytes(image(3, PF_R | PF_W, [(DT_FLAGS_1, DF_1_PIE), (DT_NULL, 0)]))
(dest / "nopie").write_bytes(image(3, PF_R | PF_W, [(DT_FLAGS, DF_BIND_NOW), (DT_NULL, 0)]))
PY
# shellcheck disable=SC2310 # assert_static_elf returns explicitly, never relies on set -e
assert_static_elf "${static_dir}/good" 3e00 && static_ok_rc=0 || static_ok_rc=$?
[[ "${static_ok_rc}" -eq 0 ]] || fail "assert_static_elf rejected a static-PIE with a non-executable stack"
# shellcheck disable=SC2310 # assert_static_elf returns explicitly, never relies on set -e
assert_static_elf "${static_dir}/ok" 3e00 >"${static_dir}/exec.log" 2>&1 && static_exec_rc=0 || static_exec_rc=$?
[[ "${static_exec_rc}" -ne 0 ]] || fail "assert_static_elf accepted an executable PT_GNU_STACK"
exec_log="$(cat "${static_dir}/exec.log")"
grep -q 'executable stack' <<<"${exec_log}" \
    || fail "an executable stack was not named: ${exec_log}"
# shellcheck disable=SC2310 # assert_static_elf returns explicitly, never relies on set -e
assert_static_elf "${static_dir}/nostack" 3e00 >"${static_dir}/nostack.log" 2>&1 && static_nostack_rc=0 || static_nostack_rc=$?
[[ "${static_nostack_rc}" -ne 0 ]] || fail "assert_static_elf accepted an image with no PT_GNU_STACK"
nostack_log="$(cat "${static_dir}/nostack.log")"
grep -q 'without PT_GNU_STACK' <<<"${nostack_log}" \
    || fail "a missing stack segment was not named: ${nostack_log}"
# shellcheck disable=SC2310 # assert_static_elf returns explicitly, never relies on set -e
assert_static_elf "${static_dir}/nobindnow" 3e00 >"${static_dir}/nobindnow.log" 2>&1 && nobind_rc=0 || nobind_rc=$?
[[ "${nobind_rc}" -ne 0 ]] || fail "assert_static_elf accepted a lazy-binding (no BIND_NOW) ET_DYN"
nobind_log="$(cat "${static_dir}/nobindnow.log")"
grep -q 'without eager binding' <<<"${nobind_log}" \
    || fail "missing eager binding was not named: ${nobind_log}"
# shellcheck disable=SC2310 # assert_static_elf returns explicitly, never relies on set -e
assert_static_elf "${static_dir}/nopie" 3e00 >"${static_dir}/nopie.log" 2>&1 && nopie_rc=0 || nopie_rc=$?
[[ "${nopie_rc}" -ne 0 ]] || fail "assert_static_elf accepted an ET_DYN without DF_1_PIE"
nopie_log="$(cat "${static_dir}/nopie.log")"
grep -q 'without DF_1_PIE' <<<"${nopie_log}" \
    || fail "missing DF_1_PIE was not named: ${nopie_log}"
echo "=== static ELF header check ok ==="

# Little-endian fields must decode identically on a big-endian host: shim `od`
# to answer host-endian (`-t u8/u2` big-endian) and require the good fixture
# still verifies via explicit `od -t x1` assembly (`elf_le_uint` in lib.sh).
echo "=== static ELF check on a simulated big-endian host ==="
be_shim="${static_dir}/be-shim"
mkdir -p "${be_shim}"
real_od="$(command -v od)"
cat >"${be_shim}/od" <<EOF
#!/usr/bin/env python3
import os, sys
args, t, j, n, f = sys.argv[1:], None, None, None, None
i = 0
while i < len(args):
    if args[i] == "-t": t = args[i + 1]; i += 2; continue
    if args[i] == "-j": j = int(args[i + 1]); i += 2; continue
    if args[i] == "-N": n = int(args[i + 1]); i += 2; continue
    if not args[i].startswith("-"): f = args[i]
    i += 1
if t and t.startswith("u"):
    size = int(t[1:]) // 8
    data = open(f, "rb").read()
    off = j or 0
    print(int.from_bytes(data[off:off + (n or size)], "big"))
else:
    os.execv("${real_od}", ["od"] + args)
EOF
chmod +x "${be_shim}/od"
# shellcheck disable=SC2310 # assert_static_elf returns explicitly, never relies on set -e
PATH="${be_shim}:${PATH}" assert_static_elf "${static_dir}/good" 3e00 && be_rc=0 || be_rc=$?
[[ "${be_rc}" -eq 0 ]] || fail "assert_static_elf rejected a good LE ELF under a big-endian host od (od -t u8/u2 regression)"
echo "=== static ELF check on a simulated big-endian host ok ==="

# require_gnu_od must reject a BusyBox-shaped od (no -j/-t u8) before the ELF checks
# emit bare `command not found`/empty diagnostics.
od_shadow="${OUT}/od-shadow"
mkdir -p "${od_shadow}"
printf '#!/usr/bin/env bash\nexit 1\n' >"${od_shadow}/od"
chmod +x "${od_shadow}/od"
od_rc=0
# shellcheck disable=SC2310 # require_gnu_od exits explicitly; rc captured below
(PATH="${od_shadow}:${PATH}" require_gnu_od) >"${OUT}/bad-od.log" 2>&1 || od_rc=$?
[[ "${od_rc}" -eq 1 ]] || fail "require_gnu_od accepted an od without GNU -j/-t u8 (rc=${od_rc})"
# shellcheck disable=SC2312 # log cat only formats the failure diagnostic
bad_od_log="$(cat "${OUT}/bad-od.log")"
grep -q 'GNU coreutils' "${OUT}/bad-od.log" \
    || fail "require_gnu_od did not name GNU coreutils: ${bad_od_log}"
# shellcheck disable=SC2310 # require_gnu_tools exits explicitly; rc captured below
(PATH="${od_shadow}:${PATH}" require_gnu_tools) >"${OUT}/bad-od-tools.log" 2>&1 || od_rc=$?
[[ "${od_rc}" -eq 1 ]] || fail "require_gnu_tools accepted an od without GNU -j/-t u8 (rc=${od_rc})"
echo "=== GNU od capability probe ok ==="

fixture="$(mktemp -d "${SCRATCH_DIR}/fuse-manifest-test.XXXXXX")"
trap 'rm -rf "${fixture}"' EXIT
cp "${ROOT_DIR}/build.zig" "${ROOT_DIR}/build.zig.zon" "${fixture}/"
rc=0
zig build test --build-file "${fixture}/build.zig" -Dfuse-static >"${fixture}/missing-manifest.log" 2>&1 || rc=$?
[[ "${rc}" -ne 0 ]] || fail "static build accepted a missing manifest"
output="$(cat "${fixture}/missing-manifest.log")"
[[ "${output}" == *"cannot read .deps/libfuse3-3.16.2/SHA256SUMS: FileNotFound"* ]] || fail "static build did not reject the missing manifest: ${output}"

echo "=== static libfuse3 manifest required ==="

pin="$(sed -n 's/^[[:space:]]*\.minimum_zig_version *= *"\([^"]*\)".*/\1/p' "${fixture}/build.zig.zon")"
[[ -n "${pin}" ]] || fail "missing Zig version pin"
sed 's/^\([[:space:]]*\.minimum_zig_version *= *\)"[^"]*"/\1"0.0.0"/' "${ROOT_DIR}/build.zig.zon" >"${fixture}/build.zig.zon"
rc=0
zig build test --build-file "${fixture}/build.zig" -Dfuse-static >"${fixture}/wrong-toolchain.log" 2>&1 || rc=$?
[[ "${rc}" -ne 0 ]] || fail "build accepted a compiler other than the pinned version"
output="$(cat "${fixture}/wrong-toolchain.log")"
[[ "${output}" == *"use the Zig version pinned by minimum_zig_version in build.zig.zon"* ]] || fail "build did not reject the wrong compiler: ${output}"

echo "=== exact Zig toolchain required ==="
