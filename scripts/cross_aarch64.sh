#!/usr/bin/env bash
# Cross-compile the spark-node binary (aarch64-linux-gnu.2.39, ReleaseFast, vendored arm64
# libfuse3 via extract_fuse3_arm64.sh). Shared by .github/workflows/ci.yml and scripts/ci.sh;
# reads cross_aarch64_flags from lib.sh (same flags repro_check.sh verifies).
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

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<'EOF'
Usage: ./scripts/cross_aarch64.sh [--prefix DIR]

Cross-compile ReleaseFast aarch64 against the vendored arm64 libfuse3.
Extracts the committed .deb files into .scratch/fuse3-arm64 first.
Without --prefix the binary lands at zig-out/bin/modelfs; --prefix DIR
installs to DIR/bin/modelfs (used by scripts/ci.sh so a native zig-out/
is not replaced).
EOF
    exit 0
fi

PREFIX=""
if [[ $# -gt 0 ]]; then
    if [[ "$1" != "--prefix" || $# -ne 2 || -z "${2}" ]]; then
        echo "Usage: ./scripts/cross_aarch64.sh [--prefix DIR]" >&2
        exit 2
    fi
    PREFIX="$2"
fi

require_gnu_od
require_zig
# Same SOURCE_DATE_EPOCH pin as build_static.sh: Zig 0.17 embeds a wall-clock
# timestamp unless it is set (and ignores a malformed value, falling back to
# wall clock), so cross builds would differ per build time. require_zig pins
# it via pin_source_date_epoch (validated); require_epoch and
# pin_source_date_epoch re-pin it here.
require_epoch
pin_source_date_epoch

"${SCRIPTS_DIR}/extract_fuse3_arm64.sh"
fuse_arm64_paths
[[ -d "${FUSE_INC}" ]] || fail "missing ${FUSE_INC} after extract"
[[ -d "${FUSE_LIB}" ]] || fail "missing ${FUSE_LIB} after extract"

build_args=(zig build)
cross_aarch64_flags
build_args+=("${CROSS_AARCH64_FLAGS[@]}")
if [[ -n "${PREFIX}" ]]; then
    build_args+=(--prefix "${PREFIX}")
    bin="${PREFIX}/bin/modelfs"
else
    bin="${ROOT_DIR}/zig-out/bin/modelfs"
fi

"${build_args[@]}"
[[ -f "${bin}" ]] || fail "cross-aarch64 produced no binary at ${bin}"
# shellcheck disable=SC2310 # assert_aarch64_elf returns explicitly, never relies on set -e
assert_aarch64_elf "${bin}" && elf_rc=0 || elf_rc=$?
[[ "${elf_rc}" -eq 0 ]] || fail "cross-aarch64 produced a binary that is not ARM aarch64: ${bin}"
echo "cross-aarch64: ELF 64-bit LSB aarch64 ${bin}"
