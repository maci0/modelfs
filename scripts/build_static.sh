#!/usr/bin/env bash
# Build one static-PIE musl release binary with vendored libfuse3 (.deps/libfuse3-3.16.2):
# no PT_INTERP/DT_NEEDED, ASLR kept. Run by .github/workflows/release.yml on v* tags;
# locally needs only zig on PATH.
# usage: build_static.sh <x86_64-linux-musl|aarch64-linux-musl> [--prefix DIR]
set -euo pipefail
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "${ROOT_DIR}"

usage() {
    cat <<'EOF'
Usage: ./scripts/build_static.sh <x86_64-linux-musl|aarch64-linux-musl> [--prefix DIR]

Build a fast (-Doptimize=fast) single-file static binary for one musl target
(-Dfuse-static compiles the vendored libfuse3 in; see
.deps/libfuse3-3.16.2/README.md). The ELF is then asserted static
(no PT_INTERP, no DT_NEEDED), static-PIE, RELRO-protected, with a
non-executable PT_GNU_STACK, and of the requested machine. Without --prefix the binary lands at zig-out/bin/modelfs
(replacing whatever target was built last); --prefix DIR installs to
DIR/bin/modelfs -- the release workflow always passes it so the two matrix
legs cannot clobber each other, and a native zig-out/ build survives.
EOF
}

if [[ "$#" -eq 1 && ( "$1" == "-h" || "$1" == "--help" ) ]]; then
    usage
    exit 0
fi

target="${1:-}"
prefix=""
case "${target}" in
    x86_64-linux-musl) arch=x86_64 machine=3e00 ;;
    aarch64-linux-musl) arch=aarch64 machine=b700 ;;
    *)
        usage >&2
        echo "unsupported target '${target}': this project ships static musl x86_64 and aarch64 only" >&2
        exit 2
        ;;
esac

case "$#" in
    1) ;;
    2)
        if [[ "$2" == "-h" || "$2" == "--help" ]]; then
            usage
            exit 0
        fi
        usage >&2
        exit 2
        ;;
    3)
        if [[ "$2" != "--prefix" || -z "$3" || "${3:0:1}" == "-" ]]; then
            usage >&2
            exit 2
        fi
        prefix="$3"
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

require_zig
require_gnu_od
# Zig 0.17 embeds a wall-clock build timestamp unless SOURCE_DATE_EPOCH is set
# (verified by building twice with different epochs); require_zig pins it via
# pin_source_date_epoch (default 1704067200, overridable, malformed refused,
# whole-number validated); pin it (validated) here via require_epoch and
# pin_source_date_epoch so shipped binaries are reproducible and equal to
# repro_check.sh's SDE leg.
require_epoch
pin_source_date_epoch

build_static_flags "${target}"
flags=("${STATIC_BUILD_FLAGS[@]}")
if [[ -n "${prefix}" ]]; then
    flags+=(--prefix "${prefix}")
    bin="${prefix}/bin/modelfs"
else
    bin="zig-out/bin/modelfs"
fi

echo "=== static build ${target} ==="
zig build "${flags[@]}"

# shellcheck disable=SC2310 # assert_static_elf returns explicitly, never relies on set -e
assert_static_elf "${bin}" "${machine}" && elf_rc=0 || elf_rc=$?
if [[ ${elf_rc} -ne 0 ]]; then
    fail "static ELF verification failed for ${target}"
fi

# Use wc and rm -f + cp (not stat -c%s or cp -T --remove-destination) for musl host portability.
size="$(wc -c <"${bin}" | tr -d '[:space:]')"
echo "static binary: ${bin} (${size} bytes)"
if [[ -n "${prefix}" ]]; then
    artifact="${prefix}/modelfs-${arch}-linux-musl"
    rm -f "${artifact}"
    cp -- "${bin}" "${artifact}"
    echo "release artifact: ${artifact}"
fi
