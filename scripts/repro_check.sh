#!/usr/bin/env bash
# Reproducibility proof (CONTRIBUTING "Cutting a release"): build every shipped ReleaseFast
# recipe (host glibc, x86_64/aarch64 musl static via -Dfuse-static, aarch64 glibc spark
# binary) twice from differently named copies of tracked sources with varied TZ/locale/
# SOURCE_DATE_EPOCH, and require byte-identical outputs. Run as its own CI job.
set -euo pipefail
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage_no_args "$@" <<'EOF'
Usage: ./scripts/repro_check.sh

For each shipped build recipe (host glibc, x86_64-linux-musl static,
aarch64-linux-musl static, aarch64-linux-gnu cross): two ReleaseFast builds
from differently named trees (TZ/locale varied); fails unless the binaries
are byte-identical. Same recipes as CI's reproducibility job. See
CONTRIBUTING.md (Cutting a release).
EOF

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

require_zig
require_gnu_tar
require_gnu_tools
for tool in git sha256sum; do
    command -v "${tool}" >/dev/null 2>&1 || fail "${tool} not found on PATH"
done

BUILD_A="${SCRATCH_DIR}/repro-a"
BUILD_B="${SCRATCH_DIR}/repro-this-path-name-is-intentionally-much-longer-to-move-the-build-root"

cleanup() {
    rm -rf "${BUILD_A}" "${BUILD_B}"
}
trap cleanup EXIT

mkdir -p "${SCRATCH_DIR}"
rm -rf "${BUILD_A}" "${BUILD_B}"
mkdir -p "${BUILD_A}" "${BUILD_B}"

# Copy git-tracked files (including uncommitted edits and tracked vendored libfuse3,
# excluding build outputs/dumps). Fail if any tracked file is missing on disk (same guard
# as run_vm_cluster_e2e.sh) so a partial tree cannot pass.
tracked_list="$(mktemp "${SCRATCH_DIR}/repro-tracked-XXXXXX")"
trap 'rm -f "${tracked_list}"; cleanup' EXIT
(
    cd "${ROOT_DIR}"
    git ls-files -z > "${tracked_list}" || fail "git ls-files failed before repro copy"
    while IFS= read -r -d '' f; do
        [[ -f "${f}" ]] || fail "tracked file missing before repro copy: ${f}"
    done < "${tracked_list}"
    tar --null -T "${tracked_list}" -cf - | tar -xf - -C "${BUILD_A}"
    tar --null -T "${tracked_list}" -cf - | tar -xf - -C "${BUILD_B}"
)

# Usage: build_one <tree> <cache_tag> [env...] -- <zig build args...>
# Isolated local/global Zig caches prevent cross-leg or ambient cache reuse.
build_one() {
    local dir="$1" cache_tag="$2"
    shift 2
    local env_args=()
    while [[ "${1:-}" != "--" ]]; do
        env_args+=("$1")
        shift
    done
    shift
    (
        cd "${dir}"
        env \
            ZIG_LOCAL_CACHE_DIR="${dir}/.zig-cache-${cache_tag}" \
            ZIG_GLOBAL_CACHE_DIR="${dir}/zig-global-cache" \
            "${env_args[@]}" \
            "$@"
    )
}

# Run two varied legs for <label> and byte-compare outputs.
run_repro() {
    local label="$1"
    shift
    local build_args=()
    local has_opt=0
    for arg in "$@"; do
        if [[ "${arg}" == -Doptimize=* ]]; then
            has_opt=1
            break
        fi
    done
    if [[ "${has_opt}" -eq 0 ]]; then
        build_args+=("-Doptimize=fast")
    fi
    build_args+=("$@")

    # Build 1 pins SOURCE_DATE_EPOCH=0 explicitly: stripped ReleaseFast bytes are
    # SDE-insensitive today, so an ambient SDE on leg 2 alone proved nothing.
    echo "=== [${label}] Build 1: short path, SOURCE_DATE_EPOCH=0 ==="
    build_one "${BUILD_A}" "${label}" -- env SOURCE_DATE_EPOCH=0 zig build "${build_args[@]}"
    echo "=== [${label}] Build 2: long path, TZ=Asia/Tokyo, LC_ALL=C.UTF-8, SOURCE_DATE_EPOCH=1234567890 ==="
    build_one "${BUILD_B}" "${label}" -- env TZ=Asia/Tokyo LC_ALL=C.UTF-8 SOURCE_DATE_EPOCH=1234567890 zig build "${build_args[@]}"

    local bin_a="${BUILD_A}/zig-out/bin/modelfs" bin_b="${BUILD_B}/zig-out/bin/modelfs"
    [[ -f "${bin_a}" ]] || fail "[${label}] build 1 produced no binary at ${bin_a}"
    [[ -f "${bin_b}" ]] || fail "[${label}] build 2 produced no binary at ${bin_b}"

    sha256sum "${bin_a}" "${bin_b}"
    if cmp -s "${bin_a}" "${bin_b}"; then
        echo "=== [${label}] Reproducible: both builds produced byte-identical binaries ==="
    else
        fail "[${label}] the two builds differ in bytes; inspect with: diffoscope ${bin_a} ${bin_b}"
    fi
}

# Shipped recipes in release order. For aarch64-linux-gnu (modelfs-aarch64-linux-gnu),
# extract vendored arm64 libfuse3 once (read-only across legs) and use lib.sh's
# cross_aarch64_flags to match cross_aarch64.sh exactly.
run_repro "host-glibc"
run_repro "x86_64-linux-musl" -Dtarget=x86_64-linux-musl -Dfuse-static
run_repro "aarch64-linux-musl" -Dtarget=aarch64-linux-musl -Dfuse-static

if ! command -v dpkg-deb >/dev/null 2>&1 && ! command -v ar >/dev/null 2>&1; then
    fail "the aarch64-linux-gnu recipe needs dpkg-deb, or binutils ar plus zstd, to unpack the vendored libfuse3"
fi
"${SCRIPTS_DIR}/extract_fuse3_arm64.sh"
fuse_arm64_paths
cross_aarch64_flags
run_repro "aarch64-linux-gnu" "${CROSS_AARCH64_FLAGS[@]}"
