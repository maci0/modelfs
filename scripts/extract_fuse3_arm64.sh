#!/usr/bin/env bash
# Verify vendored arm64 libfuse3 .deb digests (SHA256SUMS), wipe target dir, and unpack into
# .scratch/fuse3-arm64 by default (used by cross_aarch64.sh / ci.sh / CI) without mutating .deps/.
# Prefers dpkg-deb; falls back to binutils ar + GNU tar (require_gnu_tar) + zstd on data.tar.zst.
set -euo pipefail
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: ./scripts/extract_fuse3_arm64.sh [--out DIR]

Verify the vendored arm64 libfuse3 .deb digests (SHA256SUMS) and extract
them. Without --out the tree lands at .scratch/fuse3-arm64/{root,lib},
which scripts/cross_aarch64.sh consumes. --out DIR must not be / .
EOF
}

ORIG_PWD="$(pwd)"
OUT="${SCRATCH_DIR}/fuse3-arm64"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

if [[ $# -gt 0 ]]; then
    if [[ "$1" != "--out" || $# -ne 2 || -z "${2}" ]]; then
        usage >&2
        exit 2
    fi
    OUT="$2"
fi

if [[ "${OUT}" != /* ]]; then
    OUT="${ORIG_PWD}/${OUT}"
fi
OUT="${OUT%/}"
[[ -n "${OUT}" && "${OUT}" != "/" ]] || fail "refusing --out '${OUT}'"

DEB_DIR="${ROOT_DIR}/.deps/fuse3-arm64"
SUMS="${DEB_DIR}/SHA256SUMS"

require_gnu_tar
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found on PATH (coreutils)"
if ! command -v dpkg-deb >/dev/null 2>&1; then
    for tool in ar tar zstd; do
        command -v "${tool}" >/dev/null 2>&1 || fail "need dpkg-deb, or binutils ar plus tar and zstd; ${tool} not found on PATH (see CONTRIBUTING.md setup)"
    done
fi

[[ -f "${SUMS}" ]] || fail "${SUMS} missing; it is the digest list for the vendored .deb files"

# Fail on a drifted or truncated .deb before unpacking anything.
(
    cd "${DEB_DIR}"
    sha256sum -c SHA256SUMS
) || fail "vendored libfuse3 digest mismatch; refresh per ${DEB_DIR}/README.md"

extract_one() {
    local deb_path="${DEB_DIR}/$1"
    if command -v dpkg-deb >/dev/null 2>&1; then
        dpkg-deb -x "${deb_path}" "${OUT}/root/"
        return 0
    fi
    if command -v ar >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
        # Unpack data.tar.zst in scratch, not .deps/fuse3-arm64/, so an interrupted `ar x`
        # cannot leave untracked files under .deps/.
        local data_tar="data.tar.zst" tmp
        mkdir -p "${SCRATCH_DIR}"
        tmp="$(mktemp -d "${SCRATCH_DIR}/deb-XXXXXX")"
        # Match dpkg-deb -x by dropping archive uid/gid/mode; members stay under ${OUT}/root.
        if ! (
            cd "${tmp}"
            ar x "${deb_path}" "${data_tar}"
            zstd -dc "${data_tar}" | tar -xf - -C "${OUT}/root/" --no-same-owner --no-same-permissions --warning=no-unknown-keyword
        ); then
            rm -rf "${tmp}"
            fail "failed to extract $1 via ar and zstd"
        fi
        rm -rf "${tmp}"
        return 0
    fi
    fail "need dpkg-deb, or binutils ar plus tar and zstd, to extract $1"
}

# Wipe first so stale headers/examples cannot survive; ${OUT:?} guards against empty expansion.
rm -rf "${OUT:?}/root" "${OUT:?}/lib"
mkdir -p "${OUT}/root" "${OUT}/lib"

names="$(awk 'NF >= 2 && $1 !~ /^#/ { print $2 }' "${SUMS}")" || fail "cannot parse ${SUMS}"
[[ -n "${names}" ]] || fail "${SUMS} lists no files"
extracted=0
while IFS= read -r filename; do
    filename="${filename#\*}"
    [[ -n "${filename}" ]] || continue
    extract_one "${filename}"
    extracted=$((extracted + 1))
done <<<"${names}"
[[ "${extracted}" -gt 0 ]] || fail "${SUMS} lists no files"

# Symlinks for -Dfuse-lib (-n replaces existing links on re-run). Derive soname target from
# the unpacked .deb instead of hardcoding a version; LC_ALL=C makes glob order deterministic
# (the .deb ships one libfuse3.so.3.*).
ln -sfn libfuse3.so.3 "${OUT}/lib/libfuse3.so"
so_real=""
for cand in "${OUT}/root/lib/aarch64-linux-gnu"/libfuse3.so.3.*; do
    [[ -f "${cand}" ]] || continue
    so_real="${cand}"
    break
done
[[ -n "${so_real}" ]] || fail "extracted tree has no libfuse3.so.3.* under root/lib/aarch64-linux-gnu"
ln -sfn "../root/lib/aarch64-linux-gnu/$(basename "${so_real}")" "${OUT}/lib/libfuse3.so.3"

echo "Extracted vendored arm64 libfuse3 into ${OUT}/{root,lib}"
