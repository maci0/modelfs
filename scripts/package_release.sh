#!/usr/bin/env bash
# Deterministically arrange and checksum release assets for .github/workflows/release.yml:
# 1. flatten rel-<target>/ dirs into release names (binaries untouched; release.yml smoke-tests host binary)
# 2. build modelfs-licenses.tar.gz with normalized metadata (fixed order, uid/gid 0, 0644, SOURCE_DATE_EPOCH or 0, gzip -n)
# 3. copy sbom.cdx.json and write SHA256SUMS in fixed order
set -euo pipefail
export LC_ALL=C
export TZ=UTC

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "${ROOT_DIR}"

usage() {
    cat <<'EOF'
Usage: ./scripts/package_release.sh --dist DIR

Flatten the rel-<target>/ artifact directories into DIR under their release
names, write DIR/modelfs-licenses.tar.gz with normalized metadata, copy
sbom.cdx.json into DIR, and write DIR/SHA256SUMS over every asset in a fixed
order. Deterministic: two
runs over the same inputs produce byte-identical outputs, and a rerun over
a dist an earlier pass already flattened converges on the same digests
instead of failing on the moved artifacts.

Called by .github/workflows/release.yml. Run it after the build jobs have
uploaded their artifacts, before `gh release create`.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi
if [[ $# -ne 2 || "$1" != "--dist" || -z "$2" || "${2:0:1}" == "-" ]]; then
    usage >&2
    exit 2
fi

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

require_gnu_tar
require_gnu_tools

DIST="$2"
[[ -d "${DIST}" ]] || fail "--dist ${DIST} is not a directory"
if [[ -n "${SOURCE_DATE_EPOCH:-}" && ! "${SOURCE_DATE_EPOCH}" =~ ^[0-9]+$ ]]; then
    fail "SOURCE_DATE_EPOCH must be a whole number of seconds, got '${SOURCE_DATE_EPOCH}'"
fi

# rel- prefixes avoid upload name collisions; flatten to release names (renaming sparks'
# single "modelfs" file).
mv_dist() {
    local from="$1" to="$2"
    if [[ ! -e "${from}" ]]; then
        # Allow re-runs over an already-flattened dist after a failed publish step.
        [[ -e "${to}" ]] || fail "missing release artifact ${from}"
        echo "already flattened ${to}"
        return 0
    fi
    mv -f -- "${from}" "${to}"
}
mv_dist "${DIST}/rel-x86_64-linux-musl/modelfs-x86_64-linux-musl" "${DIST}/modelfs-x86_64-linux-musl"
mv_dist "${DIST}/rel-aarch64-linux-musl/modelfs-aarch64-linux-musl" "${DIST}/modelfs-aarch64-linux-musl"
mv_dist "${DIST}/rel-sparks/modelfs" "${DIST}/modelfs-aarch64-linux-gnu"
for rel_dir in rel-x86_64-linux-musl rel-aarch64-linux-musl rel-sparks; do
    # Skip rel-* dirs already removed by an earlier pass (rmdir on missing fails under set -e).
    [[ -d "${DIST}/${rel_dir}" ]] || continue
    rmdir "${DIST}/${rel_dir}" \
        || fail "could not remove the emptied ${rel_dir} directory under ${DIST}"
done

# Bundled third-party licenses; update this list when vendored inputs change.
licenses=(
    LICENSE
    .deps/libfuse3-3.16.2/LICENSE
    .deps/libfuse3-3.16.2/LGPL2.txt
    .deps/libfuse3-3.16.2/GPL2.txt
    .deps/libfuse3-3.16.2/README.md
    .deps/fuse3-arm64/NOTICE
    .deps/fuse3-arm64/copyright
    .deps/fuse3-arm64/README.md
)
for f in "${licenses[@]}"; do
    [[ -f "${f}" ]] || fail "license file ${f} is missing; it cannot be bundled"
done

# gzip -n explicitly suppresses filename/timestamp headers even on piped input.
tar --format=gnu --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" --owner=0 --group=0 \
    --numeric-owner --mode=0644 -cf - "${licenses[@]}" \
    | gzip -n >"${DIST}/modelfs-licenses.tar.gz"

# Ship the CycloneDX SBOM (scripts/sbom.py) matching the exact released inputs.
[[ -f sbom.cdx.json ]] || fail "sbom.cdx.json is missing; it cannot be shipped with the release"
if [[ -f "${DIST}/sbom.cdx.json" ]]; then
    cmp -s sbom.cdx.json "${DIST}/sbom.cdx.json" || fail "dist sbom.cdx.json differs from the tracked inventory"
else
    cp sbom.cdx.json "${DIST}/sbom.cdx.json"
fi

# Rewrite SHA256SUMS fresh (no stale entries); LC_ALL=C makes glob expansion order deterministic.
rm -f "${DIST}/SHA256SUMS"
(
    cd "${DIST}"
    # Covers binaries, modelfs-licenses.tar.gz, and sbom.cdx.json.
    sha256sum modelfs-* sbom.cdx.json
) >"${DIST}/SHA256SUMS"
cat "${DIST}/SHA256SUMS"
# upload-artifact may drop executable bits; restore +x on every binary.
chmod +x "${DIST}"/modelfs-x86_64-linux-musl "${DIST}"/modelfs-aarch64-linux-musl \
    "${DIST}"/modelfs-aarch64-linux-gnu
echo "packaged release assets in ${DIST}"
