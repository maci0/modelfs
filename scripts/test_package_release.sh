#!/usr/bin/env bash
# Pin package_release.sh: re-runs over an already-flattened dist converge on identical
# digests, and archive metadata (mode, owner, mtime, gzip header) is normalized in bytes.
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "${ROOT_DIR}"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

usage_no_args "$@" <<'EOF'
Usage: ./scripts/test_package_release.sh

Re-run checks for the release packaging script, and assert the archive
metadata (mode, owner, mtime, gzip timestamp) is normalized.
EOF

DIST="${SCRATCH_DIR}/package-release-test/dist"
# check.sh now exports the pinned SOURCE_DATE_EPOCH via require_zig;
# unset it here so each run case below sets/unsets it explicitly.
unset SOURCE_DATE_EPOCH
rm -rf "${SCRATCH_DIR}/package-release-test"
mkdir -p "${DIST}/rel-x86_64-linux-musl" "${DIST}/rel-aarch64-linux-musl" "${DIST}/rel-sparks"
printf 'x86\n' >"${DIST}/rel-x86_64-linux-musl/modelfs-x86_64-linux-musl"
printf 'aarch64\n' >"${DIST}/rel-aarch64-linux-musl/modelfs-aarch64-linux-musl"
printf 'sparks\n' >"${DIST}/rel-sparks/modelfs"

"${SCRIPTS_DIR}/package_release.sh" --dist "${DIST}" >"${SCRATCH_DIR}/package-release-test/run1.log"
cp "${DIST}/SHA256SUMS" "${SCRATCH_DIR}/package-release-test/sums1"

# Rerun over already-flattened dist (rel-* gone) must converge on identical SHA256SUMS.
"${SCRIPTS_DIR}/package_release.sh" --dist "${DIST}" >"${SCRATCH_DIR}/package-release-test/run2.log"
cmp -s "${SCRATCH_DIR}/package-release-test/sums1" "${DIST}/SHA256SUMS" \
    || fail "a rerun produced different digests than the first run"

for asset in modelfs-x86_64-linux-musl modelfs-aarch64-linux-musl modelfs-aarch64-linux-gnu modelfs-licenses.tar.gz sbom.cdx.json; do
    [[ -f "${DIST}/${asset}" ]] || fail "rerun left ${asset} missing"
    [[ -x "${DIST}/${asset}" ]] || [[ "${asset}" == "modelfs-licenses.tar.gz" || "${asset}" == "sbom.cdx.json" ]] \
        || fail "rerun left ${asset} without the executable bit"
done
[[ ! -d "${DIST}/rel-sparks" ]] || fail "rerun left the emptied rel-sparks directory"

# Shipped sbom.cdx.json must match tracked inventory byte-for-byte and appear in SHA256SUMS.
cmp -s "${ROOT_DIR}/sbom.cdx.json" "${DIST}/sbom.cdx.json" \
    || fail "shipped sbom.cdx.json differs from the tracked inventory"
grep -q '^.*  sbom\.cdx\.json$' "${DIST}/SHA256SUMS" \
    || fail "SHA256SUMS does not cover sbom.cdx.json"

# Verify archive determinism directly from tarball/gzip bytes (same-env reruns alone would
# mask checkout mtimes, packing uid, or gzip timestamps).
tarball="${DIST}/modelfs-licenses.tar.gz"
gzip_mtime="$(od -An -t x1 -j 4 -N 4 "${tarball}" | tr -d '[:space:]')"
[[ "${gzip_mtime}" == "00000000" ]] \
    || fail "gzip header MTIME bytes are ${gzip_mtime}, not 00000000; -n was dropped from the gzip step"
# tar -tv columns: mode, owner/group, size, date, time, name.
# Check tar exit explicitly so a failed tar cannot skip the loop.
listing_rc=0
listing="$(tar --numeric-owner --utc --full-time -tvf "${tarball}")" || listing_rc=$?
[[ "${listing_rc}" -eq 0 ]] || fail "cannot list ${tarball} (rc=${listing_rc}); the metadata checks did not run"
[[ -n "${listing}" ]] || fail "${tarball} has no entries; it would ship no licenses"
while IFS= read -r line; do
    read -r perm owner _size date time name <<<"${line}"
    [[ "${perm}" == "-rw-r--r--" && "${owner}" == "0/0" \
        && "${date}" == "1970-01-01" && "${time}" == "00:00:00" ]] \
        || fail "archive entry is not mode 0644, uid/gid 0, mtime 0: ${line}"
    [[ "${name}" == "${line##* }" ]] || fail "could not read the name off archive entry: ${line}"
done <<<"${listing}"

# Repack into a differently named dist under foreign TZ/LC_ALL/umask to prove
# package_release.sh's LC_ALL=C/TZ=UTC exports keep outputs byte-identical.
ALT="${SCRATCH_DIR}/package-release-test/another-dist-name"
mkdir -p "${ALT}/rel-x86_64-linux-musl" "${ALT}/rel-aarch64-linux-musl" "${ALT}/rel-sparks"
printf 'x86\n' >"${ALT}/rel-x86_64-linux-musl/modelfs-x86_64-linux-musl"
printf 'aarch64\n' >"${ALT}/rel-aarch64-linux-musl/modelfs-aarch64-linux-musl"
printf 'sparks\n' >"${ALT}/rel-sparks/modelfs"
(
    umask 077
    TZ=Asia/Tokyo LC_ALL=C.UTF-8 SOURCE_DATE_EPOCH=1700000000 \
        "${SCRIPTS_DIR}/package_release.sh" --dist "${ALT}"
) >"${SCRATCH_DIR}/package-release-test/run-alt.log"
for asset in modelfs-x86_64-linux-musl modelfs-aarch64-linux-musl modelfs-aarch64-linux-gnu; do
    cmp -s "${DIST}/${asset}" "${ALT}/${asset}" \
        || fail "${asset} differs between two packs of the same input"
done
# With SOURCE_DATE_EPOCH set, binaries match while tarball honors the epoch;
# without SOURCE_DATE_EPOCH (ambient pin unset above, incl. check.sh's
# require_zig export), foreign TZ/LC_ALL/umask must not change a byte:
# package_release.sh defaults tarball mtime to 0.
(
    umask 077
    TZ=Asia/Tokyo LC_ALL=C.UTF-8 \
        "${SCRIPTS_DIR}/package_release.sh" --dist "${ALT}"
) >"${SCRATCH_DIR}/package-release-test/run-alt2.log"
cmp -s "${tarball}" "${ALT}/modelfs-licenses.tar.gz" \
    || fail "modelfs-licenses.tar.gz changed with TZ, LC_ALL, or umask; the archive metadata is not fully normalized"
cmp -s "${DIST}/SHA256SUMS" "${ALT}/SHA256SUMS" \
    || fail "SHA256SUMS changed with TZ, LC_ALL, or umask"

# A malformed SOURCE_DATE_EPOCH must fail before tar silently substitutes its own date.
epoch_rc=0
SOURCE_DATE_EPOCH=abc "${SCRIPTS_DIR}/package_release.sh" --dist "${DIST}" \
    >"${SCRATCH_DIR}/package-release-test/run-epoch.log" 2>&1 || epoch_rc=$?
[[ "${epoch_rc}" -eq 1 ]] || fail "package_release.sh accepted SOURCE_DATE_EPOCH=abc (rc ${epoch_rc})"
grep -q "SOURCE_DATE_EPOCH must be" "${SCRATCH_DIR}/package-release-test/run-epoch.log" \
    || fail "package_release.sh hid the rejected SOURCE_DATE_EPOCH; see run-epoch.log"

# A genuinely missing artifact must still fail (exit 1).
mv "${DIST}/modelfs-aarch64-linux-gnu" "${SCRATCH_DIR}/package-release-test/held"
rc=0
"${SCRIPTS_DIR}/package_release.sh" --dist "${DIST}" >"${SCRATCH_DIR}/package-release-test/run3.log" 2>&1 || rc=$?
[[ "${rc}" -eq 1 ]] || fail "a dist missing an artifact exited ${rc}, want 1"
grep -q 'missing release artifact' "${SCRATCH_DIR}/package-release-test/run3.log" \
    || fail "a dist missing an artifact did not name it; see ${SCRATCH_DIR}/package-release-test/run3.log"
mv "${SCRATCH_DIR}/package-release-test/held" "${DIST}/modelfs-aarch64-linux-gnu"

rm -rf "${SCRATCH_DIR}/package-release-test"

echo "=== package_release rerun ok ==="
