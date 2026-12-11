#!/usr/bin/env bash
# Debian/Ubuntu CI helper: install pinned libfuse3-dev with retries for flaky mirrors.
# Shared by ci.yml's check and reproducibility jobs (Fedora/RHEL: fuse3-devel; see CONTRIBUTING.md).
set -euo pipefail
export LC_ALL=C
export TZ=UTC

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<'EOF'
Usage: ./scripts/install_libfuse3_dev.sh

Install libfuse3-dev via apt-get, retrying a failed update/install up to
three times. Requires passwordless sudo -n; without it, fails fast naming
the manual apt remedy. Used by CI; locally, install libfuse3-dev /
fuse3-devel from your package manager (CONTRIBUTING.md).
EOF
    exit 0
fi
if [[ $# -gt 0 ]]; then
    echo "Usage: ./scripts/install_libfuse3_dev.sh" >&2
    exit 2
fi

command -v apt-get >/dev/null 2>&1 || {
    echo "FAIL: apt-get not found; this helper is Debian/Ubuntu CI only" >&2
    exit 1
}
command -v sudo >/dev/null 2>&1 || {
    echo "FAIL: sudo not found; cannot install libfuse3-dev" >&2
    exit 1
}

# Pinned ubuntu-24.04 noble libfuse3-dev matching vendored arm64 .debs (parity gated
# in scripts/check.sh); install below refuses any other version.
FUSE_DEV_VERSION="3.14.0-5build1"

# Pin the apt archive via Acquire::SnapshotDate (rewrites URIs to snapshot.ubuntu.com for this
# invocation only) so header bytes stay fixed even if archive metadata/candidates change.
# CI uses the default stamp; bump only with FUSE_DEV_VERSION. Use `-` (not `:-`) so an
# explicitly empty MF_APT_SNAPSHOT_DATE reaches the live archive for contributors.
APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-20260101T000000Z}"
APT_OPTS=()
if [[ -n "${APT_SNAPSHOT_DATE}" ]]; then
    APT_OPTS=(-o "Acquire::SnapshotDate=${APT_SNAPSHOT_DATE}")
fi

# Every attempt runs `sudo -n`; without passwordless sudo the first failure is
# permanent, not a flaky mirror -- fail fast naming the manual remedy instead
# of burning the retry loop on "a password is required".
if ! sudo -n true 2>/dev/null; then
    echo "FAIL: passwordless sudo (sudo -n) required; install manually with: sudo apt-get install -y libfuse3-dev=${FUSE_DEV_VERSION} (or grant NOPASSWD sudo for apt-get)" >&2
    exit 1
fi

# Pass DEBIAN_FRONTEND via sudo env (sudo resets env by default) to prevent interactive prompts.
apt_cmd=(sudo -n env DEBIAN_FRONTEND=noninteractive LC_ALL=C TZ=UTC apt-get)

ok=0
for attempt in 1 2 3; do
    if "${apt_cmd[@]}" "${APT_OPTS[@]}" update && "${apt_cmd[@]}" "${APT_OPTS[@]}" install -y --no-install-recommends "libfuse3-dev=${FUSE_DEV_VERSION}"; then
        ok=1
        break
    fi
    echo "apt-get failed (attempt ${attempt}/3); retrying" >&2
    sleep $((attempt * 5))
done
if [[ "${ok}" -ne 1 ]]; then
    echo "FAIL: could not install libfuse3-dev=${FUSE_DEV_VERSION} after 3 attempts" >&2
    exit 1
fi

# Verify the exact installed version in case a mirror drifted under the pinned request.
installed="$(dpkg-query -W -f='${Version}' libfuse3-dev 2>/dev/null || true)"
if [[ "${installed}" != "${FUSE_DEV_VERSION}" ]]; then
    echo "FAIL: libfuse3-dev ${installed:-missing} does not match pinned ${FUSE_DEV_VERSION}" >&2
    exit 1
fi
