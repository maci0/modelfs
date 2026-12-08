#!/usr/bin/env bash
# Debian/Ubuntu CI helper: install libfuse3 headers with retries for flaky
# apt mirrors. .github/workflows/ci.yml's check and reproducibility jobs
# both run this so the recipe cannot drift apart. Not a general provisioner
# (Fedora/RHEL: fuse3-devel; see CONTRIBUTING.md).
set -euo pipefail
export LC_ALL=C
export TZ=UTC

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<'EOF'
Usage: ./scripts/install_libfuse3_dev.sh

Install libfuse3-dev via apt-get, retrying a failed update/install up to
three times. Used by CI; locally, install libfuse3-dev / fuse3-devel from
your package manager (CONTRIBUTING.md).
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

# Version of the system libfuse3-dev the host build compiles against. On
# ubuntu-24.04 (the CI runner) this is the noble archive's 3.14.0-5build1 --
# the same build the vendored arm64 .debs carry (scripts/check.sh gates
# that parity). It is the only system dependency that floats with the
# distro, so the pin lives here, not in a workflow, and the install below
# refuses to proceed against any other.
FUSE_DEV_VERSION="3.14.0-5build1"

# Pin the apt archive itself, not only the package version: a version pin
# against a moving archive still resolves differently as the archive's
# Release file, its indices, and its candidate ordering change over time,
# so two CI runs a month apart can install byte-different header sets
# under the same version string. `Acquire::SnapshotDate` is apt's own
# snapshot knob (it rewrites the archive URIs to snapshot.ubuntu.com as
# of the given date during update, for this invocation only, leaving the
# host's sources untouched); APT_SNAPSHOT_DATE is the one knob, and an
# empty value reads the live archive for contributors. The default stamp
# is what CI runs (no workflow sets the knob), so the gate's libfuse3
# headers are a recorded input, not whatever the archive served that day.
# Bump the date only together with FUSE_DEV_VERSION. The `-` (not `:-`)
# form is load-bearing: it is what lets an explicitly empty override
# reach the live archive instead of silently taking the pinned default.
APT_SNAPSHOT_DATE="${MF_APT_SNAPSHOT_DATE-20260101T000000Z}"
APT_OPTS=()
if [[ -n "${APT_SNAPSHOT_DATE}" ]]; then
    APT_OPTS=(-o "Acquire::SnapshotDate=${APT_SNAPSHOT_DATE}")
fi

# Put DEBIAN_FRONTEND on the sudo command line: sudo resets the environment
# by default, so a step-level export never reaches apt and a tzdata/needrestart
# prompt would hang the job until timeout.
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

# A pinned install can still resolve to a different build if the archive's
# version string moves; verify what landed, so a drifted mirror surfaces
# here instead of as a binary built against headers nobody reviewed.
installed="$(dpkg-query -W -f='${Version}' libfuse3-dev 2>/dev/null || true)"
if [[ "${installed}" != "${FUSE_DEV_VERSION}" ]]; then
    echo "FAIL: libfuse3-dev ${installed:-missing} does not match pinned ${FUSE_DEV_VERSION}" >&2
    exit 1
fi
