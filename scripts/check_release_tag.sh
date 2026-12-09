#!/usr/bin/env bash
# Assert TAG (or GITHUB_REF_NAME) matches v<build.zig.zon version> and print that version.
# Shared by .github/workflows/release.yml (so gates can shellcheck/test it) and reads lib.sh's
# zon_version like scripts/check.sh so tag and changelog checks stay aligned.
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
    cat <<'EOF'
Usage: ./scripts/check_release_tag.sh [TAG]

Fail unless TAG (or GITHUB_REF_NAME when no operand is given) is the
build.zig.zon version prefixed with "v"; print that version on success.
Run by .github/workflows/release.yml before a release is published.
EOF
}

# Local usage handler (not lib.sh's usage_no_args): accepts the optional TAG operand
# used by release.yml (`check_release_tag.sh "${TAG}"`).
if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi
if [[ $# -gt 1 || "${1:-}" == -* ]]; then
    usage >&2
    exit 2
fi

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

tag="${1:-${GITHUB_REF_NAME:-}}"
[[ -n "${tag}" ]] || fail "no tag given and GITHUB_REF_NAME is unset"

version="$(zon_version)"
if [[ "${tag}" != "v${version}" ]]; then
    fail "tag ${tag} does not name build.zig.zon version v${version}"
fi
printf '%s\n' "${version}"
