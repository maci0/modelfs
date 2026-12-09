#!/usr/bin/env bash
# Print the CHANGELOG.md section for VERSION (used by .github/workflows/release.yml;
# sibling to check_release_tag.sh so tag, manifest version, and notes stay aligned).
# Usage: ./scripts/release_notes.sh VERSION (exits 1 if missing or empty).
set -euo pipefail

# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() {
    cat <<'EOF'
Usage: ./scripts/release_notes.sh VERSION

Print the CHANGELOG.md section for VERSION (without its heading) to stdout.
Exit 1 if CHANGELOG.md has no section for VERSION or the section is empty.
Run by .github/workflows/release.yml to build the release notes.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi
if [[ $# -ne 1 || "${1:-}" == -* || -z "${1:-}" ]]; then
    usage >&2
    exit 2
fi

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# Match heading prefix (includes release date) and stop at the next `## `.
notes="$(awk -v heading="## [${1}] - " '
    index($0, heading) == 1 { found = 1; next }
    found && /^## / { exit }
    found { print }
' "${ROOT_DIR}/CHANGELOG.md")"

# Command substitution strips trailing newlines; reject whitespace-only bodies.
[[ -n "${notes//[[:space:]]/}" ]] || fail "CHANGELOG.md has no notes for ${1}"
printf '%s\n' "${notes}"
