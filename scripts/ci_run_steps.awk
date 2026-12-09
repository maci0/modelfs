# Extract every GitHub Actions `run:` step (inline or block scalar) to stdout for
# scripts/check.sh to shellcheck. Prefixes each step with `# modelfs-ci-run-step` so
# the gate verifies one block per `run:` key instead of silently linting nothing.
# Replaces YAML `${{ ... }}` expressions with GHA_EXPR so shellcheck parses them cleanly.

function gha(line) {
    gsub(/\$\{\{[^}]*\}\}/, "GHA_EXPR", line)
    return line
}

FNR == 1 { inblock = 0 }

{
    line = $0
    if (line ~ /^[[:space:]]*run:[[:space:]]*[^[:space:]]/) {
        sub(/^[[:space:]]*run:[[:space:]]*/, "", line)
        gsub(/^["\047]|["\047]$/, "", line)
        print "# modelfs-ci-run-step"
        if (line ~ /^[|>][-+]?[0-9]*$/) {
            ind = match($0, /[^ ]/) - 1
            inblock = 1
        } else if (line != "") {
            print gha(line)
        }
        next
    }
    if (inblock) {
        if (line ~ /^[[:space:]]*$/) {
            print ""
            next
        }
        if (match(line, /[^ ]/) - 1 > ind) {
            print gha(substr(line, ind + 1))
            next
        }
        inblock = 0
    }
}
