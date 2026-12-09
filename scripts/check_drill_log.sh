#!/usr/bin/env bash
# Daily alarm for the monthly restore-drill log (paired with
# scripts/nas/modelfs-drill-log.service). Fails when the newest UTC stamp is
# missing, unparseable, future-dated, or older than MF_DRILL_LOG_MAX_AGE
# (default 35 days). Matches only full dr_restore_drill.sh records (UTC stamp,
# snapshot, " ok ", and measured fields) so stray prose (e.g. old
# modelfs-backup-config captures) or bare "stamp ... ok" notes cannot break or
# silence the alarm.
set -euo pipefail

die() {
    echo "drill-log FAIL: $1" >&2
    exit 1
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat <<'EOF'
Usage: ./scripts/check_drill_log.sh

Failure to find a drill record is an alarm, including a file whose only
records are bare "stamp ... ok" notes with none of the measured fields
the drill appends.

Fail if the restore-drill artifact log is missing, empty, unparseable,
stamped in the future, or older than MF_DRILL_LOG_MAX_AGE seconds
(default 3024000 = 35 days). MF_DRILL_LOG relocates the log (default
/var/log/modelfs-drill.log). A drill record is a UTC stamp, a snapshot
name, " ok ", and the measured fields (snap_age_s=, clone_s=, drift=,
sample=, replica=) the drill stamps beside it; other lines are skipped.
Exit 0 means the newest such record is inside that window. A
file whose newest line is not a drill record still passes when an
earlier record is fresh.
EOF
    exit 0
fi
if [[ $# -gt 0 ]]; then
    echo "Usage: ./scripts/check_drill_log.sh" >&2
    exit 2
fi

LOG_FILE="${MF_DRILL_LOG:-/var/log/modelfs-drill.log}"
MAX_AGE="${MF_DRILL_LOG_MAX_AGE:-3024000}"
case "${MAX_AGE}" in
    '' | *[!0-9]*)
        die "MF_DRILL_LOG_MAX_AGE must be a whole number of seconds, got '${MAX_AGE}'"
        ;;
    *)
        ;;
esac
# 10# avoids bash octal parsing on leading zeros (08 errors, 010 == 8); 10 digits
# (~317 years) fits signed 64-bit $(( )).
if [[ "${#MAX_AGE}" -gt 10 ]]; then
    die "MF_DRILL_LOG_MAX_AGE must be a whole number of seconds, got '${MAX_AGE}'"
fi
MAX_AGE=$((10#${MAX_AGE}))

if [[ ! -e "${LOG_FILE}" ]]; then
    die "drill log ${LOG_FILE} is missing: the monthly restore drill has never written an artifact (docs/recovery.md section 6)"
fi
if [[ ! -f "${LOG_FILE}" ]]; then
    die "drill log ${LOG_FILE} is not a regular file"
fi
if [[ ! -s "${LOG_FILE}" ]]; then
    die "drill log ${LOG_FILE} is empty: the monthly restore drill has no successful run recorded"
fi

# Select the greatest UTC stamp (not the last line) among full drill records
# (UTC stamp, snapshot, " ok ", snap_age_s=/clone_s=/drift=/sample=/replica=):
# skips non-drill prose and bare "ok" notes, and survives clock steps back that
# leave a fresher record above an older one (fixed-width stamps sort lexically).
LINE="$(awk '
    NF && $1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z$/ \
        && $2 ~ /@/ && $3 == "ok" \
        && index($0, " snap_age_s=") && index($0, " clone_s=") \
        && index($0, " drift=") && index($0, " sample=") && index($0, " replica=") {
        if ($1 > stamp) {
            stamp = $1
            line = $0
        }
    }
    END { print line }
' "${LOG_FILE}")"
if [[ -z "${LINE}" ]]; then
    die "drill log ${LOG_FILE} has no drill record (a UTC stamp, snapshot, \" ok \", and snap_age_s=/clone_s=/drift=/sample=/replica= fields): the monthly restore drill has no successful run recorded"
fi

STAMP="${LINE%% *}"
case "${STAMP}" in
    [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z)
        ;;
    *)
        die "newest drill record is not a UTC stamp (YYYY-MM-DDTHH:MM:SSZ): ${LINE}"
        ;;
esac

# Require GNU date (-d and %s, unlike BSD/macOS date -j -f); fail early with a
# clear message on unsupported hosts.
if ! date -u -d "1970-01-01T00:00:00Z" +%s >/dev/null 2>&1; then
    ver="$(date --version 2>/dev/null | head -1 || echo BSD date)"
    die "GNU date is required (need date -u -d and %s); this host has ${ver}"
fi
STAMP_EPOCH="$(date -u -d "${STAMP}" +%s)" || die "cannot parse stamp ${STAMP} as UTC"
NOW="$(date -u +%s)"
AGE=$((NOW - STAMP_EPOCH))
if [[ "${AGE}" -lt 0 ]]; then
    die "newest drill log stamp ${STAMP} is in the future of now ${NOW}: host clock and the log disagree"
fi
if [[ "${AGE}" -gt "${MAX_AGE}" ]]; then
    die "newest drill log entry is ${AGE}s old, past the ${MAX_AGE}s limit: the monthly restore drill has not succeeded recently (docs/recovery.md section 6)"
fi
echo "drill-log OK: ${STAMP} (${AGE}s ago)"
