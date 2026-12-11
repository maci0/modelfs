#!/usr/bin/env python3
"""Print one `stats.<name>` counter (or the caller's fallback) from status JSON on stdin.

Harness helper for run_cluster_e2e_9nodes.sh and run_vm_cluster_e2e.sh:
replaces four drifted inline `python3 -c` parsers. Missing/malformed/non-int
values print the fallback (default `0`) and exit 0 so polling loops keep
their previous fail-soft contract; only `--help` misuse exits 2.
"""

import json
import sys

ARGC_SHORT = 2  # prog + NAME
ARGC_LONG = 4  # prog + NAME + --fallback VALUE


def _stat(text: str, name: str, fallback: str) -> str:
    try:
        doc: object = json.loads(text)
    except ValueError:
        return fallback
    if not isinstance(doc, dict):
        return fallback
    stats: object = doc.get("stats")
    if not isinstance(stats, dict):
        return fallback
    value: object = stats.get(name)
    # bool is an int subclass; status counters are never booleans.
    if isinstance(value, bool) or not isinstance(value, int):
        return fallback
    return str(value)


def _main(argv: list[str]) -> int:
    help_only = argv[1:] == ["-h"] or argv[1:] == ["--help"]
    if help_only:
        print(f"Usage: {argv[0]} NAME [--fallback VALUE]")
        return 0
    if (
        len(argv) not in {ARGC_SHORT, ARGC_LONG}
        or argv[1].startswith("-")
        or (len(argv) == ARGC_LONG and argv[2] != "--fallback")
    ):
        print(f"Usage: {argv[0]} NAME [--fallback VALUE]", file=sys.stderr)
        return 2
    fallback = argv[3] if len(argv) == ARGC_LONG else "0"
    print(_stat(sys.stdin.read(), argv[1], fallback))
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
