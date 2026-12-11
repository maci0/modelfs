#!/usr/bin/env python3
"""Probe peer /ping with an invalid bearer token.

Exits 0 on HTTP 401 or connection refused (prints SKIP); exits 1 otherwise.
"""

import sys
import urllib.error
import urllib.request

import peer_ping

HTTP_UNAUTHORIZED = 401
ARGC = 3  # prog + HOST PORT
MAX_PORT = 65535


def _parse_port(port_s: str) -> int | None:
    # ASCII digits only (matching daemon `parseStrictUint`): `str.isdigit()`
    # also accepts Unicode digits (some crash `int()`, e.g. '²'; others parse,
    # e.g. Arabic-Indic, fullwidth), silently accepting forms the daemon refuses.
    if not port_s or not port_s.isascii() or not port_s.isdigit():
        return None
    port = int(port_s)
    return port if 1 <= port <= MAX_PORT else None


def _valid_host(host: str) -> bool:
    # Reject hosts urllib would mangle or crash on (spaces raise InvalidURL
    # traceback; '/', '?', '#', '@' rewrite the URL authority silently).
    if not host or host != host.strip():
        return False
    if any(ch.isspace() or ch in "/?#@" for ch in host):
        return False
    # Bracketed IPv6 only; bare '::1' parses as host '::1:PORT' by luck.
    return not (":" in host and not (host.startswith("[") and host.endswith("]")))


def main(argv: list[str]) -> int:
    help_only = argv[1:] == ["-h"] or argv[1:] == ["--help"]
    if help_only or len(argv) != ARGC:
        print(
            f"Usage: {argv[0]} HOST PORT",
            file=sys.stdout if help_only else sys.stderr,
        )
        return 0 if help_only else 2
    host, port_s = argv[1], argv[2]
    port = _parse_port(port_s)
    if port is None:
        print(f"Error: port must be 1..{MAX_PORT}, got {port_s!r}", file=sys.stderr)
        return 2
    if not _valid_host(host):
        print(f"Error: invalid host {host!r}", file=sys.stderr)
        return 2
    return _probe(host, port)


def _probe(host: str, port: int) -> int:
    url = f"http://{host}:{port}/ping"
    headers = {"Authorization": "Bearer WRONG_TOKEN"}
    req = urllib.request.Request(url, headers=headers)
    try:
        # 30s timeout matches other probes so hung peers fail instead of stalling.
        with peer_ping.open_http(req, timeout=30):
            pass
    except urllib.error.HTTPError as e:
        if e.code == HTTP_UNAUTHORIZED:
            print("✓ rejected invalid PSK with HTTP 401")
            return 0
        print(f"Error: Expected 401, got {e.code}", file=sys.stderr)
        return 1
    except urllib.error.URLError as e:
        # Narrow URLError.reason (typed Any / optional) to object with fallback to e.
        reason: object = getattr(e, "reason", e)
        if isinstance(reason, ConnectionRefusedError) or "refused" in str(reason).lower():
            print(f"SKIP: no modelfs peer listening on {host}:{port}; start a cluster first")
            return 0
        print(f"Error: unexpected URL failure: {e}", file=sys.stderr)
        return 1
    else:
        print("Error: Unauthenticated request was allowed!", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
