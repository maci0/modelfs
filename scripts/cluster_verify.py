#!/usr/bin/env python3
"""Verify a running modelfs cluster over peer HTTP.

Waits for /ping on every node, then sweeps /have round-robin across nodes
(one piece per request), asserting nonzero X-Piece-Size, exact bitfield length
for TOTAL_PIECES, and bit i set. Exits nonzero on first failure.
"""

import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

# Sibling module (sys.path[0]): shared /ping readiness probe.
import peer_ping

ARGC = 6  # prog + REL PSK_FILE BASE_PORT NUM_NODES TOTAL_PIECES
MAX_PORT = 65535
READY_TIMEOUT_S = 30.0


def _strict_int(s: str) -> int:
    # Strict ASCII decimal like Zig parseStrictUint / peer_auth_probe._parse_port:
    # bare `int()` accepts '+18080', ' 18080 ', '1_8080', signs, surrounding
    # whitespace, and non-ASCII digits (`str.isdigit()` accepts Unicode digits
    # `int()` rejects, e.g. superscript two, or silently accepts, e.g.
    # Arabic-Indic) that the daemon refuses.
    if not s or not s.isascii() or not s.isdigit():
        raise ValueError(s)
    return int(s)


def _read_psk_token(psk_file: str) -> bytes | None:
    # Match main.zig loadPsk: read raw bytes and trim only b" \t\r\n" (not
    # str.strip(), which strips \v/\f). Decode latin-1 so http.client re-encodes
    # the Authorization header byte-exact.
    try:
        psk_bytes = Path(psk_file).read_bytes()
    except OSError:
        return None
    return b"Bearer " + psk_bytes.strip(b" \t\r\n")


def main(argv: list[str]) -> int:
    help_only = argv[1:] == ["-h"] or argv[1:] == ["--help"]
    if help_only or len(argv) != ARGC:
        print(
            f"Usage: {argv[0]} REL PSK_FILE BASE_PORT NUM_NODES TOTAL_PIECES",
            file=sys.stdout if help_only else sys.stderr,
        )
        return 0 if help_only else 2
    rel, psk_file = argv[1], argv[2]
    try:
        base_port, num_nodes, total_pieces = (
            _strict_int(argv[3]),
            _strict_int(argv[4]),
            _strict_int(argv[5]),
        )
    except ValueError:
        print(
            f"{argv[0]}: BASE_PORT, NUM_NODES, TOTAL_PIECES must be integers",
            file=sys.stderr,
        )
        return 2
    # Reject out-of-range ports and zero/negative counts (avoids modulo crash or vacuous pass).
    if base_port < 1 or base_port + num_nodes > MAX_PORT:
        print(f"{argv[0]}: BASE_PORT {base_port} out of range", file=sys.stderr)
        return 2
    if num_nodes < 1 or total_pieces < 1:
        print(
            f"{argv[0]}: NUM_NODES and TOTAL_PIECES must be >= 1 (got {num_nodes}, {total_pieces})",
            file=sys.stderr,
        )
        return 2

    token = _read_psk_token(psk_file)
    if token is None:
        print(f"{argv[0]}: cannot read PSK file {psk_file!r}", file=sys.stderr)
        return 1
    headers = {"Authorization": token.decode("latin-1")}

    # Poll readiness before starting the timed sweep.
    peer_ping.wait_for_peers_ready(
        [base_port + i for i in range(1, num_nodes + 1)], headers, READY_TIMEOUT_S
    )
    print(f"✓ All {num_nodes} peer nodes responding to HTTP /ping")

    t0 = time.monotonic()
    # Preserve non-UTF-8 path bytes via os.fsencode + quote_from_bytes (matches
    # daemon relOk; quote(rel) fails on surrogateescape).
    path_enc = urllib.parse.quote_from_bytes(os.fsencode(rel), safe="")

    for p_idx in range(total_pieces):
        target_node = (p_idx % num_nodes) + 1
        port = base_port + target_node

        have_url = f"http://127.0.0.1:{port}/have?path={path_enc}"
        have_req = urllib.request.Request(have_url, headers=headers)
        with peer_ping.open_http(have_req, timeout=30) as resp:
            # Require nonzero X-Piece-Size (guards against mixed piece grids).
            ps = resp.headers.get("X-Piece-Size")
            bits = resp.read()
            # /have bitfield: 1 bit/piece, (total_pieces+7)//8 bytes, LSB-first (HaveBits.hasPiece).
            want_len = (total_pieces + 7) // 8
            ps_ok = ps is not None and ps.isascii() and ps.isdigit() and int(ps) != 0
            # Check exact length before indexing to verify bit p_idx without IndexError.
            bit_set = len(bits) == want_len and (bits[p_idx // 8] & (1 << (p_idx % 8))) != 0
            if not ps_ok or len(bits) != want_len or not bit_set:
                if not ps_ok:
                    why = f"X-Piece-Size {ps!r}"
                elif len(bits) != want_len:
                    why = f"bitfield length {len(bits)} != {want_len} for {total_pieces} pieces"
                else:
                    why = f"missing piece {p_idx}"
                print(f"Node {target_node} /have {why}", file=sys.stderr)
                return 1

    t1 = time.monotonic()
    elapsed = t1 - t0
    print(f"✓ Verified /have endpoint across all {num_nodes} cluster nodes in {elapsed:.3f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
