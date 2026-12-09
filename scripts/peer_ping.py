#!/usr/bin/env python3
"""Shared /ping readiness probe and http(s)-only urlopen wrapper for modelfs harnesses.

Polls daemons instead of fixed sleeps: HTTP errors (wrong PSK, 5xx) fail
immediately; only dial/OSError noise retries within the timeout budget.
"""

import sys
import time
import urllib.error
import urllib.request
from http.client import HTTPResponse

PING_BODY = b"ok"
REQUEST_TIMEOUT_S = 30.0
RETRY_INTERVAL_S = 0.2


def open_http(req: urllib.request.Request, timeout: float) -> HTTPResponse:
    """urlopen restricted to http(s); file: and custom schemes are refused."""
    url = req.full_url
    if not url.startswith(("http://", "https://")):
        sys.exit(f"refusing non-http URL {url!r}")
    resp = urllib.request.urlopen(req, timeout=timeout)  # ruff: ignore[suspicious-url-open-usage] -- http(s)-only scheme gate above
    if not isinstance(resp, HTTPResponse):
        sys.exit(f"expected HTTPResponse, got {type(resp).__name__}")
    return resp


def _ping_once(port: int, headers: dict[str, str]) -> bytes | None:
    """Send one /ping: return body on 2xx, exit immediately on HTTPError, None on OSError."""
    req = urllib.request.Request(f"http://127.0.0.1:{port}/ping", headers=headers)
    try:
        with open_http(req, timeout=REQUEST_TIMEOUT_S) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        sys.exit(f"node on port {port}: /ping rejected with HTTP {e.code}")
    except OSError:
        return None


def wait_for_ping(port: int, headers: dict[str, str], timeout_s: float) -> None:
    """Poll one node's /ping until it answers ok, or fail after timeout_s."""
    deadline = time.monotonic() + timeout_s
    while True:
        body = _ping_once(port, headers)
        if body is not None:
            if body != PING_BODY:
                sys.exit(f"node on port {port}: /ping answered with an unexpected body")
            return
        if time.monotonic() >= deadline:
            sys.exit(
                f"node on port {port}: no working listener within "
                f"{timeout_s:.0f}s (daemon failed to start or died)"
            )
        time.sleep(RETRY_INTERVAL_S)


def wait_for_peers_ready(ports: list[int], headers: dict[str, str], timeout_s: float) -> None:
    """Poll all ports' /ping under one shared timeout_s budget."""
    deadline = time.monotonic() + timeout_s
    for port in ports:
        wait_for_ping(port, headers, max(deadline - time.monotonic(), 0.0))


def main(argv: list[str]) -> int:
    """Direct invocation is not a probe: this file is imported by the other CLIs."""
    help_only = argv[1:] == ["-h"] or argv[1:] == ["--help"]
    print(
        "Usage: import peer_ping from cluster_verify.py or "
        "run_benchmarks_and_plots.py (not a standalone command)",
        file=sys.stdout if help_only else sys.stderr,
    )
    return 0 if help_only else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
