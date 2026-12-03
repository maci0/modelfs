#!/usr/bin/env python3
"""Run live latency, throughput, and cluster-scaling benchmarks and plot them.

Numbers come from the machine running the script, so by default the report and
figures land in .scratch/benchmarks/ (gitignored); pass --update-docs to
regenerate the tracked docs/benchmarks.md and docs/figures/.
"""

import argparse
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from html import escape
from pathlib import Path

# Sibling modules (this directory is sys.path[0] when the script runs): the
# daemon-readiness policy shared with cluster_verify.py, and the
# capitalized-usage parser shared with sbom.py.
import cli_parser
import peer_ping


class _Args(argparse.Namespace):
    """Typed CLI arguments so mypy checks every attribute access."""

    update_docs: bool
    cpu: str


@dataclass(slots=True)
class _Provenance:
    """Toolchain, revision, build target, and host metadata for one run."""

    git_rev: str
    zig_version: str
    build_flags: str
    arch: str
    kernel: str
    cpu_model: str


def _bearer_headers(psk: str) -> dict[str, str]:
    """Bearer headers naming the per-run benchmark PSK, for every probe and fetch."""
    return {"Authorization": f"Bearer {psk}"}


_SCRIPT = os.fspath(Path(__file__).resolve())


def project_root() -> Path:
    """Directory holding build.zig.zon, found by walking up from this file."""
    for d in Path(_SCRIPT).parents:
        if (d / "build.zig.zon").is_file():
            return d
    sys.exit(f"cannot find build.zig.zon above {_SCRIPT}")


_ROOT = project_root()

# Same convention as scripts/check.sh: when the pinned .venv exists, run under
# it, so benchmarks use the declared interpreter (.python-version) instead of
# whatever python3 is first on PATH.
_VENV_PYTHON = _ROOT / ".venv" / "bin" / "python3"

# Run artifacts stay on disk in the gitignored scratch dir. The default
# tempfile location is /tmp, which is tmpfs here: a benchmark that writes
# piece caches there is charged to RAM and competes with the thing measured.
_SCRATCH = _ROOT / ".scratch"


def reexec_under_venv() -> None:
    if not _VENV_PYTHON.is_file() or Path(sys.executable).samefile(_VENV_PYTHON):
        return
    # Absolute path of this tree's pinned interpreter; argv is that path plus
    # this script. os.execv is the no-shell form (S605 would be the risk).
    os.execv(  # ruff: ignore[start-process-with-no-shell] -- argv is the absolute venv interpreter path
        os.fspath(_VENV_PYTHON), [os.fspath(_VENV_PYTHON), _SCRIPT, *sys.argv[1:]]
    )


def require_fuse() -> None:
    """Fail with named problems instead of nine daemons dying obscurely later."""
    problems: list[str] = []
    if not Path("/dev/fuse").exists():
        problems.append("/dev/fuse is missing")
    if shutil.which("fusermount3") is None:
        problems.append("no fusermount3 helper on PATH")
    if problems:
        sys.exit(
            "cannot run benchmarks: "
            + "; ".join(problems)
            + " -- every benchmark mounts a live FUSE filesystem (see CONTRIBUTING.md)"
        )


def unmount(mount_dir: str) -> None:
    """Best-effort unmount via whichever FUSE helper exists (libfuse3 first)."""
    helper = shutil.which("fusermount3") or shutil.which("fusermount") or shutil.which("umount")
    if helper is None:
        return
    # argv is a resolved helper plus fixed -u; no shell, no user input.
    subprocess.run([helper, "-u", mount_dir], capture_output=True, check=False)  # ruff: ignore[subprocess-without-shell-equals-true] -- resolved helper path, fixed args, no shell


def stop_mount(p: subprocess.Popen[bytes], mount_dir: str) -> None:
    """Tear down one benchmark mount daemon on every exit path.

    terminate() without wait() would leave an unreaped child holding its peer
    port and FUSE mount until interpreter exit; a skipped teardown (benchmark
    mismatch or HTTP failure) would orphan the daemon across runs.
    """
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    unmount(mount_dir)


@dataclass(slots=True)
class _MountSpec:
    mount_dir: str
    cache_dir: str
    node_id: str
    port: int
    piece: str


def start_mount(
    bin_path: str, origin_dir: str, psk_file: str, spec: _MountSpec
) -> subprocess.Popen[bytes]:
    # Scrub caller MODELFS_* knobs so inherited MODELFS_LOG, MODELFS_PSK_VALUE,
    # or typo'd variables cannot perturb or abort benchmark mounts; pin --log err.
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("MODELFS_")}
    # argv is this tree's benchmark binary plus fixed mount flags.
    return subprocess.Popen(  # ruff: ignore[subprocess-without-shell-equals-true] -- resolved binary path, fixed mount flags, no shell
        [
            bin_path,
            "mount",
            spec.mount_dir,
            "--origin",
            origin_dir,
            "--cache",
            spec.cache_dir,
            "--id",
            spec.node_id,
            "--listen",
            f"127.0.0.1:{spec.port}",
            "--psk",
            psk_file,
            "--piece",
            spec.piece,
            "--log",
            "err",
        ],
        env=clean_env,
    )


def _read_cpu_model() -> str:
    """Best-effort CPU model line from /proc/cpuinfo (Linux)."""
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith(("model name", "Model", "Hardware")) and ":" in line:
                val = line.split(":", 1)[1].strip()
                if val:
                    return val
    return platform.processor() or platform.machine()


def _collect_provenance(zig: str, cpu: str) -> _Provenance:
    """Record exact revision, toolchain, target CPU, and host metadata."""
    git_rev = "unknown"
    git = shutil.which("git")
    if git is not None:
        gr = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] -- resolved git binary, fixed args, no shell
            [git, "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            cwd=_ROOT,
        )
        if gr.returncode == 0 and gr.stdout.strip():
            git_rev = gr.stdout.strip()
            st = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] -- resolved git binary, fixed args, no shell
                [git, "status", "--porcelain"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                cwd=_ROOT,
            )
            if st.returncode == 0 and st.stdout.strip():
                git_rev = f"{git_rev}-dirty"
    zr = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] -- resolved zig binary, fixed args, no shell
        [zig, "version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        cwd=_ROOT,
    )
    zig_ver = zr.stdout.strip() if zr.returncode == 0 and zr.stdout.strip() else "unknown"
    return _Provenance(
        git_rev=git_rev,
        zig_version=zig_ver,
        build_flags=f"-Doptimize=fast -Dcpu={cpu}",
        arch=platform.machine(),
        kernel=platform.release(),
        cpu_model=_read_cpu_model(),
    )


def build_modelfs(cpu: str) -> tuple[str, _Provenance]:
    print(f"=== Building modelfs binary (-Doptimize=fast -Dcpu={cpu}) ===")
    # fast + explicit -Dcpu: default 'baseline' matches shipped release ISA
    # (SSE2 on x86_64, NEON on aarch64) instead of silently enabling host
    # extensions like AVX2 that shipped x86_64 binaries do not use.
    # Isolate the output per ISA level under .scratch/ via --prefix so baseline
    # and native binaries stay clearly named and never clobber zig-out/bin/modelfs.
    zig = shutil.which("zig")
    if zig is None:
        sys.exit("zig not found on PATH -- see CONTRIBUTING.md")
    _SCRATCH.mkdir(parents=True, exist_ok=True)
    prefix = _SCRATCH / f"bench-bin-{cpu}"
    # argv is the resolved zig binary plus fixed build flags; no shell.
    res = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] -- resolved zig binary, fixed build flags, no shell
        [zig, "build", "-Doptimize=fast", f"-Dcpu={cpu}", "--prefix", os.fspath(prefix)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        cwd=_ROOT,
    )
    if res.returncode != 0:
        print("Build failed:", res.stderr, file=sys.stderr)
        sys.exit(1)
    bin_path = prefix / "bin" / "modelfs"
    if not bin_path.is_file():
        sys.exit(f"Binary missing at {bin_path}")
    return os.fspath(bin_path), _collect_provenance(zig, cpu)


def make_origin_and_psk(temp_dir: str) -> tuple[str, str, dict[str, str]]:
    """Fresh empty origin dir plus a 0600 per-run random PSK file and headers.

    A fresh random PSK per benchmark run ensures a stale orphan daemon left
    holding a benchmark port from an earlier crashed run immediately answers
    HTTP 401 on /ping instead of racing `p.poll()` with HTTP 200.
    """
    origin_dir = Path(temp_dir) / "origin"
    psk_file = Path(temp_dir) / "modelfs.psk"
    origin_dir.mkdir(parents=True, exist_ok=True)
    psk = secrets.token_hex(16)
    # UTF-8 named: this file is the daemon's --psk input, read back byte-exact
    # by the verifier and trimmed to " \t\r\n" on both sides.
    with psk_file.open("w", encoding="utf-8") as f:
        f.write(psk + "\n")
    psk_file.chmod(0o600)
    return os.fspath(origin_dir), os.fspath(psk_file), _bearer_headers(psk)


def _ping_nodes(num_nodes: int, headers: dict[str, str]) -> None:
    """Sequential /ping across the first `num_nodes` loopback listeners."""
    for i in range(1, num_nodes + 1):
        port = 19100 + i
        url = f"http://127.0.0.1:{port}/ping"
        req = urllib.request.Request(url, headers=headers)
        with peer_ping.open_http(req, timeout=30) as resp:
            body = resp.read()
        if body != b"ok":
            sys.exit(f"node on port {port}: /ping answered with an unexpected body")


def run_cluster_latency_benchmark(
    bin_path: str,
) -> tuple[list[int], list[float], list[tuple[float, float]]]:
    print("=== Benchmark 1: /ping latency vs cluster size ===")
    _SCRATCH.mkdir(parents=True, exist_ok=True)
    temp_dir = tempfile.mkdtemp(prefix="bench-cluster-", dir=_SCRATCH)
    try:
        origin_dir, psk_file, headers = make_origin_and_psk(temp_dir)

        node_counts = [1, 3, 5, 7, 9]
        latencies_ms: list[float] = []
        latencies_range_ms: list[tuple[float, float]] = []

        procs = []
        # The guard opens before the first daemon spawns: a failure partway
        # through the loop (mkdir/Popen raising) must still tear down every
        # daemon already started, not orphan it with its FUSE mount and port.
        try:
            for i in range(1, 10):
                cache_dir = Path(temp_dir) / f"cache_{i}"
                mount_dir = Path(temp_dir) / f"mount_{i}"
                cache_dir.mkdir(parents=True, exist_ok=True)
                mount_dir.mkdir(parents=True, exist_ok=True)
                port = 19100 + i
                p = start_mount(
                    bin_path,
                    origin_dir,
                    psk_file,
                    _MountSpec(
                        os.fspath(mount_dir),
                        os.fspath(cache_dir),
                        f"node_{i}",
                        port,
                        "4M",
                    ),
                )
                procs.append((p, port, os.fspath(mount_dir)))

            # Every listener must be up before the timed sweep: poll instead
            # of a fixed sleep, whose guess would otherwise surface inside
            # the measured window as ConnectionRefused.
            for p, port, _ in procs:
                peer_ping.wait_for_ping(port, headers, 30.0)
                if p.poll() is not None:
                    sys.exit(
                        f"daemon on port {port} exited during startup "
                        "(port held by a stale process?)"
                    )

            # Warm up all listeners once, then measure 6 symmetric interleaved
            # rounds (3 ascending, 3 descending) and retain all per-round times
            # so host jitter is visible alongside the best-of-6 headline.
            _ping_nodes(max(node_counts), headers)
            samples_sec: dict[int, list[float]] = {n: [] for n in node_counts}
            for round_idx in range(6):
                order = node_counts if round_idx % 2 == 0 else list(reversed(node_counts))
                for num_nodes in order:
                    t0 = time.monotonic()
                    _ping_nodes(num_nodes, headers)
                    samples_sec[num_nodes].append(time.monotonic() - t0)
            for num_nodes in node_counts:
                secs = samples_sec[num_nodes]
                lo_ms = round(min(secs) * 1000.0, 2)
                hi_ms = round(max(secs) * 1000.0, 2)
                latencies_ms.append(lo_ms)
                latencies_range_ms.append((lo_ms, hi_ms))
                print(
                    f"  Nodes: {num_nodes} -> Total Latency: {lo_ms} ms "
                    f"(6-round range: {lo_ms}-{hi_ms} ms)"
                )
        finally:
            # Every spawned mount daemon must die even when a spawn or probe
            # raises; otherwise orphans hold ports and stale FUSE mounts.
            for p, _, mount_dir_str in procs:
                stop_mount(p, mount_dir_str)

        return node_counts, latencies_ms, latencies_range_ms
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@dataclass(slots=True)
class _EngineSweep:
    """Everything one sweep config needs beyond its piece size."""

    bin_path: str
    origin_dir: str
    psk_file: str
    headers: dict[str, str]
    temp_dir: str
    file_mib: int
    span_bytes: int


def _measure_sendfile_config(
    sweep: _EngineSweep,
    idx: int,
    label: str,
    test_file: str,
) -> list[float]:
    """One piece-size point of Benchmark 2: hydrate 256 MiB, sync, warm up, and
    return the 3 timed `/data` transfer durations in seconds (includes at-rest
    BLAKE3 verification in `verifyRange` plus zero-copy `sendfile`)."""
    cache_dir = Path(sweep.temp_dir) / f"cache_{idx}"
    mount_dir = Path(sweep.temp_dir) / f"mount_{idx}"
    cache_dir.mkdir(parents=True, exist_ok=True)
    mount_dir.mkdir(parents=True, exist_ok=True)
    port = 19600 + idx
    p = start_mount(
        sweep.bin_path,
        sweep.origin_dir,
        sweep.psk_file,
        _MountSpec(
            os.fspath(mount_dir),
            os.fspath(cache_dir),
            f"node_size_{label}",
            port,
            label,
        ),
    )
    try:
        headers = sweep.headers
        peer_ping.wait_for_ping(port, headers, 30.0)
        if p.poll() is not None:
            sys.exit(
                f"daemon for {label} exited during startup (port {port} held by a stale process?)"
            )
        mount_file_path = mount_dir / test_file
        if not mount_file_path.exists():
            sys.exit(f"mounted file missing before hydration for {label}: {mount_file_path}")
        _drain_read(mount_file_path, sweep.span_bytes)
        os.sync()

        # One warmup pass plus 3 timed passes.
        _fetch_span(port, headers, sweep.span_bytes, label, filename=test_file)
        return _timed_passes(
            3, lambda: _fetch_span(port, headers, sweep.span_bytes, label, filename=test_file)
        )
    finally:
        stop_mount(p, os.fspath(mount_dir))
        shutil.rmtree(Path(sweep.origin_dir) / ".cluster", ignore_errors=True)
        shutil.rmtree(cache_dir, ignore_errors=True)
        shutil.rmtree(mount_dir, ignore_errors=True)
        os.sync()


def _rate_range_mibs(mib: float, passes: list[float]) -> tuple[float, float]:
    rates = [mib / max(sec, 0.0001) for sec in passes]
    return round(min(rates), 2), round(max(rates), 2)


def run_throughput_vs_piece_size_benchmark(
    bin_path: str,
) -> tuple[list[str], list[float], list[tuple[float, float]]]:
    print(
        "=== Benchmark 2: verified HTTP /data throughput vs piece size (fixed 256 MiB payload) ==="
    )
    _SCRATCH.mkdir(parents=True, exist_ok=True)
    temp_dir = tempfile.mkdtemp(prefix="bench-size-", dir=_SCRATCH)
    try:
        origin_dir, psk_file, headers = make_origin_and_psk(temp_dir)
        chunk_labels = [c[0] for c in _PIECE_CONFIGS]
        payload_mib = 256
        payload_bytes = payload_mib * 1024 * 1024
        test_file = "sendfile_256m.bin"
        file_path = Path(origin_dir) / test_file
        seed = os.urandom(4 * 1024 * 1024)
        with file_path.open("wb") as f:
            for _ in range(payload_mib // 4):
                f.write(seed)

        sweep = _EngineSweep(
            bin_path=bin_path,
            origin_dir=origin_dir,
            psk_file=psk_file,
            headers=headers,
            temp_dir=temp_dir,
            file_mib=payload_mib,
            span_bytes=payload_bytes,
        )
        # Walk piece sizes in opposing orders (ascending then descending),
        # average their best-of-3 elapsed times so every config sits at the same
        # run midpoint (canceling linear thermal or SSD SLC-cache drift of
        # either sign), and retain all 6 timed pass durations to report spread.
        n_cfg = len(_PIECE_CONFIGS)
        elapsed_sum = [0.0] * n_cfg
        all_passes: list[list[float]] = [[] for _ in range(n_cfg)]
        for order in (list(range(n_cfg)), list(reversed(range(n_cfg)))):
            for idx in order:
                label = _PIECE_CONFIGS[idx][0]
                passes = _measure_sendfile_config(sweep, idx, label, test_file)
                elapsed_sum[idx] += min(passes)
                all_passes[idx].extend(passes)

        throughputs_mibs: list[float] = []
        throughputs_range: list[tuple[float, float]] = []
        for idx, (label, _) in enumerate(_PIECE_CONFIGS):
            mean_sec = 0.5 * elapsed_sum[idx]
            mibs = round(sweep.file_mib / max(mean_sec, 0.0001), 2)
            lo_r, hi_r = _rate_range_mibs(sweep.file_mib, all_passes[idx])
            throughputs_mibs.append(mibs)
            throughputs_range.append((lo_r, hi_r))
            print(
                f"  Piece size: {label:>4} ({sweep.file_mib:>5.2f} MiB) -> "
                f"Throughput: {mibs:>7.2f} MiB/s "
                f"(6-pass range: {lo_r:.0f}-{hi_r:.0f} MiB/s, "
                f"mean best-of-3: {mean_sec * 1000:>6.2f} ms)"
            )
        return chunk_labels, throughputs_mibs, throughputs_range
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _timed_passes(
    reps: int, fn: Callable[[], None], setup: Callable[[], None] | None = None
) -> list[float]:
    """Elapsed wall times for `reps` identical runs: returning every pass lets
    callers take `min(passes)` for the best-of-N headline while preserving the
    full per-pass spread. `setup`, when given, runs before each timed pass and
    is not measured (the write benchmark uses it to remove the previous pass's
    file, so every pass creates fresh)."""
    passes: list[float] = []
    for _ in range(reps):
        if setup is not None:
            setup()
        t0 = time.monotonic()
        fn()
        passes.append(time.monotonic() - t0)
    return passes


def _drain_read(path: Path, expected_bytes: int, chunk: int = 1024 * 1024) -> None:
    got = 0
    with path.open("rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            got += len(block)
    if got != expected_bytes:
        sys.exit(f"read size mismatch for {path}: got {got}, want {expected_bytes}")


def _copy_through(src: Path, dst: Path, expected_bytes: int, chunk: int = 1024 * 1024) -> None:
    written = 0
    with src.open("rb") as src_f, dst.open("wb") as dst_f:
        while True:
            block = src_f.read(chunk)
            if not block:
                break
            written += dst_f.write(block)
    if written != expected_bytes or dst.stat().st_size != expected_bytes:
        sys.exit(
            f"write size mismatch for {dst}: wrote {written}, "
            f"stat {dst.stat().st_size}, want {expected_bytes}"
        )


def _fetch_span(
    port: int,
    headers: dict[str, str],
    span_bytes: int,
    label: str,
    *,
    filename: str = "big.bin",
) -> None:
    """One peer-style range fetch of the first `span_bytes` of `filename`."""
    path_enc = urllib.parse.quote(filename, safe="")
    data_url = f"http://127.0.0.1:{port}/data?path={path_enc}"
    req = urllib.request.Request(
        data_url, headers={**headers, "Range": f"bytes=0-{span_bytes - 1}"}
    )
    with peer_ping.open_http(req, timeout=60) as resp:
        got = 0
        while True:
            block = resp.read(1024 * 1024)
            if not block:
                break
            got += len(block)
    if got != span_bytes:
        sys.exit(f"span size mismatch for {label}: {got}")


def _measure_engine_config(
    sweep: _EngineSweep,
    idx: int,
    cfg: tuple[str, int],
) -> tuple[list[float], list[float], list[float]]:
    """One piece-size point of the engine sweep: mount a fresh daemon, warm
    each operation, and return the 3 timed elapsed-second lists for (read,
    write-through, HTTP span). Fresh cache per point: a sidecar written under a
    different piece grid is discarded on load."""
    label = cfg[0]
    cache_dir = Path(sweep.temp_dir) / f"cache_{idx}"
    mount_dir = Path(sweep.temp_dir) / f"mount_{idx}"
    cache_dir.mkdir(parents=True, exist_ok=True)
    mount_dir.mkdir(parents=True, exist_ok=True)
    port = 19700 + idx
    p = start_mount(
        sweep.bin_path,
        sweep.origin_dir,
        sweep.psk_file,
        _MountSpec(
            os.fspath(mount_dir),
            os.fspath(cache_dir),
            f"node_engine_{label}",
            port,
            label,
        ),
    )
    try:
        headers = sweep.headers
        peer_ping.wait_for_ping(port, headers, 30.0)
        # The per-run random PSK rejects orphan modelfs daemons with HTTP 401;
        # keep p.poll() as defense in depth in case a non-modelfs listener
        # answers HTTP 200 ok while this child exited on bind.
        if p.poll() is not None:
            sys.exit(
                f"daemon for {label} exited during startup (port {port} held by a stale process?)"
            )

        mounted_big = mount_dir / "big.bin"
        expected_bytes = sweep.file_mib * 1024 * 1024
        # Cold pass: hydrate every piece once, flush dirty writeback, then run
        # one untimed warmup read to repopulate the OS page cache (hydration
        # calls fadvise(DONTNEED) on every piece) before timing 3 passes.
        _drain_read(mounted_big, expected_bytes)
        os.sync()
        _drain_read(mounted_big, expected_bytes)
        r_passes = _timed_passes(3, lambda: _drain_read(mounted_big, expected_bytes))

        out = mount_dir / "written.bin"
        big = Path(sweep.origin_dir) / "big.bin"

        def _prep_write() -> None:
            out.unlink(missing_ok=True)
            os.sync()

        # Untimed warmup pass exercises create/write/release before timing;
        # each timed pass then starts from a fresh name via `_prep_write` after
        # syncing dirty pages so a rewrite over the previous pass's file never
        # measures an in-place overwrite with extents already allocated.
        _prep_write()
        _copy_through(big, out, expected_bytes)
        w_passes = _timed_passes(
            3,
            lambda: _copy_through(big, out, expected_bytes),
            setup=_prep_write,
        )
        out.unlink(missing_ok=True)
        os.sync()

        # Untimed warmup pass primes manifest loading and TCP/worker-pool state
        # before timing 3 HTTP range fetches.
        _fetch_span(port, headers, sweep.span_bytes, label)
        h_passes = _timed_passes(3, lambda: _fetch_span(port, headers, sweep.span_bytes, label))

        return r_passes, w_passes, h_passes
    finally:
        stop_mount(p, os.fspath(mount_dir))
        shutil.rmtree(Path(sweep.origin_dir) / ".cluster", ignore_errors=True)
        shutil.rmtree(cache_dir, ignore_errors=True)
        shutil.rmtree(mount_dir, ignore_errors=True)
        os.sync()


@dataclass(slots=True)
class _EngineSweepResult:
    labels: list[str]
    read_mibs: list[float]
    write_mibs: list[float]
    http_mibs: list[float]
    read_range: list[tuple[float, float]]
    write_range: list[tuple[float, float]]
    http_range: list[tuple[float, float]]


def _summarize_sweep_rates(
    mib: float,
    sec_sums: list[float],
    all_passes: list[list[float]],
) -> tuple[list[float], list[tuple[float, float]]]:
    rates = [round(mib / max(0.5 * s, 0.0001), 2) for s in sec_sums]
    ranges = [_rate_range_mibs(mib, passes) for passes in all_passes]
    return rates, ranges


def run_engine_io_vs_piece_size_benchmark(bin_path: str) -> _EngineSweepResult:
    """Engine-shaped I/O against a real multi-piece file, across piece
    sizes: warm read and write-through through the FUSE mount (what
    llama.cpp and vLLM actually do), plus a peer-style HTTP range fetch of
    a 64 MiB span. The file is a fixed 256 MiB, decoupled from the piece
    size, so the sweep measures grid granularity rather than file size."""
    print("=== Benchmark 3: engine I/O vs piece size (256 MiB file) ===")
    _SCRATCH.mkdir(parents=True, exist_ok=True)
    temp_dir = tempfile.mkdtemp(prefix="bench-engine-", dir=_SCRATCH)
    sweep = _EngineSweep(
        bin_path=bin_path,
        origin_dir="",
        psk_file="",
        headers={},
        temp_dir=temp_dir,
        file_mib=256,
        span_bytes=64 * 1024 * 1024,
    )
    try:
        origin_dir, psk_file, headers = make_origin_and_psk(temp_dir)
        sweep.origin_dir = origin_dir
        sweep.psk_file = psk_file
        sweep.headers = headers
        # One 256 MiB incompressible file shared by every config: the origin
        # does not care about the piece grid, and regenerating 256 MiB of
        # urandom per point would only burn wall time.
        big_src = Path(origin_dir) / "big.bin"
        seed = os.urandom(4 * 1024 * 1024)
        with big_src.open("wb") as f:
            for _ in range(sweep.file_mib // 4):
                f.write(seed)

        labels = [c[0] for c in _PIECE_CONFIGS]
        n_cfg = len(_PIECE_CONFIGS)
        read_sec_sum, write_sec_sum, http_sec_sum = [0.0] * n_cfg, [0.0] * n_cfg, [0.0] * n_cfg
        read_all: list[list[float]] = [[] for _ in range(n_cfg)]
        write_all: list[list[float]] = [[] for _ in range(n_cfg)]
        http_all: list[list[float]] = [[] for _ in range(n_cfg)]

        # Two opposing-order passes (ascending then descending) averaging
        # best-of-3 elapsed seconds so every config sits at the same midpoint
        # (canceling linear SSD SLC-cache or thermal drift of either sign),
        # while retaining all 6 timed pass durations per metric for spread.
        for order in (list(range(n_cfg)), list(reversed(range(n_cfg)))):
            for idx in order:
                r_passes, w_passes, h_passes = _measure_engine_config(
                    sweep, idx, _PIECE_CONFIGS[idx]
                )
                read_sec_sum[idx] += min(r_passes)
                write_sec_sum[idx] += min(w_passes)
                http_sec_sum[idx] += min(h_passes)
                read_all[idx].extend(r_passes)
                write_all[idx].extend(w_passes)
                http_all[idx].extend(h_passes)

        span_mib = sweep.span_bytes / (1024.0 * 1024.0)
        read_mbps, read_range = _summarize_sweep_rates(sweep.file_mib, read_sec_sum, read_all)
        write_mbps, write_range = _summarize_sweep_rates(sweep.file_mib, write_sec_sum, write_all)
        http_mbps, http_range = _summarize_sweep_rates(span_mib, http_sec_sum, http_all)
        for idx, label in enumerate(labels):
            rr, wr, hr = read_range[idx], write_range[idx], http_range[idx]
            print(
                f"  Piece size: {label:>4} -> "
                f"warm read {read_mbps[idx]:>7.2f} ({rr[0]:.0f}-{rr[1]:.0f}) MiB/s, "
                f"write-through {write_mbps[idx]:>7.2f} ({wr[0]:.0f}-{wr[1]:.0f}) MiB/s, "
                f"HTTP span {http_mbps[idx]:>7.2f} ({hr[0]:.0f}-{hr[1]:.0f}) MiB/s"
            )

        return _EngineSweepResult(
            labels=labels,
            read_mibs=read_mbps,
            write_mibs=write_mbps,
            http_mibs=http_mbps,
            read_range=read_range,
            write_range=write_range,
            http_range=http_range,
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


# The piece-size sweep both measured sweeps walk. 128M and 256M sit past the
# 8M default to show where bigger chunks stop paying; every entry is a legal
# --piece value (parseSize accepts 1024-based K/M/G up to u32 max bytes).
_PIECE_CONFIGS = [
    ("256K", 256 * 1024),
    ("512K", 512 * 1024),
    ("1M", 1 * 1024 * 1024),
    ("2M", 2 * 1024 * 1024),
    ("4M", 4 * 1024 * 1024),
    ("8M", 8 * 1024 * 1024),
    ("16M", 16 * 1024 * 1024),
    ("32M", 32 * 1024 * 1024),
    ("64M", 64 * 1024 * 1024),
    ("128M", 128 * 1024 * 1024),
    ("256M", 256 * 1024 * 1024),
]

_FONT = "DejaVu Sans, sans-serif"
_HEADROOM = 1.15
_Y_TICKS = 4
_BAR_FRACTION = 0.55
_LINE_BOX = (650, 400, 56, 20, 44, 52)
_BAR_BOX = (750, 420, 56, 20, 44, 64)
_TIER_BOX = (650, 420, 56, 20, 44, 64)


@dataclass(slots=True)
class _Box:
    width: int
    height: int
    left: int
    right: int
    top: int
    bottom: int

    @property
    def plot_w(self) -> int:
        return self.width - self.left - self.right

    @property
    def plot_h(self) -> int:
        return self.height - self.top - self.bottom


@dataclass(slots=True)
class _BarSpec:
    title: str
    box: _Box
    xlabel: str
    ylabel: str
    value_fmt: str


def _svg_escape(text: str) -> str:
    return escape(text, quote=True)


def _axis_max(values: list[float]) -> float:
    peak = max(values, default=0.0)
    if peak <= 0:
        return 1.0
    return peak * _HEADROOM


def _fmt_tick(value: float) -> str:
    text = f"{value:.2f}"
    if text.endswith(".00"):
        return text[:-3]
    return text


def _write_svg(path: Path, body: str, box: _Box) -> None:
    path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{box.width}" height="{box.height}" '
        f'viewBox="0 0 {box.width} {box.height}">\n{body}</svg>\n',
        encoding="utf-8",
    )


def _chart_frame(box: _Box, title: str, xlabel: str, ylabel: str, y_max: float) -> str:
    plot_w = box.plot_w
    plot_h = box.plot_h
    y_mid = box.top + plot_h / 2
    parts: list[str] = [
        f'<rect width="{box.width}" height="{box.height}" fill="#ffffff"/>',
        (
            f'<text x="{box.width / 2:.1f}" y="24" text-anchor="middle" '
            f'font-family="{_FONT}" font-size="14" font-weight="bold">'
            f"{_svg_escape(title)}</text>"
        ),
        (
            f'<text x="{box.left + plot_w / 2:.1f}" y="{box.height - 10}" text-anchor="middle" '
            f'font-family="{_FONT}" font-size="11">{_svg_escape(xlabel)}</text>'
        ),
        (
            f'<text x="16" y="{y_mid:.1f}" text-anchor="middle" '
            f'transform="rotate(-90 16 {y_mid:.1f})" '
            f'font-family="{_FONT}" font-size="11">{_svg_escape(ylabel)}</text>'
        ),
        (
            f'<rect x="{box.left}" y="{box.top}" width="{plot_w}" height="{plot_h}" '
            f'fill="none" stroke="#333333" stroke-width="0.8"/>'
        ),
    ]
    for i in range(_Y_TICKS + 1):
        frac = i / _Y_TICKS
        y = box.top + plot_h * (1 - frac)
        value = y_max * frac
        parts.append(
            f'<line x1="{box.left}" y1="{y:.1f}" x2="{box.left + plot_w}" y2="{y:.1f}" '
            f'stroke="#333333" stroke-dasharray="4 4" stroke-opacity="0.35"/>'
        )
        parts.append(
            f'<text x="{box.left - 6}" y="{y + 3:.1f}" text-anchor="end" '
            f'font-family="{_FONT}" font-size="9">{_svg_escape(_fmt_tick(value))}</text>'
        )
    return "\n".join(parts) + "\n"


def _require_parallel(left: int, right: int, what: str) -> None:
    if left != right or left == 0:
        sys.exit(f"{what} must be non-empty and parallel")


def _write_line_chart(path: Path, ys: list[float], x_labels: list[str], title: str) -> None:
    _require_parallel(len(ys), len(x_labels), "line chart values and labels")
    box = _Box(*_LINE_BOX)
    y_max = _axis_max(ys)
    frame = _chart_frame(
        box, title, "Active Cluster Nodes (Count)", "Total Query Latency (ms)", y_max
    )
    n = len(ys)
    span = n - 1 if n > 1 else 1
    pts: list[str] = []
    extras: list[str] = []
    for i, y in enumerate(ys):
        px = box.left + (i / span) * box.plot_w
        py = box.top + box.plot_h * (1 - y / y_max)
        pts.append(f"{px:.1f},{py:.1f}")
        extras.append(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="4" fill="#1f77b4"/>')
        extras.append(
            f'<text x="{px:.1f}" y="{box.top + box.plot_h + 16}" text-anchor="middle" '
            f'font-family="{_FONT}" font-size="10">{_svg_escape(x_labels[i])}</text>'
        )
    body = (
        frame
        + f'<polyline fill="none" stroke="#1f77b4" stroke-width="2.2" points="{" ".join(pts)}"/>\n'
        + "\n".join(extras)
        + "\n"
    )
    _write_svg(path, body, box)


@dataclass(slots=True)
class _TwoSeriesSpec:
    """Labels and layout for _write_two_line_chart, mirroring _BarSpec."""

    title: str
    xlabel: str
    ylabel: str
    legend_a: str
    legend_b: str


def _write_two_line_chart(
    path: Path,
    ys_a: list[float],
    ys_b: list[float],
    x_labels: list[str],
    spec: _TwoSeriesSpec,
) -> None:
    """Two series over the same x positions, blue and green with a small
    legend, in the same hand-rendered style as the other charts."""
    _require_parallel(len(ys_a), len(x_labels), "line chart series A and labels")
    _require_parallel(len(ys_b), len(x_labels), "line chart series B and labels")
    box = _Box(*_LINE_BOX)
    y_max = _axis_max(ys_a + ys_b)
    frame = _chart_frame(box, spec.title, spec.xlabel, spec.ylabel, y_max)
    n = len(x_labels)
    span = n - 1 if n > 1 else 1

    def pts_of(ys: list[float]) -> list[str]:
        out: list[str] = []
        for i, y in enumerate(ys):
            px = box.left + (i / span) * box.plot_w
            py = box.top + box.plot_h * (1 - y / y_max)
            out.append(f"{px:.1f},{py:.1f}")
        return out

    dots_a: list[str] = []
    dots_b: list[str] = []
    for i, (ya, yb) in enumerate(zip(ys_a, ys_b, strict=True)):
        px = box.left + (i / span) * box.plot_w
        pa = box.top + box.plot_h * (1 - ya / y_max)
        pb = box.top + box.plot_h * (1 - yb / y_max)
        dots_a.append(f'<circle cx="{px:.1f}" cy="{pa:.1f}" r="4" fill="#1f77b4"/>')
        dots_b.append(f'<circle cx="{px:.1f}" cy="{pb:.1f}" r="4" fill="#2ca02c"/>')
        dots_b.append(
            f'<text x="{px:.1f}" y="{box.top + box.plot_h + 16}" text-anchor="middle" '
            f'font-family="{_FONT}" font-size="10">{_svg_escape(x_labels[i])}</text>'
        )
    # Legend top-right inside the plot over an opaque plate: a data peak
    # landing under it must not strike through the labels.
    lx = box.left + box.plot_w - 220
    legend_a_svg = _svg_escape(spec.legend_a)
    legend_b_svg = _svg_escape(spec.legend_b)
    legend = (
        f'<rect x="{lx - 8}" y="{box.top + 4}" width="212" height="40" '
        f'fill="#ffffff" stroke="#333333" stroke-width="0.5"/>'
        f'<line x1="{lx}" y1="{box.top + 14}" x2="{lx + 28}" y2="{box.top + 14}" '
        f'stroke="#1f77b4" stroke-width="2.2"/>'
        f'<text x="{lx + 34}" y="{box.top + 18}" font-family="{_FONT}" '
        f'font-size="10">{legend_a_svg}</text>'
        f'<line x1="{lx}" y1="{box.top + 32}" x2="{lx + 28}" y2="{box.top + 32}" '
        f'stroke="#2ca02c" stroke-width="2.2"/>'
        f'<text x="{lx + 34}" y="{box.top + 36}" font-family="{_FONT}" '
        f'font-size="10">{legend_b_svg}</text>'
    )
    nl = chr(10)
    pts_a = " ".join(pts_of(ys_a))
    pts_b = " ".join(pts_of(ys_b))
    dots = nl.join(dots_a + dots_b)
    body = (
        frame
        + f'<polyline fill="none" stroke="#1f77b4" stroke-width="2.2" points="{pts_a}"/>'
        + nl
        + f'<polyline fill="none" stroke="#2ca02c" stroke-width="2.2" points="{pts_b}"/>'
        + nl
        + dots
        + nl
        + legend
        + nl
    )
    _write_svg(path, body, box)


def _write_bar_chart(
    path: Path,
    labels: list[str],
    values: list[float],
    colors: list[str],
    spec: _BarSpec,
) -> None:
    _require_parallel(len(labels), len(values), "bar chart labels and values")
    _require_parallel(len(colors), len(values), "bar chart colors and values")
    box = spec.box
    y_max = _axis_max(values)
    frame = _chart_frame(box, spec.title, spec.xlabel, spec.ylabel, y_max)
    n = len(values)
    slot = box.plot_w / n
    bar_w = slot * _BAR_FRACTION
    extras: list[str] = []
    for i, (label, value, color) in enumerate(zip(labels, values, colors, strict=True)):
        bh = box.plot_h * (value / y_max)
        x = box.left + i * slot + (slot - bar_w) / 2
        y = box.top + box.plot_h - bh
        extras.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" '
            f'fill="{_svg_escape(color)}" stroke="#333333" stroke-width="0.8"/>'
        )
        extras.append(
            f'<text x="{x + bar_w / 2:.1f}" y="{y - 6:.1f}" text-anchor="middle" '
            f'font-family="{_FONT}" font-size="8" font-weight="bold">'
            f"{_svg_escape(spec.value_fmt.format(value))}</text>"
        )
        extras.append(
            f'<text x="{x + bar_w / 2:.1f}" y="{box.top + box.plot_h + 16}" text-anchor="middle" '
            f'font-family="{_FONT}" font-size="10">{_svg_escape(label)}</text>'
        )
    _write_svg(path, frame + "\n".join(extras) + "\n", box)


@dataclass(slots=True)
class BenchmarkResults:
    """Everything one full run measured, handed to the plotter and report."""

    provenance: _Provenance
    node_counts: list[int]
    latencies_ms: list[float]
    latencies_range_ms: list[tuple[float, float]]
    chunk_labels: list[str]
    chunk_throughputs_mibs: list[float]
    chunk_throughputs_range: list[tuple[float, float]]
    engine: _EngineSweepResult


def plot_figures(results: BenchmarkResults, out_dir: Path) -> None:
    print("=== Plotting figures ===")
    figures_dir = out_dir / "figures"
    figures_dir.mkdir(parents=True, exist_ok=True)

    fig1_path = figures_dir / "fig1_cluster_latency_scaling.svg"
    _write_line_chart(
        fig1_path,
        results.latencies_ms,
        [str(n) for n in results.node_counts],
        "modelfs Cluster Endpoint Query Latency Scaling",
    )
    print(f"Saved Figure 1: {fig1_path}")

    fig2_path = figures_dir / "fig2_throughput_vs_piece_size.svg"
    _write_bar_chart(
        fig2_path,
        results.chunk_labels,
        results.chunk_throughputs_mibs,
        ["#2ca02c"] * len(results.chunk_throughputs_mibs),
        _BarSpec(
            "modelfs Verified HTTP /data Throughput vs Piece Size (256 MiB Payload)",
            _Box(*_BAR_BOX),
            "Piece Chunk Size",
            "Transfer Throughput (MiB/s)",
            "{:.0f} MiB/s",
        ),
    )
    print(f"Saved Figure 2: {fig2_path}")

    # Illustrative design targets, not measured here; the report says so too.
    tiers = ["Local NVMe Cache", "Peer HTTP (Sendfile)", "NFS Origin Fallback"]
    tier_latencies = [0.15, 0.65, 8.5]
    fig3_path = figures_dir / "fig3_tier_latency_comparison.svg"
    _write_bar_chart(
        fig3_path,
        tiers,
        tier_latencies,
        ["#1f77b4", "#ff7f0e", "#d62728"],
        _BarSpec(
            "modelfs Block Fetch Latency by Storage Tier (illustrative)",
            _Box(*_TIER_BOX),
            "",
            "Fetch Latency per 4 MiB Block (ms)",
            "{:.2f} ms",
        ),
    )
    print(f"Saved Figure 3: {fig3_path}")

    fig4_path = figures_dir / "fig4_engine_io_vs_piece_size.svg"
    _write_two_line_chart(
        fig4_path,
        results.engine.read_mibs,
        results.engine.write_mibs,
        results.engine.labels,
        _TwoSeriesSpec(
            "modelfs Warm Read and Write-Through vs Piece Size (256 MiB File)",
            "Piece Chunk Size",
            "Throughput (MiB/s)",
            "Warm FUSE read",
            "Write-through",
        ),
    )
    print(f"Saved Figure 4: {fig4_path}")

    fig5_path = figures_dir / "fig5_http_span_vs_piece_size.svg"
    _write_bar_chart(
        fig5_path,
        results.engine.labels,
        results.engine.http_mibs,
        ["#ff7f0e"] * len(results.engine.http_mibs),
        _BarSpec(
            "modelfs Peer-Style HTTP 64 MiB Range Fetch vs Piece Size (256 MiB File)",
            _Box(*_BAR_BOX),
            "Piece Chunk Size",
            "Transfer Throughput (MiB/s)",
            "{:.0f} MiB/s",
        ),
    )
    print(f"Saved Figure 5: {fig5_path}")


def generate_report(results: BenchmarkResults, out_dir: Path) -> None:
    prov = results.provenance
    eng = results.engine
    latency_table = "\n".join(
        f"| {n} | {ms} ms | {lo}-{hi} ms |"
        for n, ms, (lo, hi) in zip(
            results.node_counts,
            results.latencies_ms,
            results.latencies_range_ms,
            strict=True,
        )
    )
    sweep_table = "\n".join(
        f"| {label} | {mibs:.0f} MiB/s | {lo:.0f}-{hi:.0f} MiB/s |"
        for label, mibs, (lo, hi) in zip(
            results.chunk_labels,
            results.chunk_throughputs_mibs,
            results.chunk_throughputs_range,
            strict=True,
        )
    )
    engine_table = "\n".join(
        f"| {label} | {read:.0f} MiB/s ({r_lo:.0f}-{r_hi:.0f}) "
        f"| {write:.0f} MiB/s ({w_lo:.0f}-{w_hi:.0f}) |"
        for label, read, (r_lo, r_hi), write, (w_lo, w_hi) in zip(
            eng.labels,
            eng.read_mibs,
            eng.read_range,
            eng.write_mibs,
            eng.write_range,
            strict=True,
        )
    )
    span_table = "\n".join(
        f"| {label} | {mibs:.0f} MiB/s | {lo:.0f}-{hi:.0f} MiB/s |"
        for label, mibs, (lo, hi) in zip(
            eng.labels,
            eng.http_mibs,
            eng.http_range,
            strict=True,
        )
    )

    first_n, first_ms = results.node_counts[0], results.latencies_ms[0]
    last_n, last_ms = results.node_counts[-1], results.latencies_ms[-1]
    per_peer_ms = round(last_ms / max(last_n, 1), 2)

    b2_peak_idx = max(
        range(len(results.chunk_throughputs_mibs)),
        key=results.chunk_throughputs_mibs.__getitem__,
    )
    b2_peak_label = results.chunk_labels[b2_peak_idx]
    b2_peak_val = results.chunk_throughputs_mibs[b2_peak_idx]

    w_min = min(eng.write_mibs)
    w_max = max(eng.write_mibs)
    r_min = min(eng.read_mibs)
    r_max = max(eng.read_mibs)

    b4_peak_idx = max(
        range(len(eng.http_mibs)),
        key=eng.http_mibs.__getitem__,
    )
    b4_peak_label = eng.labels[b4_peak_idx]
    b4_peak_val = eng.http_mibs[b4_peak_idx]

    report_date = datetime.now(UTC).date().isoformat()
    report_content = f"""# Benchmarks

| Field | Value |
|---|---|
| Status | Generated by `scripts/run_benchmarks_and_plots.py`; edit that, not this file |
| Date | {report_date} |
| Commit | `{prov.git_rev}` |
| Toolchain | Zig `{prov.zig_version}` (`{prov.build_flags}`) |
| Host | `{prov.arch}`, Linux `{prov.kernel}`, {prov.cpu_model} |
| Topology | **{max(results.node_counts)} instances on one host, TCP loopback.** Not a cluster |

Loopback removes the NIC, the switch, and the remote page cache, so these numbers
bound the software rather than a deployment. All throughput figures are binary
mebibytes per second (`MiB/s`, 1 MiB = 1,048,576 bytes). Read them as ceilings
and ratios.

---

## 1. Peer query latency vs cluster size

Total `/ping` round-trip time across the first N live instances (best of 6
symmetric interleaved rounds after warmup; range shows min-max across all 6
rounds):

| Instances | Total | Range (6 rounds) |
|---|---|---|
{latency_table}

Total query time scales from {first_ms} ms ({first_n} instance) to {last_ms} ms
({last_n} instances, ~{per_peer_ms} ms per peer). Every daemon is polled to
readiness before the timed sweep. On top of this, `/have` bitmaps are cached
for 2 s per peer and path (see [architecture.md](architecture.md)).

![Query latency vs cluster size](figures/fig1_cluster_latency_scaling.svg)

## 2. Throughput vs piece size

Verified HTTP `/data` transfer (at-rest BLAKE3 verification in `verifyRange`
followed by zero-copy `sendfile` streaming) of a fixed 256 MiB cached payload
(mean of ascending and descending sweeps, each best of 3 passes after warmup
and `sync`; range shows min-max across all 6 timed passes):

| Piece | Throughput | Range (6 passes) |
|---|---|---|
{sweep_table}

Highest measured throughput on this host landed at `{b2_peak_label}` ({b2_peak_val:.0f} MiB/s).
8 MiB is the default piece size: it balances per-piece metadata/hashing overhead
against cold-miss stall latency (a miss hydrates the whole piece before the read
returns).

![Throughput vs piece size](figures/fig2_throughput_vs_piece_size.svg)

## 3. Engine I/O vs piece size

The shape engines actually produce: a fixed 256 MiB file (decoupled from the
piece size, so this sweep measures grid granularity rather than file size),
read warm through the FUSE mount after one hydrating pass, `sync`, and an
untimed warmup read, and written through the mount after one untimed warmup
write -- each timed pass starting from a fresh name after `sync` -- taking the
mean of ascending and descending sweeps (each best of 3 passes after warmup;
parentheses show min-max across all 6 timed passes):

| Piece | Warm FUSE read (6-pass range) | Write-through (6-pass range) |
|---|---|---|
{engine_table}

Warm reads ranged from {r_min:.0f} to {r_max:.0f} MiB/s, bounded by host page
cache and memory bandwidth. Write-through ranged from {w_min:.0f} to
{w_max:.0f} MiB/s across the piece grid: at `256K`-`1M` (where 1 MiB FUSE write
chunks cover whole pieces) writes pay the origin `pwrite` plus local cache copy,
digest, and sidecar update, whereas at `2M`-`256M` sub-piece writes on fresh
files write through to the origin and skip unmarkable local cache writes
(`Store.shouldCopyWriteLocked`).

![Engine I/O vs piece size](figures/fig4_engine_io_vs_piece_size.svg)

## 4. Peer-style HTTP range fetch vs piece size

A 64 MiB `Range` against the same 256 MiB file -- the transfer a fetching
peer issues -- across the same piece sizes (mean of ascending and descending
sweeps, each best of 3 passes after warmup; range shows min-max across all 6
timed passes):

| Piece | Throughput | Range (6 passes) |
|---|---|---|
{span_table}

Highest measured span throughput on this host landed at `{b4_peak_label}` ({b4_peak_val:.0f} MiB/s).
At piece sizes larger than the 64 MiB span, at-rest BLAKE3 verification hashes
the entire covered piece before streaming the requested range, which lowers
effective span throughput past `64M`.

![HTTP span vs piece size](figures/fig5_http_span_vs_piece_size.svg)

## 5. Tier comparison

**Illustrative, not measured.** These are the order-of-magnitude figures the
design assumes, drawn to show the shape of the hierarchy; nothing in this script
times them.

| Source | Latency per 4 MiB block |
|---|---|
| Local NVMe cache | 0.15 ms |
| Peer over HTTP (`sendfile`) | 0.65 ms |
| NFS origin | 8.5 ms |

The ordering is the point: a peer answers roughly an order of magnitude faster
than the origin, so the first node to pull a model pays NFS once and the rest pay
peer latency.

![Tier latency comparison](figures/fig3_tier_latency_comparison.svg)
"""
    report_path = out_dir / "benchmarks.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with report_path.open("w", encoding="utf-8") as f:
        f.write(report_content)
    print(f"✓ Generated Benchmark Report: {report_path}")


def main() -> None:
    reexec_under_venv()
    parser = cli_parser.Parser(
        description="Run the modelfs benchmarks and render report + figures.",
    )
    parser.add_argument(
        "--update-docs",
        action="store_true",
        help="overwrite the tracked docs/benchmarks.md and docs/figures/ "
        "(default: write to .scratch/benchmarks/, since every run records "
        "the local machine's numbers)",
    )
    parser.add_argument(
        "--cpu",
        choices=("baseline", "native"),
        default="baseline",
        help="Zig -Dcpu target for the benchmark binary (default: baseline, "
        "matching shipped release builds)",
    )
    # Parse before the FUSE preflight so --help and unknown flags never
    # die as "cannot run benchmarks: /dev/fuse is missing".
    args = parser.parse_args(namespace=_Args())
    require_fuse()
    out_dir = _ROOT / "docs" if args.update_docs else _SCRATCH / "benchmarks"
    bin_path, provenance = build_modelfs(args.cpu)
    node_counts, latencies_ms, latencies_range_ms = run_cluster_latency_benchmark(bin_path)
    chunk_labels, chunk_throughputs, chunk_range = run_throughput_vs_piece_size_benchmark(bin_path)
    engine_res = run_engine_io_vs_piece_size_benchmark(bin_path)
    results = BenchmarkResults(
        provenance=provenance,
        node_counts=node_counts,
        latencies_ms=latencies_ms,
        latencies_range_ms=latencies_range_ms,
        chunk_labels=chunk_labels,
        chunk_throughputs_mibs=chunk_throughputs,
        chunk_throughputs_range=chunk_range,
        engine=engine_res,
    )
    plot_figures(results, out_dir)
    generate_report(results, out_dir)
    if not args.update_docs:
        print(
            f"Outputs in {out_dir} (gitignored): these are this machine's numbers. "
            "To regenerate the tracked docs/benchmarks.md and docs/figures/, rerun "
            "with --update-docs from representative hardware."
        )
    print("=== Benchmarks complete ===")


if __name__ == "__main__":
    main()
