<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo-light.svg" alt="ModelFS" width="380">
  </picture>
</h1>

[![check](https://github.com/maci0/modelfs/actions/workflows/ci.yml/badge.svg)](https://github.com/maci0/modelfs/actions/workflows/ci.yml)

POSIX `/models` FUSE mount for LLM weights. Single Zig binary per node: `libfuse3`, local NVMe piece cache, and zero-copy peer-to-peer HTTP piece transfers via Linux `sendfile`. Engines (`llama.cpp`, `vLLM`, `SGLang`) open ordinary files.

| Path | Role |
| :--- | :--- |
| `/net/<nas>/models` | NFS origin, read/write authority (required) |
| `/models` | FUSE mount point on GPU nodes |
| `/var/cache/modelfs` | Local NVMe piece cache, 8 MiB pieces |
| `:18080` | Peer HTTP protocol, PSK bearer auth |

<img src="docs/figures/read-path.png" alt="Read path: local NVMe, then a cluster peer, then the NFS origin" width="900">

Reads: **local piece -> cluster peer (`sendfile`) -> origin**.
Writes: **origin first -> local cache**.

A cache miss blocks until that single piece fills from one source. If the local cache cannot store the fill (full or failed cache disk), the read is served from origin and the piece stays unmarked. No background whole-file striping: it OOMed unified memory on the target hardware.

Status: Linux only; tested on the target cluster (two DGX Spark nodes + ZFS/NFS NAS). Current release `v0.29.0` (printed by a build from this tree). Upgrade notes, including breaking changes: [CHANGELOG.md](CHANGELOG.md). Security reports: [SECURITY.md](SECURITY.md).

---

## Requirements

* **Linux (`x86_64` or `aarch64`), kernel >= 3.17**, `/dev/fuse`, and **fusermount3** (at `/bin/fusermount3` (usually via `/bin` -> `/usr/bin`) or on daemon `PATH`; static builds try `/bin` first, then `PATH`). Kernel 3.17 is the newest fallback-free syscall floor: `memfd_create` + `F_ADD_SEALS` (`memfdSealed`, `src/sys.zig`) seal the PSK blob handed across `modelfs update`; `renameat2` with `RENAME_NOREPLACE`/`RENAME_EXCHANGE` (`renameAt2`, `src/sys.zig`, 3.15) carries origin renames. `requireKernelFloor` (`src/sys.zig`) checks `uname` at mount and handover startup and refuses `< 3.17` by name rather than failing on the first rename or update. `fusermount3` is required even for static binaries and root mounts because `mountOpts` (`src/fuse_fs.zig`) always sets `auto_unmount` for teardown (including after hot updates).
* **libfuse3 >= 3.2** for dynamic builds (headers: `libfuse3-dev` / `fuse3-devel`; source builds use distro `libfuse3`). The floor is `fuse_session_loop_mt_31` (`FUSE_3.2` version node, called unconditionally in `serve`/`src/fuse_fs.zig`); `fuse_session_custom_io` (`FUSE_3.0`) is older. Older distro libfuse fails at link with an undefined `_31` symbol. Sparks deploy `aarch64-linux-gnu.2.39` (Ubuntu 24.04 glibc); CI runs the full gate natively on `x86_64` and `aarch64` and cross-compiles that ABI. GitHub releases publish static single-file binaries (`x86_64-linux-musl`, `aarch64-linux-musl`: libfuse3 compiled in, no shared libraries) plus `aarch64-linux-gnu`, with `SHA256SUMS`, CycloneDX SBOM (`sbom.cdx.json`), and signed SLSA build-provenance attestation (`gh attestation verify <asset> --repo maci0/modelfs --signer-workflow maci0/modelfs/.github/workflows/release.yml`).
* **Zig 0.17.1**, matching `minimum_zig_version` in `build.zig.zon` exactly (other versions rejected).
* **Shared POSIX origin directory** visible to every node (NFS or equivalent).
* **Contributing only:** `uv` + `shellcheck >=0.11.0,<0.12.0` on `PATH`, then `uv sync --frozen` creates the pinned `.venv` (`scripts/check.sh` refuses to run without it). Full steps: [CONTRIBUTING.md](CONTRIBUTING.md).

## Build

```bash
zig build -Doptimize=fast                 # ./zig-out/bin/modelfs
./scripts/cross_aarch64.sh                # aarch64 fast, the recipe CI runs
```

`cross_aarch64.sh` extracts vendored arm64 libfuse3 `.deb`s into `.scratch/fuse3-arm64/`, verified against [.deps/fuse3-arm64/SHA256SUMS](.deps/fuse3-arm64/SHA256SUMS) (provenance: [.deps/fuse3-arm64/README.md](.deps/fuse3-arm64/README.md)); without `dpkg`, it falls back to `ar`, `tar`, and `zstd`. Override paths with `-Dfuse-include=` / `-Dfuse-lib=`.

## Quickstart

```bash
# once per node
sudo mkdir -p /models /var/cache/modelfs
sudo chown "$(id -u):$(id -g)" /models /var/cache/modelfs
# generate once; copy the same file to every node (do not regenerate per host)
umask 077; openssl rand -hex 32 | sudo tee /etc/modelfs.psk

# same command on every node (id defaults to the short hostname)
modelfs mount /models --origin /net/192.168.0.100/models
```

`mount` stays in the foreground (use systemd `Type=simple`, or `--detach` to background). Nodes discover peers through origin lease files at `.cluster/<id>.json` (no broker, no multicast). All nodes share one PSK; `--seed HOST[:PORT]` bootstraps when `.cluster` has no live lease.

## Commands

```bash
modelfs status                                    # table on a terminal; the status document when piped
modelfs peers --origin /net/192.168.0.100/models  # table on a terminal; one JSON object per lease when piped
modelfs pin gguf/foo.gguf --origin /net/192.168.0.100/models   # keep a file out of the cull
modelfs pins                                                  # list pins (cache only; no origin needed)
modelfs unpin gguf/foo.gguf --origin /net/192.168.0.100/models
modelfs verify gguf/foo.gguf --origin ...         # rehash cached pieces, clear mismatches
modelfs dupes gguf/a.gguf gguf/b.gguf --origin .. # how much do two files share?
modelfs dupes --all --origin ...                  # whole-store duplicate scan, one aggregate
modelfs pull unsloth/Qwen3-8B-GGUF --origin ...   # download a Hugging Face revision onto the origin
modelfs update                                    # swap the running binary without unmounting
modelfs schema                                    # clispec 0.4 document; reads no config or token
```

* `modelfs update` replaces a live mount's process image without dropping the FUSE connection, open engine fds, or peer port; locates the daemon via `--cache` (like `status`).
* `modelfs pull` writes a Hugging Face revision directly to origin for every mount to serve; files already present at listed size are skipped (resumable). JSON for `pin`, `unpin`, and `pull` includes `changed` (`false` when already in requested state, exit 0). `dupes --all` emits one aggregate object (manifests keyed by digest, unpaged).

`modelfs help` lists every flag. Most common:

| Flag | Default | Effect |
| :--- | :--- | :--- |
| `--origin PATH` | required | Shared directory owning the bytes |
| `--cache PATH` | `/var/cache/modelfs` | Local piece cache |
| `--id NAME` | short hostname | Node id in lease |
| `--listen [IP:]PORT` | `18080` | Peer port; IP is ignored, always binds all interfaces |
| `--advertise IP[:PORT],...` | auto-detected: non-loopback IPv4 except `169.254.*`, `0.0.0.0`, `255.255.255.255` | Replaces auto-detected list (not additive); explicit loopback/link-local stays allowed, only `0.0.0.0`/`255.255.255.255` refused |
| `--seed HOST[:PORT]` | none | Bootstrap peer while `.cluster` has no live lease (repeatable) |
| `--piece SIZE` | `8M` | Piece size; positive multiple of cache filesystem block size |
| `--direct-io` / `--kernel-cache` | `--direct-io` | Page cache off by default (UMA RAM shared with GPU); enabling permits `mmap` and can OOM |
| `--allow-other` | off | Required for other uids to access mount; needs `user_allow_other` |
| `--detach` / `-f` | `-f` | Background after mount, or stay in foreground |
| `--brun` / `--bcull` / `--bstop` | `10` / `7` / `3` | Cull watermarks, percent free |
| `--log LEVEL` | `info` | `err`, `warn`, `info`, `debug` |
| `-o`, `--output` | `auto` | `text` on TTY, JSON when piped; explicit `text`/`json` wins before or after command |

Secrets never take flags (argv is world-readable via `/proc`):

| Secret | Sources, in order |
| :--- | :--- |
| Cluster PSK | `--psk FILE` (default `/etc/modelfs.psk`, mode 0600), `MODELFS_PSK`, or `MODELFS_PSK_VALUE` (inline) |
| Hugging Face token | `HF_TOKEN`, `$HF_HOME/token`, `$XDG_CACHE_HOME/huggingface/token`, `~/.cache/huggingface/token` |
| GitHub token | `GITHUB_TOKEN` (`modelfs update` only; unset = unauthenticated, rate-limited) |

`MODELFS_ORIGIN`, `MODELFS_CACHE`, `MODELFS_PSK`, `MODELFS_ID`, and `MODELFS_LOG` mirror their flags: explicit flags win, values are whitespace-trimmed, empty counts as unset, and `MODELFS_ID` applies only to `mount` and `config` (like `--id`). Any other `MODELFS_*` name is refused as a typo. Full rules (`MODELFS_PSK_VALUE` exclusivity, address gates): [docs/architecture.md](docs/architecture.md).

`modelfs config` prints resolved mount knobs as `key = value (source)` (flag, env var, or `(default)`), showing inline PSK as set without printing it. It touches neither daemon nor origin, accepts mount flags for dry-run checks, and diffs cleanly across hosts:

```console
$ MODELFS_ORIGIN=/net/192.168.0.100/models MODELFS_LOG=err modelfs config
origin = /net/192.168.0.100/models (MODELFS_ORIGIN)
cache = /var/cache/modelfs (default)
id = (unset: mount uses the short hostname) (default)
psk_file = /etc/modelfs.psk (default)
psk_value = (unset) (default)
log = err (MODELFS_LOG)
piece = 8388608 (default)
...
```

Only GPU nodes run `modelfs`; workstations mount the same export over plain NFS ([docs/operations.md](docs/operations.md)).

---

## Benchmarks

Nine `modelfs` instances on **one host over TCP loopback** (bounds software, not real NICs). Full report and plots: [docs/benchmarks.md](docs/benchmarks.md).

| Benchmark | Result |
| :--- | :--- |
| Verified HTTP `/data` throughput at 8 MiB (`verifyRange` BLAKE3 + `sendfile`, 1-piece file, 2026-09-11) | 2.1 GiB/s (2176 MiB/s) |
| Peer-style 64 MiB `Range` fetch (256 MiB file, 8 MiB default; peak 5178 MiB/s at 256 KiB) | 3.8 GiB/s (3882 MiB/s) |
| `/ping` sweep across 9 instances | 1.4 ms total |

<img src="docs/figures/fig2_throughput_vs_piece_size.svg" alt="Verified HTTP /data throughput (verifyRange BLAKE3 + sendfile) across 1-piece files from 256 KiB to 256 MiB (2026-09-11 capture; 2176 MiB/s at 8 MiB)." width="900">

8 MiB balances per-piece metadata and BLAKE3 hashing overhead against cold-miss stall latency (every miss hydrates a whole piece before returning). The 2026-09-11 chart scaled file size with piece size; see [docs/benchmarks.md](docs/benchmarks.md) for fixed-256-MiB engine I/O and 64 MiB range sweeps.

## Tests

```bash
zig build test --summary all                     # unit tests (full suite)
zig build test -Dtest-filter=peer.test           # only tests in src/peer.zig (fast loop)
./scripts/check.sh                               # the blocking gate, exactly what CI runs
./scripts/ci.sh                                  # that gate plus the aarch64 and reproducibility jobs
```

Setup, edit-test loop, E2E suites, and PR expectations: [CONTRIBUTING.md](CONTRIBUTING.md). `./scripts/check.sh --help` lists all contributor commands; each script accepts `--help`.

Python tooling is pinned in [pyproject.toml](pyproject.toml) and hash-verified in [uv.lock](uv.lock). [sbom.cdx.json](sbom.cdx.json) is the CycloneDX inventory of that lock, vendored libfuse3 `.deb`s and static source, SHA-pinned GitHub Actions, and pinned Zig (`ZIG_TARBALL_SHA256` in `scripts/lib.sh`), uv (`setup-gate-tooling`), and CPython (`.python-version`) toolchains, enforced in the gate by `.venv/bin/python3 scripts/sbom.py --check`.

## Documentation

Start at [docs/architecture.md](docs/architecture.md) for shipped behavior; see [docs/](docs/) for operations, disaster recovery, benchmarks, and threat model. Source is a flat `src/*.zig` (module map: [docs/architecture.md](docs/architecture.md#modules)). `build.zig.zon` declares no package dependencies; the binary links only `libfuse3`, libc, and pthread.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
