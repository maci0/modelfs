# ModelFS

[![check](https://github.com/maci0/modelfs/actions/workflows/ci.yml/badge.svg)](https://github.com/maci0/modelfs/actions/workflows/ci.yml)

A POSIX `/models` mount for LLM weights. One Zig binary per node: FUSE via `libfuse3`, a local NVMe piece cache, and peer-to-peer piece transfers that stream zero-copy through Linux `sendfile`. Engines (`llama.cpp`, `vLLM`, `SGLang`) just open files.

| Path | Role |
| :--- | :--- |
| `/net/<nas>/models` | NFS origin, the read/write authority. Required |
| `/models` | FUSE mount point on the GPU nodes |
| `/var/cache/modelfs` | local NVMe piece cache, 8 MiB pieces |
| `:18080` | peer HTTP protocol, PSK bearer auth |

<img src="docs/figures/read-path.png" alt="Read path: local NVMe, then a cluster peer, then the NFS origin" width="900">

Reads: **local piece → cluster peer (`sendfile`) → origin**.
Writes: **origin first → then fill the local cache**.

A read that misses blocks until that one piece is filled from a single source. If the local cache cannot land the fill (full or broken cache disk), that one read is served from the origin and the piece stays unmarked. There is no background whole-file striping: it OOMed the unified memory on the target hardware.

Status: works on the cluster it was written for (two DGX Spark nodes plus a ZFS/NFS NAS). Linux only.
Current release `v0.27.0`, which is what a build from this tree prints.
Upgrade notes per release, including the breaking ones, are in [CHANGELOG.md](CHANGELOG.md).
Security reports: [SECURITY.md](SECURITY.md).

---

## Requirements

* Linux (x86_64 or aarch64), kernel 3.17 or newer, with `/dev/fuse` and **fusermount3**. 3.17 is the newest syscall the daemon issues with no fallback: `memfd_create` plus `F_ADD_SEALS` seal the PSK blob `modelfs update` hands the next image (`memfdSealed` in `src/sys.zig`), and `renameat2` with `RENAME_NOREPLACE`/`RENAME_EXCHANGE` carries origin renames (`renameAt2` in `src/sys.zig`, kernel 3.15). `requireKernelFloor` in `src/sys.zig` probes `uname` at mount and handover startup and refuses below 3.17 by name, covering the first origin rename and the next `modelfs update` rather than failing there. The helper is required even for static binaries and root mounts: `mountOpts` in `src/fuse_fs.zig` always enables `auto_unmount`, which invokes it for teardown, including after hot updates. Install the helper at `/usr/bin/fusermount3` or on the daemon's `PATH`.
* Dynamic builds also require **libfuse3** (headers to build: `libfuse3-dev` / `fuse3-devel`). Sparks deploy `aarch64-linux-gnu.2.39` (Ubuntu 24.04 glibc); CI runs the full gate natively on x86_64 and aarch64 runners and cross-compiles that ABI. GitHub releases attach static single-file binaries for both (`x86_64-linux-musl`, `aarch64-linux-musl`: libfuse3 compiled in, no shared-library dependencies) plus the glibc spark build (`aarch64-linux-gnu`), all with SHA256SUMS, a CycloneDX SBOM (`sbom.cdx.json`), and a signed SLSA build-provenance attestation (verify: `gh attestation verify <asset> --repo maci0/modelfs --signer-workflow maci0/modelfs/.github/workflows/release.yml`); building from source uses the distro libfuse3.
* **Zig 0.17.1**, exactly as pinned by `minimum_zig_version` in `build.zig.zon`; the build rejects other versions
* A shared POSIX directory every node can see (NFS or anything else) to act as the origin

## Build

```bash
zig build -Doptimize=fast                 # ./zig-out/bin/modelfs
./scripts/cross_aarch64.sh                # aarch64 fast, the recipe CI runs
```

The aarch64 build needs an arm64 libfuse3, which ships here as `.deb` files only.
`cross_aarch64.sh` extracts them into `.scratch/fuse3-arm64/`, hash-checked against
[.deps/fuse3-arm64/SHA256SUMS](.deps/fuse3-arm64/SHA256SUMS) (provenance:
[.deps/fuse3-arm64/README.md](.deps/fuse3-arm64/README.md)); without `dpkg` it falls
back to `ar`, `tar`, and the `zstd` executable. For any other libfuse3 location, point
`-Dfuse-include=` / `-Dfuse-lib=` at it.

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

`mount` stays in the foreground (drop it in a systemd `Type=simple` unit; `--detach` to background it).

Nodes find each other through lease files the origin holds at `.cluster/<id>.json`, so no
broker and no multicast. Every node needs the same PSK. `--seed HOST[:PORT]` bootstraps
while `.cluster` has no live lease.

## Commands

```bash
modelfs status                                    # table on a terminal; the status document when piped
modelfs peers --origin /net/192.168.0.100/models  # table on a terminal; one JSON object per lease when piped
modelfs pin gguf/foo.gguf --origin /net/192.168.0.100/models   # keep a file out of the cull
modelfs unpin gguf/foo.gguf --origin /net/192.168.0.100/models
modelfs verify gguf/foo.gguf --origin ...         # rehash cached pieces, clear mismatches
modelfs dupes gguf/a.gguf gguf/b.gguf --origin .. # how much do two files share?
modelfs dupes --all --origin ...                  # whole-store duplicate scan, one aggregate
modelfs pull unsloth/Qwen3-8B-GGUF --origin ...   # download a Hugging Face revision onto the origin
modelfs update                                    # swap the running binary without unmounting
modelfs schema                                    # clispec 0.3 document; reads no config or token
```

`modelfs update` replaces a live mount's process image: the kernel connection and the peer
port stay, so an fd an engine already holds keeps reading across the swap. It finds the
daemon the same way `status` does, through `--cache`.

`modelfs pull` downloads a Hugging Face revision onto the origin, where every node's mount
then serves it. Files already there at the listed size are skipped, so a rerun resumes.
JSON for `pin`, `unpin`, and `pull` includes `changed` (false when the requested state
was already in place, exit 0). `dupes --all` streams one aggregate object: manifests are
keyed by digest and the scan is not paged.

`modelfs help` documents every flag. The ones that come up most:

| Flag | Default | What it does |
| :--- | :--- | :--- |
| `--origin PATH` | required | the shared directory that owns the bytes |
| `--cache PATH` | `/var/cache/modelfs` | local piece cache |
| `--id NAME` | short hostname | node id in the lease |
| `--listen [IP:]PORT` | `18080` | peer port; the IP is ignored, binding is always all interfaces |
| `--advertise IP[:PORT],...` | every non-loopback IPv4 except 169.254, `0.0.0.0`, and `255.255.255.255` | replaces the auto-detected list, not additive |
| `--seed HOST[:PORT]` | none | peer to try while `.cluster` has no live lease; repeatable |
| `--piece SIZE` | `8M` | piece size; positive multiple of the cache filesystem block size |
| `--direct-io` / `--kernel-cache` | `--direct-io` | the page cache is off by default because it is UMA RAM shared with the GPU; turning it on permits mmap and can OOM |
| `--allow-other` | off | the only way a uid other than the mounter reaches the mount; needs `user_allow_other` |
| `--detach` / `-f` | `-f` | background after mount, or stay in the foreground |
| `--brun` / `--bcull` / `--bstop` | `10` / `7` / `3` | cull watermarks, percent free |
| `--log LEVEL` | `info` | `err`, `warn`, `info`, `debug` |
| `-o`, `--output` | `auto` | `text` on a terminal, JSON when stdout is not a terminal. `text` and `json` always win, before or after the command |

Secrets never take a flag, because argv is world-readable through `/proc`:

| Secret | Sources, in order |
| :--- | :--- |
| cluster PSK | `--psk FILE` (default `/etc/modelfs.psk`, mode 0600), `MODELFS_PSK`, or `MODELFS_PSK_VALUE` for the inline form |
| Hugging Face token | `HF_TOKEN`, then `$HF_HOME/token`, then `$XDG_CACHE_HOME/huggingface/token`, then `~/.cache/huggingface/token` |
| GitHub token | `GITHUB_TOKEN`, for `modelfs update` only; unset means an unauthenticated, rate-limited request |

`MODELFS_ORIGIN`, `MODELFS_CACHE`, `MODELFS_PSK`, `MODELFS_ID`, and `MODELFS_LOG` set the same
values as their flags; an explicit flag wins, values are whitespace-trimmed, and an empty one
counts as unset. `MODELFS_ID` is read for `mount` and `config` only, like `--id`. Any other `MODELFS_*` name
is refused as a typo. Full rules, including the
`MODELFS_PSK_VALUE` exclusivity and the address gates, are in
[docs/architecture.md](docs/architecture.md).

`modelfs config` prints the knobs a mount would run with, one `key = value (source)` line each,
where the source is the flag, the variable, or `(default)`. It names the inline PSK as set and
never prints the secret, touches neither the daemon nor the origin, and takes the mount options
so a value can be checked before it is committed to. `diff` between two hosts answers what
differs:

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

Only the GPU nodes run `modelfs`. Workstations mount the same export over plain NFS
([docs/operations.md](docs/operations.md)).

---

## Benchmarks

Measured with nine `modelfs` instances on **one host over TCP loopback**, not across real NICs, so these bound the software rather than the network. Full report and plots: [docs/benchmarks.md](docs/benchmarks.md).

| Benchmark | Result |
| :--- | :--- |
| Verified HTTP `/data` throughput at 8 MiB (`verifyRange` BLAKE3 + `sendfile`, 1-piece file, 2026-09-11) | 2.1 GiB/s (2176 MiB/s) |
| Peer-style 64 MiB `Range` fetch (256 MiB file, 8 MiB default; peak 5178 MiB/s at 256 KiB) | 3.8 GiB/s (3882 MiB/s) |
| `/ping` sweep across 9 instances | 1.4 ms total |

<img src="docs/figures/fig2_throughput_vs_piece_size.svg" alt="Verified HTTP /data throughput (verifyRange BLAKE3 + sendfile) across 1-piece files from 256 KiB to 256 MiB (2026-09-11 capture; 2176 MiB/s at 8 MiB)." width="900">

8 MiB is the default piece size: it balances per-piece metadata and BLAKE3 hashing overhead against cold-miss stall latency (every miss hydrates a whole piece before the read returns). The 2026-09-11 chart above scaled file size with piece size; see [docs/benchmarks.md](docs/benchmarks.md) for the fixed-256-MiB engine I/O and 64 MiB range sweeps.

## Tests

```bash
zig build test --summary all              # unit tests
./scripts/check.sh                        # the blocking gate, exactly what CI runs
./scripts/ci.sh                           # that gate plus the aarch64 and reproducibility jobs
```

Setup from a fresh clone, the edit-test loop, the end-to-end suites, and what each
script does: [CONTRIBUTING.md](CONTRIBUTING.md). `./scripts/check.sh --help` lists every
contributor command, and each script answers `--help` itself.

Python tooling is pinned in [pyproject.toml](pyproject.toml) and installed from the
hash-verified [uv.lock](uv.lock). [sbom.cdx.json](sbom.cdx.json) is the CycloneDX inventory of that
lock, the vendored libfuse3 debs, the vendored libfuse3 static source the release binaries
compile in, the SHA-pinned GitHub Actions, and the pinned Zig, uv, and Python
toolchains (Zig's version and the sha256 of the tarball behind it,
`ZIG_TARBALL_SHA256` in `scripts/lib.sh`; uv's exact CI version from
setup-gate-tooling and the CPython patch from `.python-version`);
`.venv/bin/python3 scripts/sbom.py --check` holds it to them in the gate.

## Documentation

Start at [docs/architecture.md](docs/architecture.md) for how it actually behaves.
[docs/](docs/) has the full index, including operations, disaster recovery, benchmarks,
and the threat model.

Source is a flat `src/*.zig`; the module map is in
[docs/architecture.md](docs/architecture.md#modules). `build.zig.zon` declares no package
dependencies: the binary links only `libfuse3`, libc, and pthread.

## Contributing

Setup, the `./scripts/check.sh` gate (the same command CI runs), the
edit-test loop, and PR expectations: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
