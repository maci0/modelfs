# Architecture: the three-layer block cache

| Field | Value |
|---|---|
| Status | Shipped-behavior reference; kept current against `src/` |
| Date | 2026-12-11 (re-verified against `src/`) |

Shipped in `modelfs` (Zig, libfuse3). Processes on a spark only open `/models/...`.

![Read path: local NVMe, then a cluster peer, then the NFS origin](figures/read-path.png)

Source: [read-path.drawio](figures/read-path.drawio). One piece, one source; misses block the read until filled. `/have` bitmaps are cached 2 s per `(path, file)` (see [The probe cache](#the-probe-cache)). On a miss, the daemon walks peers, picks a path by score, and Range-GETs the piece.

If the local cache cannot land a fill (full or broken cache disk), `serveHydrated` (`src/fuse_fs.zig`) serves that read from the origin rather than returning `EIO` over a healthy origin; the piece stays unmarked so the next miss retries cache. Peer `/data` still answers 500 on local cache failure so the fetching peer tries its next path. Full-file background striping is not used (it OOMed UMA).

Setup and CLI live in [../README.md](../README.md); this doc covers running-daemon behavior.

---

## Layout (this cluster)

| Path | What |
|---|---|
| `192.168.0.100:/export/ai` | ZFS NFS export; `.cluster/` holds leases (`<id>.json`) and piece-hash manifests (`manifests/<hex>`, see [Piece integrity](#piece-integrity-blake3-level-1)) |
| `/net/192.168.0.100/models` | NFS origin on sparks, **no `fsc`** |
| `/models` | FUSE mount (sparks); empty local dir, uid 1000 |
| `/var/cache/modelfs` | Pieces (cache root `0700` tightened at layout; `data/` `0600` files under `0700` dirs, leftover `0755` dirs tightened at layout; `meta/*.pieces` and `pin/` `0600`; `status.json` `0600`) |
| `:18080` | Peer HTTP, bound on all interfaces; non-loopback IPv4 advertised in lease (`127.0.0.1` if none) |

Desktop mounts NFS at `/ai` with `fsc` ([operations.md](operations.md)); do not run `modelfs` there.

The origin is the single `tank/ai` dataset (renamed from `tank/models` without moving files or discarding snapshots), exported solely via ZFS `sharenfs` allowing uid/gid 1000 writes from desktop and both Sparks with `sync,root_squash`. Sparks retain local paths; desktop uses `/ai` (its cache env and Strata settings follow). All clients use `hard` mounts; HF caches and models are directories within this export.

### What the origin must be

Required; any POSIX directory shared by nodes (not only NFS). Origin-less two-node is not implemented.

* Mountpoint must not overlap origin or cache (FUSE is reentrant: origin pread or cache write under mount recurses into own handlers).
* Cache must not overlap origin (piece files would land on shared storage and collide across nodes).
* Weight files must be regular files; HF hub-cache snapshot symlink farms will not serve ([operations.md](operations.md)).

All origin opens are hostile-tree-safe:
* Data plane (`originPread`/`originPwrite` in `src/store.zig`) uses `O_NOFOLLOW` (symlinks -> `ELOOP`) and `O_NONBLOCK` (FIFOs cannot hang FUSE workers). Span fills (`ensureRange` in `src/fuse_fs.zig`, `hydrateRange` in `src/peer.zig`) open once per span via `originOpenRead` and pread per piece via `originPreadFd`. Intermediate components are `lstat`-checked by `intermediatesOk` (`src/sys.zig`, via `originIntermediatesOk` in `src/store.zig`) on every origin read/write/stat path and mutation (`unlinkOrigin`/`renameOrigin`/`mkdirOrigin`/`rmdirOrigin`/`originStatfs`, FUSE create/truncate/chmod/`ll_readdir`, `fetchOne`/`pull` in `src/hf.zig`), so a planted intermediate symlink cannot redirect IO outside the origin; residual swap TOCTOU needs `openat2(RESOLVE_BENEATH)`.
* `sys.chmod`, `sys.statfsNoFollow`, and `sys.opendirNoFollow` use `O_NOFOLLOW` (`opendirNoFollow` also `O_NONBLOCK`). `sys.chmod` falls back to `/proc/self/fd` on missing `AT_EMPTY_PATH` `fchmodat` (`EOPNOTSUPP` on musl, `ENOSYS`/`EINVAL` on glibc/older kernels; `chmodFallbackErrno` in `src/sys.zig`), so FUSE chmod works pre-6.6 on both libcs.
* `preadAll`/`pwriteAll`/`writeAll`/`readOnce` (`src/sys.zig`) return `-errno` from the raw syscall (matching `renameAt2`), preserving real errnos (`EIO`, `ESTALE`) over `EPERM` and preventing intervening libc calls from reclassifying `EINTR`. `sendfileAll` stays on libc `sendfile` so the kernel updates the passed offset pointer.

---

## Modules

Flat `src/*.zig`, acyclic downward dependencies; new code belongs in the module owning that concern.

| File | Role |
|---|---|
| `c.h`, `c.zig` | Sole door to libfuse3 and libc |
| `sys.zig` | Syscall wrappers (`EINTR` retry, `CLOEXEC`, nofollow/owner-only writes, `pidAlive`); IPv4 `bind`/`accept`/`connectIn`/`listen`/`getsockname` and socket options via `std.c`; IPv4 text (`parseV4`, `isDialableHost`, `dottedQuad` taking network-order `s_addr`, returning buffer slice or null) |
| `piece.zig` | Piece arithmetic (`count`/`cover`/`trackedEnd`), persisted bitfield codec, piece-hash manifest overlap (`manifestOverlapPrepared`) |
| `proto.zig` | Peer HTTP and lease wire helpers (`HaveBits`, Range, bearer, lease JSON, `containsControl`; test oracles under `Testing`), origin-relative path gates (`relOk`, `relIsCluster`), cluster namespace (`cluster_dir`, `manifests_dir`), shared `HOST[:PORT]` parser (`parseHostPort` for `--seed`, `--advertise`, `buildSeeds`) |
| `cull.zig` | Free-space watermark policy |
| `fuzzcorpus.zig` | Shared framing for `std.testing.fuzz` seed corpora |
| `store.zig` | Local piece cache and cache-root artifact names (`cacheMetaPath`, `sidecarPieceSize`, `manifestPath`) |
| `discover.zig` | Cluster leases (`walkLeases`, `Catalog`), `/have` probe cache, path scoring |
| `peer.zig` | Peer HTTP server and fetch client |
| `fuse_fs.zig` | FUSE handlers, daemon `State` (`init`/`spawnWorkers`/`deinit`/`run`/`attach`), discovery/cull loops, process-image handover |
| `handover.zig` | Sealed-memfd knobs+PSK codec and `update` request/ack for `modelfs update` |
| `httpfetch.zig` | Timed HTTP fetch (`fetchWithTimeout`) shared by `hf` and `update`; imports only `std` |
| `hf.zig` | Hugging Face pulls: id/ref validation, listing/download endpoints, download loop for `modelfs pull` |
| `clispec.zig` | CLI output-mode and `modelfs schema` clispec 0.4 document (no config, token, or network) |
| `update.zig` | Self-update from GitHub Releases: release check, asset selection, `SHA256SUMS` verification, binary replacement |
| `main.zig` | CLI and mount wiring into `State.init`/`State.deinit`; mount-time `disableCoreDumps`/`scrubPskEnv` |
| `determinism.zig` | Test-only source guards: wall clock/sleep only through `sys.zig`, entropy only through `io.randomSecure` |
| `elf_check.zig` | Build-time ELF hardening verifier invoked by `checkHardenedElf` in `build.zig` (PIE, full RELRO, `BIND_NOW`, RW stack, no `RPATH`/`RUNPATH`) |
| `root.zig` | Test aggregator for `zig build test` |

Dependency graph: `main` -> `fuse_fs` -> `peer` -> `store` -> (`piece`, `proto`, `cull`, `sys`) -> `c`. `peer` and `fuse_fs` also import `discover`; `fuse_fs` imports `store` directly. `discover` and `store` do not import each other: both reference `.cluster` through `proto` (lease sweep appends `proto`'s manifest leaf). `proto` reads `piece`'s bitfield codec; `store` uses both. `handover`, `hf`, and `update` sit beside `fuse_fs`/`main` (none speaks FUSE); `hf` and `update` are the only external-network callers (HTTPS via `fetchWithTimeout` in `src/httpfetch.zig`, CLI only; `cmdPull` in `src/main.zig` constructs the `std.http.Client` for `hf.pull`, `update.fetchUrl` constructs its own; both seed the client CA bundle from `SSL_CERT_FILE` via `seedCaBundleFromEnv` in `src/httpfetch.zig` before the first request).

**Nondeterminism doors** (injected parameters, never globals): `sys.zig` wraps `std.Io.Clock` through injected `std.Io` (`nowSec` for cross-host leases, `monoSec`/`monoMs`/`monoNs` for elapsed time, `bootSec` for suspend-spanning stamps, `sleepMs` for waits); `fuse_fs.zig` background loops sample once per round. The handover token (sole security-sensitive random value) uses `io.randomSecure` (test-seedable, kernel CSPRNG in production). `determinism.zig` fails tests if any uninjected entrance appears.

**C bindings, hardening, and pins:** `@cImport` was removed in Zig 0.17; `build.zig` translates `src/c.h` once (musl translates `src/c_musl.h` with `src/c-musl-shim/` first on include path to work around translate-c's musl `timespec` demotion) and `c.zig` re-exports it. `-Dfuse-static` compiles vendored libfuse3 with `-D_FORTIFY_SOURCE=2` (`fuse_static_cflags`) for `-Doptimize=fast` fortify checks. `assert_static_elf` (`scripts/lib.sh`) enforces the same hardening bar as `checkHardenedElf` (`src/elf_check.zig`): `ET_DYN` static-PIE (`DF_1_PIE`), `PT_GNU_RELRO`, eager binding (`DT_BIND_NOW`/`DF_BIND_NOW`/`DF_1_NOW`), no `DT_NEEDED`, present non-executable `PT_GNU_STACK`; little-endian fields decode via `elf_le_uint` (`od -t x1` assembly, not host-order `od -t u8/u2`). Stripped release builds (`strip` outside `.debug` in `build.zig`) omit DWARF (no build-path leak); vendored C sources use relative `./.deps/...` paths. Every `require_zig` caller pins `SOURCE_DATE_EPOCH` (`pin_source_date_epoch` in `scripts/lib.sh`, default `1704067200`, overridable but whole-number validated, since Zig 0.17 ignores a malformed value and falls back to wall clock instead of embedding a usable timestamp; shipped recipes `scripts/build_static.sh`/`scripts/cross_aarch64.sh` also pin via `require_epoch`/`pin_source_date_epoch` in `scripts/lib.sh`; `scripts/repro_check.sh` pins both legs explicitly (`0` vs `1234567890`) so an ambient epoch cannot make the compare vacuous; also pinned by `run_vm_cluster_e2e.sh` in-VM (guest build pins `1704067200` through ssh by default) and the `release.yml` publish job); `pin_zig_caches` (`scripts/lib.sh`, via `require_zig`) pins `ZIG_LOCAL_CACHE_DIR`/`ZIG_GLOBAL_CACHE_DIR` under the tree so builds never read or write `~/.cache/zig`. `-Dsanitize-c` (`std.zig.SanitizeC`, off by default) enables UBSan for `scripts/check.sh`'s `zig build test -Doptimize=safe -Dsanitize-c=full` leg. The static musl test recipe (`-Dtarget`, `-Doptimize=fast`, `-Dfuse-static`) is single-sourced in `static_test_flags` (`scripts/lib.sh`), consumed by `scripts/ci.sh`, static-linux CI, `release.yml`, and `CONTRIBUTING.md`, and pinned by `scripts/test_static_recipe.sh`. Host `libfuse3-dev` (`FUSE_DEV_VERSION` in `scripts/install_libfuse3_dev.sh`, apt pinned via `Acquire::SnapshotDate`) must match the vendored arm64 `.deb`s (`scripts/check.sh` gates parity). `run_vm_cluster_e2e.sh` pins guest noble packages in `make_vm` and its cloud image (`IMG_URL`/`EXPECTED_SHA256`) to the same `Acquire::SnapshotDate` (via cloud-config `write_files` before package installation); `vm_inputs`/`_vm_components` in `scripts/sbom.py` inventory both as excluded components, exports `/export/ai` with `root_squash` (not `no_root_squash`), and fails fast when `ssh-keyscan` finds no guest host key instead of proceeding to SSH with an empty `known_hosts`. Gate tooling (Python `ruff`/`ty` via `uv.lock` hashes, Zig tarball digests in `scripts/lib.sh`, ShellCheck `>=0.11.0,<0.12.0` window in `scripts/check.sh`, full optional surface enabled in `.shellcheckrc` and CI `run:` lint declaring `TAG`/`GITHUB_OUTPUT` guards so SC2154 stays on) is inventoried in `sbom.cdx.json` (`scripts/sbom.py`); its `_SPDX` map fails the self-test on unused entries.

**ABI and kernel floor:** `fuse_file_info` contains bitfields (opaque to translate-c), so `fuse_fs.zig` accesses offsets directly (`flags` at 0, bitfield word at 4, `fh` at 16, explicit `.little`), `comptime`-guarded for LP64 little-endian (as `c_musl.h` guards `struct timespec`). `mf_statfs` copies 8-byte `f_fsid` across libc type spellings on LP64; word fields (`f_bsize`/`f_blocks` and friends) there and cache block size in `validateCachePieceSize` use `sys.fsCount` bit-reinterpretation (glibc signs `__fsword_t`/`__fsblkcnt_t`, avoiding safe-build `@intCast` panics past 2^63). `build.zig` refuses targets other than x86_64/aarch64 LP64 little-endian (checking target pointer width, rejecting x32 ABI). `sys.requireKernelFloor` checks `uname` at mount and handover startup against the 3.17 kernel floor. Dynamic builds need libfuse3 >= 3.2 (`fuse_session_loop_mt_31` in `serve`/`src/fuse_fs.zig`; `fuse_session_custom_io` is `FUSE_3.0`); translate-c pins `FUSE_USE_VERSION=31` so the `_31` symbol is referenced directly.

**Non-FUSE CLI commands** (`status`, `peers`, `pin`, `pins`, `unpin`, `verify`, `dupes`, `pull`, `update`, `schema`): import `store` and `discover` directly, except `schema` (prints clispec 0.4 JSON with no store/config/token).
* `-o`/`--output` (`auto`: text on TTY else JSON; `text`; `json`) works before or after the command, including after `help`/`version` and in attached `-oFORMAT`/`-o=FORMAT` forms (`classifyMeta`/`peelOutput`/`parseArgs` in `src/main.zig` consume and validate it; last wins). `verify`, `config`, `update`, `mount`, `version`, and `schema` keep their fixed format regardless of `-o`.
* Command identity is the closed `Command` enum (`parseCommand`/`parseArgs` in `src/main.zig`, exhaustive `switch` in `cli`); `version`/`help` stay only in suggestion/refusal lists (`all_commands`, `isKnownTopic`). Schema value sets are typed enums in `src/clispec.zig` (`Effects`/`OutputKind`/`Cardinality`/`StreamFormat`/`ErrorKind`/`ValueType`); `DiagKind` in `src/main.zig` aliases `ErrorKind` and `schema` derives `exit_code` from `ErrorKind.exitCode`, so diag wire names and the schema document share one closed set; enums serialize as `@tagName`, so wire strings are unchanged. A new command or kind fails compilation until dispatch/schema/diag arms exist.
* `config` schema omits the mountpoint `dir` positional (refused by `config`). Schema declares `--psk` on all commands accepting it (`parseArgs` accepts unconditionally; only `mount` loads the secret via `loadPsk` in `src/main.zig`, while `config` reports its source without reading it).
* Usage refusals (`diagUsage` in `src/main.zig`: missing value, invalid `--piece`/`--listen`/`--seed`/`--advertise`/`--log`/`--id`, bad watermarks, unknown `MODELFS_*`, wrong-command flag, bad `update --repo`, `mount` without `--origin`, `update --check` with `--reload`) exit 2; JSON mode writes last stderr line with `kind: "usage"`.
* Scriptable failures (`peers`, `pin`, `unpin`, `verify`, `dupes`, `pull`, pre-serve `mount` startup, non-regular `verify` target, missing `dupes` manifest) use `diagFailed` (exit 1, JSON `kind: "failed"` on last stderr line). `dupes <paths>` collects per-path failures (`emitDupesFailures` in `src/main.zig`): prose per path in text mode, one joined object in JSON mode. `pull` uses `diagFailedHint` (`hint` field in JSON, inline in text); `hf.pull` logs no HTTP-status failure itself. `update` version-comparison lines are command results on stdout in every mode (`printOut`). `help` accepts at most one topic command (`classifyMeta`); a second topic exits 2. Daemon steady-state output stays on the journal logger.
* Paths pass `relOk`/`relIsCluster` and use `Store` artifact helpers (`cacheMetaPath`, `sidecarPieceSize`, `manifestPath`, `manifestsDirPath`; `Store.cacheStatusPath` for `status`/`update` without initializing `Store`). `pin`, `verify`, and `dupes` inject process `std.Io` into `Store`; `dupes` uses `piece.manifestOverlapPrepared`; `update` reads `status.json` liveness; `pull` delegates to `hf.pull`.

---

## Metadata and namespace operations

`stat`, `readdir`, `mkdir`, `rmdir`, `chmod`, `statfs`, `unlink`, `rename`, and `fsync` go straight to the origin. `open`, `write`, `create`, and `truncate` go to the origin first, then this node's cache.

### Retries after a lost reply

Destructive operations are idempotent against FUSE reply-loss replays:

| Operation | Already done | Wrong type at name |
|---|---|---|
| `mkdir` (`Store.mkdirOrigin`) | success | `EEXIST` on non-directory |
| `rmdir` (`Store.rmdirOrigin`) | success | `ENOTDIR` on non-directory, `ENOTEMPTY` if non-empty |
| `unlink` (`Store.unlinkOrigin`) | success | `EISDIR` on directory |

`rmdir` of mount root (empty rel) returns `EBUSY`.

`unlink` and `rename` (`Store.renameOrigin`) call `Store.forget` even when the origin name is already gone, preventing stale sidecars from serving a same-size recreate. A replayed `rename` with missing source converges to success only when the destination exists and `RENAME_NOREPLACE` was not requested (otherwise existing destination is the refused collision). For `RENAME_EXCHANGE` (`Store.renameOrigin`), a 16-slot ring records each completed exchange's post-swap `OriginId` pair and both purge epochs; a matching replay converges without touching origin, while any intervening forget, write, or replacement moves an identity/epoch so the exchange runs. Unlinking an open file deletes it immediately (no `.fuse_hiddenNNNN` rename, which would expose hidden files to peers and orphan on crash).

### Cache identity

Marks are trusted only while provably matching the current object at the path:

* `create` (`O_TRUNC`, or `O_EXCL` failing `EEXIST` without touching origin) and `truncate` without a live entry drop persisted marks via `Store.distrust`.
* Create replay on a warmed entry: `Store.warmupCreated` records origin identity and generations; `mf_create` (`Store.createReplayApplied`) succeeds without a second detach/distrust if the opened fd still names the identical empty file with unchanged generations (intervening writes advance identity/generation; on filesystems where empty-file truncate does not move stamps, a same-tick create still yields the valid empty unmarked state).
* Truncate replay on a live entry (`Store.applyTruncate`): records wipe's origin identity, size, and generations (`writes`, `write_seq`, `bits_gen`); an identical replay with unchanged generations is a no-op success, while intervening write/refill/reconcile advances generations.
* Write replay (`Store.applyWriteThrough`): records the applied span's end, size, identity, data digest, and generations; an identical replay with unchanged `writes`/`bits_gen` is a no-op, while distinct bytes or intervening mutations advance generations or detach.
* Cold `Store.get` with mismatched sidecar geometry persists the wipe so restarts cannot reload old marks.
* Same-size rewrite (`Store.getIdentified`/`OriginId`): detected by newer origin mtime, different inode, or moved origin ctime. An older stamp on the same inode is NFS attribute lag only when both stamps are `<=` and at least one is strictly older (`strictlyOlderSameIno`); older mtime with newer ctime catches preserved-mtime rewrites (`cp -a`, `rsync -t`, NFS restore; `utimensat` cannot move ctime back).
* Identity rides as an optional trailer on `meta/*.pieces` and published manifests across restarts. Writers emit v2 (40-byte: mtime+ino+ctime); readers accept v1 (24-byte: mtime+ino, pre-ctime rules) and bare body. Downgrade is asymmetric: pre-v2 binaries reject v2 sidecars as `BadBitfield` (`Bitfield.decode`, treated empty and refilled) and v2 manifests as `BadManifest` (`manifestDecode`, peer fills unverified). Rollback across v2 artifacts requires discarding local `meta/*.pieces` and `.cluster/manifests/` first.

### Reads

`read` (`fileForRead` in `src/fuse_fs.zig`) uses a live cache entry without restatting the origin (`open`/`getattr` already sampled it, avoiding NFS overhead on warm NVMe). Mount writes update entries in place; external origin rewrites appear on next open (NFS close-to-open). Cold reads stat the origin.

Reply buffers come from a fixed pool (`claimReadBuf`): `read_slots` = 16 (matching `peer.Server.max_inflight`), 1 MiB each (libfuse `max_pages * PAGE_SIZE` cap, avoiding short replies), populated lazily on first use. Bursts beyond 16 fall back to the heap allocator rather than blocking.

### Hidden and refused names

`.cluster` (`relIsCluster` in `src/proto.zig`) is control-plane-only: hidden from FUSE `readdir`, `ENOENT` on lookup, `EPERM` on mutation, 404 on peer `/have`/`/data`, refused by `modelfs pin`/`unpin`/`verify`/`dupes`.

Names failing `relOk` (C0/DEL, UTF-8 C1, `Default_Ignorable`, remaining invisible `Cf` in `containsControl` `src/proto.zig`) are omitted from FUSE `readdir` and refused on open/getattr. NFC/NFD and non-UTF-8 names still list (byte-exact identity). Lease JSON with `id` failing `validId` (e.g., `"spark1\u200b"`) is ignored at `Catalog.refresh`; `modelfs peers` applies the same `validId` and dialable-address gates.

---

## Discovery

Node ID is the hostname (<= 246 bytes so `<id>.json.tmp` fits Linux's 255-byte filename limit). `hostname` (`src/discover.zig`) allocates scratch for the largest libc hostname (glibc `HOST_NAME_MAX` 64, musl 255) and valid id, falling back loudly to `node` on truncation to prevent prefix collisions. Each spark writes its lease directly on the **origin** (not via FUSE):

```
<origin>/.cluster/<id>.json
```

```json
{
  "id": "spark1",
  "until": 1710000060,
  "addrs": [
    {"ip": "10.0.1.1", "port": 18080, "mbps": 0},
    {"ip": "192.168.0.211", "port": 18080, "mbps": 0}
  ]
}
```

Refreshed every 10 s with `until` = now + 30 s (Unix epoch seconds); expires at `now >= until + 15 s` in discovery and `modelfs peers` (`leaseLive` in `src/discover.zig`). The 15 s margin absorbs cross-host `CLOCK_REALTIME` skew (NTP step, VM snapshot restore, drifted RTC); dead nodes still drop after TTL + margin. Expired leases are dropped, self `id` is skipped, and no PSK appears in JSON. Failed write/rename unlinks `<id>.json.tmp` in `Catalog.publish` so retries cannot keep staging files alive via mtime.

Each tick sweeps leases > 300 s old and abandoned `<id>.json.tmp` files (never own lease), comparing against **own lease mtime on the origin** (NAS clock) as a full `(sec, nsec)` instant (`sweepCutoff`/`sweepDir` in `src/discover.zig`) so spark-vs-NAS clock skew cannot unlink live peers; if own lease cannot be statted, sweep skips the tick. Stale names are collected and unlinked in sorted filename order (`sweepLeases` in `src/discover.zig`) for deterministic crash behavior regardless of NFS readdir order.

Origin root must be writable by uid 1000 so `.cluster` can be created. Auto-detected advertised addresses are all non-loopback IPv4 except `169.254` (link-local), `0.0.0.0`, and `255.255.255.255` (`shouldAdvertise` in `src/discover.zig`); explicit `--advertise` entries replace auto-detection and keep only the `isDialableHost` refusal of `0.0.0.0`/`255.255.255.255` (loopback and link-local stay allowed). Published addresses sort by ip then port (`addrTieLess`, `leaseAddrs` in `src/discover.zig`) so `getifaddrs` and `--advertise` order cannot alter the document.

---

## Path score

A path is `(peer id, ip, port)`:

```
score = ewma_goodput_bps / (1 + hops) / (1 + inflight)
```

* **goodput**: EWMA of Range replies (bytes / monotonic elapsed time, B/s; immune to NTP steps). Prior until first piece fetch (not `/have`) is 100 MB/s, or nonzero lease `mbps` converted to B/s and clamped to the 1 TB/s `rangeBps` ceiling (an extreme declared `mbps` cannot outrank every measurement). `rangeBps` returns 0 for non-positive, non-finite, or `> 1 TB/s` (a 1 ns tick on an 8 MiB piece is ~8.4e15 B/s); `Catalog.updateGoodput` drops non-positive/non-finite samples; `pathScore` floors non-finite EWMA (`+inf`/NaN) to 1 B/s; EWMA writers (`updateGoodput`, `finishFetch`) reset a non-finite prior to the new sample instead of blending. `clampEwma` (`max_ewma_bps`, 1 TB/s) caps lease-declared priors and samples so a planted `mbps` of `u32` max (~5.4e14 B/s) cannot outrank measured fabric paths.
* **hops**: 0 if same IPv4 `/24` as a local address, else 1.
* **inflight**: pieces currently assigned to that path.

### Choosing a source

On a miss, one `/have` walk runs per peer (`probeCandidates` in `src/peer.zig`), trying a `peer id`'s addresses best-first until one answers (one RTT on multi-homed nodes; dead preferred NIC falls through).

Among paths with the bit set, `pickBest` picks max score; ties break by ip bytes then port (`candTieLess` -> `addrTieLess`). `Catalog.refresh` sorts live paths by `(peer id, ip, port)` and `groupPathsByPeerId` sorts probe groups by `peer id`, eliminating readdir/`getifaddrs` nondeterminism on cold starts.

Failed `/data` falls through to the next path, then NFS; never two sources per piece. A node that wrote the path through the mount (`Store.wroteLocally`) hydrates further misses from the origin, not peers, so stale peer caches cannot overwrite its writes.

### The probe cache

Probe results cache per `(path, file)` for 2 s (`Catalog.have_ttl_ms`), capped at 32 `(file, ip, port)` lines (`Catalog.have_cache_cap`). Overflow evicts an expired line if any, else soonest-to-expire, breaking ties by `(rel, ip, port)`. Multi-file concurrent fills may re-probe within TTL when live lines evict.

Sequential fills use `Catalog.haveHas` (single bit, no bitmap copy) and, when every live peer has a cached line, `Catalog.collectCachedCands` (no snapshot, no probe thread); `haveGet` returns an owned `proto.HaveBits`.

Hits and healthy 404 misses (as empty bitmap) are cached; stale hits fall through on `/data` failure and stale misses delay using that peer by at most one TTL. Connection failures are not cached as answers, but `Catalog.probeBackoffActive` suppresses re-dials for one TTL (`probeSlots` answers "no piece" without dialing when all addresses are suppressed); success clears backoff, and grid mismatches (`Catalog.noteProbeMismatch`) log once without suppressing.

Concurrent fills of one file share a single probe walk via `Catalog.probeTryClaim` (`src/discover.zig`, called in `fillFromPeers`) to avoid saturating the 16 inflight slots. Waiters park on `Catalog.probe_cond` (`Catalog.probeWait`, broadcast-only, re-checking own rel against remaining deadline) until `Catalog.probeRelease`, bounded by `probe_wait_max_ms` (a wedged address can hold `dial_timeout_ms`). Cap overflow or timeout runs an unclaimed probe rather than stalling.

---

## Auth and HTTP

Every spark shares one PSK: `/etc/modelfs.psk` (`0600`) or `MODELFS_PSK_VALUE`. Mount refuses to start without one; world-readable PSK files are refused, group-readable warns, and either source must be at least `proto.min_psk_bytes` (32) bytes after trimming (`loadPsk` in `src/main.zig`; peer HTTP answers bearer guesses at line rate with no lockout, and `openssl rand -hex 32` is 64 chars).

At mount, the daemon zeros `RLIMIT_CORE` (exiting if it fails), overwrites `MODELFS_PSK_VALUE`'s value in place with `X` (preserving `MODELFS_PSK_VALUE=`) so `auto_unmount` cannot inherit it, and wipes the in-memory copy on teardown (`disableCoreDumps`/`scrubPskEnv` in `src/main.zig`).

Three `GET` routes, closed after one response (`Connection: close` both ends). Requests sent by `sendRequest` (`src/peer.zig`), `Range` on `/data` only:

```
GET /ping HTTP/1.1
GET /have?path=<url-encoded rel> HTTP/1.1
GET /data?path=<url-encoded rel> HTTP/1.1
Range: bytes=start-end
Host: <ip>:<port>
Authorization: Bearer <psk>
Connection: close
```

All requests require the bearer token, including `/ping` and non-GET (401 without token, 405 with token). Server listens `0.0.0.0` on each unique advertised port (default 18080). `Host` is required by HTTP/1.1 and ignored; bearer token is the only credential (no scopes/roles).

At most 16 HTTP handlers run concurrently (`Server.max_inflight` claimed at accept in `acceptLoop` in `src/peer.zig`; admitted connections queue on the bounded worker pool in `dispatchConn`). Connections refused at accept close immediately without reply (fetching peer falls through to next candidate/origin; manual probe sees empty reply).

Listen sockets, accepted connections, and files open `CLOEXEC` (`sys.socket`, `sys.accept`, `sys.open`) so the `auto_unmount` fusermount helper cannot inherit listen fds and keep ports bound after `Server.stop`.

### `/have` and the piece grid

`/have` sends `X-Piece-Size: <n>`. A fetcher with a different `--piece` treats that answer as no-answer (mixed grids degrade to origin, never wrong data). Older peers omitting the header read as unknown/aligned; `0` fails the probe (`--piece 0` is refused at mount).

Body is raw bits, LSB-first (`ceil(pieces / 8)` bytes). Bitmaps exceeding 16 MiB (`max_have_body_bytes` in `src/peer.zig`, enforced by server and fetcher) answer 500 without opening a cache entry. `piece.count` clamps at `2^32 - 1` pieces (`trackedEnd` in `src/piece.zig`); bytes past that read from origin instead of treating an empty `cover` as a cache hit (which would return sparse hole zeros).

### Status codes

Every response sets `Content-Length` and `Connection: close`; errors carry an empty body.

| Status | When |
|---|---|
| 200 | `/ping` (`text/plain`, body `ok`) or `/have` (`application/octet-stream` bitmap + `X-Piece-Size`) |
| 206 | `/data` partial content (`Content-Range`, `application/octet-stream`) |
| 400 | Authenticated GET with empty target, missing/invalid HTTP version, or extra request-line tokens; missing, empty, undecodable, unsafe (`..`, absolute), or overlong `path`; request `Content-Length` not unsigned decimal digits (RFC 9110 `1*DIGIT`); missing, malformed, or inverted (`end < start`) `Range` on `/data` |
| 401 | Missing or wrong bearer token (`WWW-Authenticate: Bearer`), including non-GET |
| 404 | Unknown route, `.cluster` control path, or no regular file at `path` on origin |
| 405 | Authenticated non-GET (`Allow: GET`) |
| 416 | `/data` range start at/after EOF, with `Content-Range: bytes */<size>` (over-long end clamps to EOF) |
| 500 | Local cache layer failed (entry open, bitfield snapshot, hydration write, serve verify failure) or `/have` bitmap > 16 MiB |
| 502 | Origin unreachable/failed (stat/pread error, or size exceeding `off_t`); retry another peer |

### Wire parsing

`path` is percent-decoded once; invalid/incomplete `%XX` returns 400 on `/have` and `/data`. Encode literal `%` as `%25`, spaces as `%20`; literal `+` stays `+`.

`/data` end past EOF clamps to EOF; `bytes=N-` means through EOF (RFC 9110); suffix ranges (`bytes=-N`) are rejected. `bytes` unit is case-insensitive in `Range`/`Content-Range` (responses lowercase). Wire integers (`Range`, `Content-Range`, `Content-Length`, `X-Piece-Size`) require unsigned decimal digits only (no sign/underscore); leading zeros (including >20 digits fitting `u64`) are accepted within head limits. Status lines require `HTTP/1.1` + 3-digit code (`2000` != 200, `4040` != 404).

Fetchers require `206`, `Content-Range` with start matching request, end `<=` request end (EOF clamp), selected length `== Content-Length`, numeric complete length `>` inclusive end (or `*`), and exact body length (`v0.1.0` servers send `Content-Range` on 206). Error replies carry no body; peers parse status line only.

---

## Cache cull

Keyed on unprivileged **percent free** (`statfs.f_bavail` via `cull.freePercent`, not root-reserved `f_bfree`) of the `/var/cache/modelfs` filesystem (here 3.6T root). `freePercentChecked` reads counters via `sys.fsCount` so signed glibc `__fsword_t` counts past 2^63 cannot wrap and disable culling on >8 EiB filesystems.

| flag | default | meaning |
|---|---|---|
| `--brun` | 10 | stop culling |
| `--bcull` | 7 | start culling |
| `--bstop` | 3 | cull harder |

Culling punches piece-sized holes (default 8 MiB, `FALLOC_FL_PUNCH_HOLE`), clears the bit, and leaves a sparse file; the next read re-hydrates. Mount and handover startup require `--piece` to be a positive multiple of cache `data/` `statfs.f_bsize` (`validateCachePieceSize` in `src/main.zig`), ensuring punches free blocks (including on 64-KiB-block aarch64 filesystems).

Live entries are LRU by `last_access` (stamped by FUSE reads, fills, peer `/data`). Culling skips `pin`, entries accessed within 10 s, pieces currently filling, and entries with active `Cached.xfer` (peer `/data` or FUSE read from bit sample through pread, preventing mid-send hole zeros).

Each round samples the 32 oldest idle live entries (`considerIdle` in `src/store.zig`; ties break by rel bytes). A cache data path exceeding `PATH_MAX` or failed `disk_ops` claim in `punchDiskBatch` warns once per round. If the live sample has nothing punchable, `cullDiskBatch` samples `data/` by ctime (including post-restart orphans), skipping pins (no 10 s recency window); unclaimed data files without sidecars are punched as a whole `KEEP_SIZE` extent.

```mermaid
flowchart TD
    reap["reapIdle, every 30 s: unlink empty unpinned artifacts idle 300 s"] --> free["freePercentChecked: f_bavail of the cache fs"]
    free --> |statfs failed| idle["idle: no round"]
    free --> |sample available| cmp{"against the watermarks"}
    cmp --> |free >= brun| idle
    cmp --> |bcull < free < brun| prior{"already culling?"}
    prior --> |no| idle
    prior --> |yes| round["cull one round; wait 1 s"]
    cmp --> |bstop < free <= bcull| round
    cmp --> |free <= bstop| hard["cull one round; wait 500 ms"]
    round --> sample["considerIdle: sample the 32 oldest idle live entries"]
    hard --> sample
    sample --> skip["skip: pin, < 10 s idle, filling, or xfer in flight"]
    sample --> empty{"nothing punchable in the sample?"}
    empty --> |yes| disk["cullDiskBatch: sample data/ by ctime, punch orphan pieces or whole files"]
    empty --> |no| punch["punchPiece: clear bit, durably save sidecar, then PUNCH_HOLE"]
```

`cull.phase` (`src/cull.zig`) provides hysteresis: starts at `<= --bcull`, stops at `>= --brun`, preserves prior phase between them. `cullLoop` (`src/fuse_fs.zig`) calls `Store.cullBatch`, punching up to 16 pieces/round in batched durable sidecar `fsync`s (`Store.punchPieces`/`Store.punchDiskBatch`, coalescing contiguous runs into single `fallocate(PUNCH_HOLE)` calls) and stopping early if nothing is punchable. Wait between rounds drops from 1 s to 500 ms at `<= --bstop`.

`pin` writes a marker under `pin/`. `pins` (`Store.listPins` in `src/store.zig`, `cmdPins` in `src/main.zig`) lists markers sorted (one relpath/line or one JSON object/pin) for cache-loss DR replay (`docs/recovery.md` section A); it is origin-free and creates no layout. Culling never unlinks; `reapIdle` (every 30 s, 300 s idle) closes fds of idle unpinned entries and unlinks fully empty artifacts. Entries that cached any piece remain in the files map until `Store.forget` (on origin unlink/rename).

---

## Piece integrity (blake3, Level 1)

Every cached piece records its blake3 digest at admit (`piece.digest` in `src/piece.zig`, `Store.Cached.hashes` in `src/store.zig`).

Verification occurs twice:
* **At admit:** peer fills are accepted only when a trusted digest exists (`hydratePiece` in `src/fuse_fs.zig`, `expectedHash` in `src/store.zig`); mismatches are discarded unmarked and refilled from origin (`fill_err_verify`).
* **Before every `/data` serve:** cached bytes are rehashed (`verifyRange` in `src/peer.zig`); mismatches return 500, count `serve_verify_fail`, and self-heal via `Store.healPieceIfGen` clearing the mark.

`modelfs verify <rel>` rehashes cached pieces against the manifest and clears mismatched marks; unreadable marked pieces keep their mark, increment the read-failure suffix (not no-trusted-hashes), and exit 1. It reads the piece grid from the sidecar header (not `--piece`) and enforces the same positive multiple of cache fs block size before sizing the bitfield and `piece_size` verify buffer. Local FUSE reads do not re-verify per read; silent local corruption waits for `modelfs verify` (`operations.md`, Integrity runbook).

### Where trusted digests come from

* **Origin fills and own write-throughs:** origin is write authority, so bytes read from or written to it establish reference digests (surviving culls).
* **Origin piece-hash manifest** (`Store.publishManifest` in `src/store.zig`): stored at `.cluster/manifests/<hex>` where `<hex>` = `blake3(rel)` hex (`piece.manifestName`, flat, traversal-free). Published at close (`mf_release` in `src/fuse_fs.zig`) by writers or the first node to fully origin-read a legacy file.

Readers load manifests lazily once per entry size (`expectedHash`), merging only hashes not already held from origin/writes:
* Transient load failure (e.g. NFS negative cache) retries after `manifest_retry_ms` (monotonic clock).
* Mismatched grid, size, or origin identity trailer -> ignored (origin fills only).
* Load racing a wipe (`writes` bumped off `file.mu`) -> dropped.
* Manifest mtime older than `Cached.origin_id` at the same `file_size` -> retried (`Store.tryLoadManifest`) so stale pre-rewrite digests cannot be admitted.

Loads are singleflighted per entry via `Cached.manifest_loading` under `file.mu` (same pattern as `beginFill` and `Catalog.probeTryClaim`); concurrent losers hydrate from origin, and the claim always clears on exit. Files without a manifest anywhere remain origin-only (cost of never serving unverified bytes; `threat-model.md`, former gap R2).

### Digest lifetime

Digests survive punches and clear with marks on size change, same-size rewrite (mtime/ino/ctime), distrust, and forget (`Store.clearHashes`).

`Bitfield.decode` accepts a sidecar only when both recorded and requested geometries match one of three lengths: bare body, body + 24-byte v1 trailer, or body + 40-byte v2 trailer; mismatched or torn lengths return `BadBitfield` (preventing oversized-body bytes from decoding as trailers in `Store.loadBits`). Pre-v2 binaries reject v2 sidecars (`loadBits` treats empty and refills) and v2 manifests (peer fills unverified). The same optional trailer protects origin manifests; hashes live in memory and manifests, never in bit bytes.

`OriginId` decodes `(i64 sec, i64 nsec, u64 ino)` plus v2 `(i64 csec, i64 cnsec)` for `st_ctim`, floor-carrying out-of-range nanoseconds into seconds (carry overflow past `i64` bounds pins to `(max, 999_999_999)` / `(min, 0)` so overflowed stamps cannot alias bound stamps) so lexicographic `(sec, nsec)` predicates (`eql`, `contentChanged`, `newerThanMtime`) cannot be aliased by unnormalized stamps; a fuzz harness exercises decode, write/read, and all three predicates on raw bytes.

Manifests are capped at 64 MiB (`Store.max_manifest_bytes`), parsed by fuzzed `piece.manifestDecode`, published atomically (tmp + rename, lazy mkdir of `.cluster/manifests`), and skipped by lease walks (no `.json`). Crashed staging files `<hex>.tmp.<pid>.<seq>` are swept after 300 s alongside stale leases; published flat-hex manifests are never swept.

---

## Writes and races

Writes are NFS 1:1, then copied to local cache; NFS failure fails the write; no write-back buffer.

```mermaid
sequenceDiagram
    participant K as kernel (FUSE)
    participant W as mf_write
    participant O as NFS origin
    participant C as this node's cache
    K->>W: write(buf, off)
    W->>O: originPwriteStat (one intermediates walk + open; pwrite + fstat on write fd)
    O-->>W: n bytes landed + size/identity sample
    alt observed size == write end
        W->>C: cacheFillIdentified (marks preserved, short tail dropped)
    else size diverged (NFS lag or foreign write)
        W->>C: getIdentified (conservative mark reset)
    end
    C->>C: pwrite cache fd, mark fullCover pieces, record digests
    W-->>K: n
```

`originPwrite`/`originPwriteStat`, FUSE create, and lease/status/sidecar `writeFile*` treat failed `close` after write as failure (delayed NFS write errors); `originPwriteStat` also failures its `fstat`/`closeWrite` and `distrust`s, and serves `mf_write` with one intermediates walk + open instead of `originPwrite` plus a by-path `statOrigin` re-walk. FUSE `truncateWithClose` (`src/fuse_fs.zig`) always closes its origin fd; a close error after the truncate landed stays suppressed (retry would re-wipe cache), but the fd no longer leaks when `applyTruncate` fails.

`fsync`/`fdatasync` (`Store.originFsync` in `src/store.zig`) open the origin name and issue `COMMIT` (preventing unwired FUSE `ENOSYS` -> kernel `no_fsync`).

`create`, `mkdir`, and `chmod` strip setuid, setgid, and sticky bits (`clientCreateMode` in `src/fuse_fs.zig`).

### Keeping marks honest across a write

`Store.copyIntoCache` bumps per-entry write generation unless the copy fully covers already-marked pieces (FUSE write-through retry), records blake3 digests for fully covered pieces from the write buffer, and drops digests on boundary pieces.

`Store.completeFill` drops fills whose generation changed, and `Store.finishPiece` re-checks generation after cache pwrite so concurrent truncates, reconciles, or distrusts cannot mark pre-mutation bytes.

If the cache copy fails, overlapping marks drop and the sidecar is saved so reads and `/have` refill from origin. Retrying already-cached matching-hash bytes is a no-op; any other overlapping range is unmarked.

### Lock ordering against culls and sends

* Size mutations take `Store.lockContentAndState` (`content_mu` then `file.mu`; grow path `Store.growToLocked`), preventing `completeFill` from racing bitfield swaps.
* `copyIntoCache` skips cache pwrite while `Cached.xfer != 0` (peer sendfile or FUSE read), avoiding torn pieces.
* `mf_read` holds `xfer` from size sample through cache pread (blocking culls between bit check and pread even on straddling hydrations past the 10 s recency window). `Store.beginXfer` claims `xfer` lock-free on uncontended reads via `seq_cst` Dekker handshake against `Cached.content_active`, falling back to `content_mu` when a mutator is active. Warm hits resolve the cache fd under that single `file.mu` (`Store.readServedHeld`) and drop the lock before pread (no second `xfer` or `file.mu` trip); misses unlock before `ensureRange`.
* `Store.punchPiece` takes `content_mu`, preventing culls between write-through pwrite and mark.
* `Store.truncateCacheFd` refuses to truncate a live cache fd while `Cached.xfer != 0`.
* `Cached.xfer` pins bitfield storage and cache fd. Cold-miss probes (`ensureRange`, `hydratePiece`, `hydrateRange`) lock `file.mu` (`Store.rangeBits` snapshot) against concurrent bit updates in the same byte. Mutators that would replace the field (`reconcile`, `mf_write` grow, `mf_truncate`, `cacheFillIdentified`) take the in-place route while `Cached.xferBusy`: clear existing buffer bits rather than `resize` or swap/free. Grows defer reallocation (appended pieces refill); shrinks/rewrites clear marks. Recorded size still follows origin in both directions so warm `fileForRead` (`lookupRef`) never returns premature EOF after `ftruncate`; deferred reallocation lands on the next size/identity change with no active reader.

Further misses on the writing node take origin (`hydratePiece` in `src/fuse_fs.zig`). A fill discarded by a concurrent write-through retries once from origin, then returns `EIO`.

### Two writers, and UMA

Two writers on one path: last NFS `pwrite` wins (no cluster lock). Other nodes drop marks on next open/read observing newer mtime or different inode (`Store.getIdentified`); until then, warm reads can serve prior bytes. Ingest on one node, read on others; give second copies new paths.

Kernel page cache is off (`direct_io`) because UMA RAM is shared with the GPU (mmap fails, engines fall back to `read`). `--kernel-cache` re-enables it if mmap is needed and files fit in RAM.

---

## Command details

Command list is in [../README.md](../README.md); below are per-command rules.

### `status`

Prints daemon `status.json` from cache dir (`0600`; other uids get `EACCES`). Retired on two axes:
* **Crashed:** missing file or exited pid.
* **Wedged:** live pid with heartbeat > 120 s old (twelve 10 s ticks).

Age prefers `boot_s` (`CLOCK_BOOTTIME`: cross-process, advances across suspend, immune to NTP; future `boot_s` from a prior boot retires even under pid reuse), falling back to `mono_s` (`CLOCK_MONOTONIC`) on older artifacts, then wall `now_s` (symmetric future-stamp gap retires restored-VM/corrected-RTC leftovers).

| Group | Fields |
|---|---|
| Liveness | `id`, `pid`, `uptime_s`, `now_s`, `mono_s`, `boot_s` |
| Topology | `peers`, `piece`, `inflight` (HTTP handlers) |
| Saturation | `cache_free_pct` (same sample culling uses; `-1` when statfs fails / culling suspended) |
| Origin health | `origin_down` (`1` while EIO/ESTALE/ETIMEDOUT on getattr/open/stat, write, origin pread, lease publish, or `.cluster` walk has not recovered) |
| Lifetime counters (`stats`) | reads/writes with errors, `reads_warm`, `opens_err`, `create_warmup_err`, cumulative read/write/peer-HTTP ns (`http_nanos` covers `/have`+`/data`, not `/ping`), piece fills by source and byte totals incl. `bytes_to_peer`, per-tier fill failures (incl. origin hydrations serving peers), `probe_err`, `lease_err`, `meta_err`, pieces culled, `http_ok`, rejected auths, `http_405`, 5xx replies, malformed request heads, connections dropped at inflight cap, `serve_verify_fail` |

TTY / `-o text` prints a `field`/`value` table with `stats.<name>` flattened. Pipe / `-o json` prints raw `status.json` bytes (single object, no envelope).

### `peers`

Lists `origin/.cluster` leases via `walkLeases` (skips dot-prefixed names, `O_NOFOLLOW`, skips corrupt entries), sorted by lease filename and addresses by ip then port (`addrTieLess`). TTY / `-o text` prints a table; pipe / `-o json` streams one JSON object per lease (`id`, `until`, `live`, `addrs`) and nothing when empty (no page size).

Unreachable or non-directory `--origin` exits 1 for `mount`, `peers`, `verify`, `dupes`, and `pull` (`resolveOriginDir` in `src/main.zig`; `cmdPull` checks before network). Missing `.cluster` lists empty (exit 0); unreadable `.cluster` (`EIO`, `ENOTDIR`, `EACCES`) exits 1 with stderr reason (`cmdPeers`). `dupes --all` (`cmdDupesAll`) applies the same split to `origin/.cluster/manifests`, outputting one JSON object (`manifests`, `pieces`, `identical_pairs`, `shared_pairs`, zeros if missing); with paths, JSON streams one record per file and overlap, text keeps the line report.

### `pull`

Downloads one Hugging Face model revision onto the origin. Recursive revision tree lists all files/sizes; files already present at listed size are skipped (resumable), except LFS entries whose on-disk SHA-256 (`presentMatchesListed` in `src/hf.zig`) mismatches the listed `lfs.oid`, which refetch. Each file stages to `<name>.part` and renames on completion. `stagePartial` (`src/hf.zig`) creates `0600` and `fchmod`s the fd to `0600` (immune to umask or leftover `0644` parts), preserved across rename; directories stay `0755`.

`--revision` accepts branch, tag, or commit (default `main`); `--dest` sets destination under origin (default repo id; `--dest ""` refused). Token lookup: `HF_TOKEN`, else `$HF_HOME/token`, else absolute `$XDG_CACHE_HOME/huggingface/token` (relative treated unset per XDG spec), else `~/.cache/huggingface/token`. Sent as a privileged header on the first request only (`fetchWithTimeout` in `src/httpfetch.zig`), dropped on redirects to CDN. No token flag (argv is world-readable); core dumps disabled when a token is active.

JSON (`-o json` or pipe) outputs `{repo, revision, dest, pulled, bytes, skipped, changed}` (`changed: false` exits 0); text prints one-line summary. Commit revisions converge; branch tips may move; no idempotency key.

`HF_HOME`, `XDG_CACHE_HOME`, `HOME`, and tokens are trimmed of surrounding space/tab/CR/LF; embedded CR/LF in a token exits 1 before download (`loadToken` in `src/hf.zig`). Missing/empty token file permits anonymous pulls; unreadable files, >4096-byte tokens, overlong paths, and allocation failures fail before network. Nonempty `HF_TOKEN` overrides token files.

Endpoint outputs are untrusted: repo ids/refs require URL-safe chars with no `.`/`..` segments, filenames are percent-encoded in URLs, and every listed path passes `relOk` and `relIsCluster` against joined dest (`cmdPull` in `src/main.zig`, `src/hf.zig`).

Non-200 answers classify identically on listing and per-file download (`listingError`/`downloadError` in `src/hf.zig`, `pullFetchHint` in `src/main.zig`): 404 -> `RepoNotFound`; 401/403 -> `ListingDenied`/`DownloadDenied`; 429 -> `ListingRateLimited`/`DownloadRateLimited`; else -> `ListingFailed`/`DownloadFailed`.

```mermaid
flowchart TD
    start["modelfs pull owner/name @revision --dest"] --> token{"HF_TOKEN or the huggingface token file?"}
    token --> "|yes|" listing["GET the revision tree; token rides a privileged header,<br/>sent on the first request only, never on a redirect"]
    token --> "|no|" anon["anonymous GET tree"]
    listing --> parse["parseTree: files only, every path through<br/>relOk + relIsCluster against the destination"]
    anon --> parse
    parse --> have{"lstat: regular file already at the listed size?"}
    have --> "|yes|" skip["skip only if LFS sha256 matches when listed; a rerun resumes here"]
    have --> "|no|" get["GET resolve URL into name.part (O_NOFOLLOW, O_TRUNC)"]
    get --> size{"bytes landed == listed size<br/>and == listed lfs.oid sha256<br/>(hashed inline while streaming, no re-read)?"}
    size --> "|yes|" rename["rename part onto the real name"]
    size --> "|no|" refuse["refuse the file; rerun refetches it"]
```

### `update`

Locates the live daemon via `status.json` pid + 120 s heartbeat (`--cache`/`MODELFS_CACHE`; missing/stale/dead exits 1) and triggers in-place binary handover without unmounting.

The kernel FUSE connection and peer listen fds stay open across `exec`; serving state (origin, cache, piece size, node id, listen port, advertise/seeds, watermarks, io mode, cluster PSK, effective log level) transfers via sealed memfd so PSK never enters argv (`cmdUpdate` in `src/main.zig`; `execHandover`/`attach` in `src/fuse_fs.zig`; `src/handover.zig`). Older state blobs without a log-level field default to `info`.

Validation on encode/decode: watermarks `100 >= brun > bcull > bstop >= 0`; `checkKnobs` (`src/handover.zig`) refuses zero piece/listen port, invalid `discover.validId`, and non-dialable or zero-port advertise/seed addresses; PSK outside `proto.min_psk_bytes`..`proto.max_psk_bytes` fails (`error.PskTooShort`/`error.BadPsk`). The replacement image re-runs the overlap gate (`refused_overlap_names` in `src/main.zig`) on current realpaths before serving. Path bytes are exact: JSON encodes valid UTF-8 as strings, non-UTF-8 as byte arrays, accepting both on decode (origin/cache/mount, inode/fh paths, replacement binary in `update.req`; NFC/NFD distinct).

`update.req` and `update.ack` share one cap (`handover.req_max_bytes`, sized for JSON-escaped `PATH_MAX`). Missing request file is a quiet SIGUSR2 replay; read/decode failures or `adoptUpdateToken` (`src/main.zig`) failures copying into `State.update_token` log path and error. `handover.reqOwnerOk` checks the request fd's uid is daemon uid or root only. `update.req` is unlinked only by its consumers (`execHandover`, startup adopt in `src/main.zig`): on signal failure or ack timeout `cmdReload` leaves it for a slow daemon still mid-handover and discards only the stale `update.ack`; every `SIGUSR2` is preceded by a fresh atomic publish, so a leftover request cannot replay a stale update.

Handover logs from both sides: outgoing `handover: execing into <bin> to serve <mount> (listen :<port>)` (`<bin>` via `proto.displayName`); replacement `handover: serving <mount> origin=... cache=... id=... piece=... listen=... nodes=N opens=M` before `attach`.

Handover relies on two mechanisms:
* **libfuse low-level API:** modelfs owns `State.nodes` (ino/path/nlookup) and `State.opens` (fh/path) and serializes them into handover state (high-level API keeps a private inode table and aborts on inherited inodes).
* **Verbatim `FUSE_INIT` replay:** `captureInit` saves the initial wire request and `replayInit` feeds it into the new session with reply dropped (kernel sends INIT once; libfuse returns `EIO` until it sees one).

Release updates check GitHub Releases (`update.default_repo` or `--repo`), verify the asset against `SHA256SUMS`, enforce `verifyHardenedElf` (`src/elf_check.zig`: PIE, full RELRO/`BIND_NOW`, RW `GNU_STACK`, no `RPATH`/`RUNPATH`; `replaceVerifiedPath` in `src/update.zig`), and atomically replace `/proc/self/exe` (staging `<dest>.tmp.<pid>` created `O_EXCL|O_NOFOLLOW`, fsynced before check). `update.runningIsNewer` compares semver precedence (stripping one leading `v`): tags at or behind the running build return `Verdict.ahead` before resolving/downloading assets (unparseable versions fall through to install). `--check` reports availability without installing; `--reload` skips release checks and triggers handover directly; replacing the binary on a live mount automatically triggers handover.

Auth uses `GITHUB_TOKEN` env only (no flag/file), trimmed (empty = anonymous; >4096 bytes or interior CR/LF refused with name and cap), sent as a privileged first-hop header (`githubBearer` in `src/update.zig`, `fetchNoRedirectLeak` in `src/httpfetch.zig`, never downgrading https to http). When set, core dumps are disabled (`disableCoreDumps` in `src/main.zig`) and the bearer buffer is wiped on exit. All release/checksum/asset requests classify HTTP errors uniformly (`statusError` in `src/update.zig`, `updateFetchHint` in `src/main.zig`): 404, 401/403, and 429 named explicitly, rest reported unreachable. `--reload` makes no network requests.

```mermaid
sequenceDiagram
    participant CLI as modelfs update
    participant D as live daemon
    participant N as replacement image
    CLI->>CLI: /proc/self/exe + random handshake token
    CLI->>D: stage update.req.tmp.<pid>, rename onto update.req (token) under --cache
    CLI->>D: SIGUSR2
    Note over D: session exits; state is captured, not re-read
    D->>D: knobs, PSK, inode/fh tables, captured FUSE_INIT -> sealed memfd
    D->>N: exec self _handover --state-fd N /models (no secret on argv)
    N->>N: restoreMaps, replayInit (reply dropped)
    N->>CLI: update.ack (same token) under --cache
    CLI->>CLI: poll, match token, report pid
    Note over CLI,N: the kernel FUSE connection and the peer listen fds stay open throughout
```

Teardown of a replaced image uses the original mount's `auto_unmount` helper. `scripts/test_hot_reload.sh` verifies this end-to-end on a live mount.

---

## Configuration rules

Flags are listed in [../README.md](../README.md); rules below govern resolution.

### Environment

`MODELFS_ORIGIN`, `MODELFS_CACHE`, `MODELFS_PSK`, and `MODELFS_ID` (mount and `config`, matching `--id`) mirror their flags. `MODELFS_PSK_VALUE` carries an inline secret (no flag). `MODELFS_LOG` and `--log` set log ceiling (`err`, `warn`, `info` default, `debug`) on every command. Explicit flags win.

All `MODELFS_*` values trim surrounding whitespace (`envValue` in `src/main.zig`) with empty/whitespace treated as unset, except whitespace-only `MODELFS_PSK_VALUE` is refused as empty rather than falling back to the PSK file. On `mount`/`config`, `parseArgs` validates the inline secret's shape (empty, `proto.min_psk_bytes`/`proto.max_psk_bytes`, CR/LF) before any command runs, so `config` never reports a PSK `loadPsk` would refuse; the value is never printed. `MODELFS_PSK_VALUE` cannot be combined with `--psk` or `MODELFS_PSK` on `mount` or `config`. Flag paths are not trimmed; empty/whitespace-only `--origin`/`--cache`/`--psk` are refused (`refuseEmpty` in `src/main.zig`). Harness knobs (`MF_TEST_PORT`, `MF_HOTRELOAD_PORT` in `scripts/test_fault_tolerance.sh` / `scripts/test_hot_reload.sh`, `SOURCE_DATE_EPOCH` in `scripts/package_release.sh` and via `require_epoch` in `scripts/lib.sh` for the shipped build recipes) are validated as whole numbers in range at startup and refuse with the knob named.

### Required values

`mount`, `peers`, `pull`, `verify`, `dupes`, `pin`, and `unpin` require `--origin` (or `MODELFS_ORIGIN`), exiting 2 (`needs --origin (or MODELFS_ORIGIN)`) before touching origin or cache. `pin`/`unpin` JSON outputs `{path, pinned, changed}` (`changed: false` when `pinExists` already matches, exit 0; `setPin` still rewrites/unlinks).

Any unknown `MODELFS_*` name is refused on every command (`env_knobs`/`checkKnownEnv` in `src/main.zig`); scripts use `MF_TEST_*`, `MF_DRILL_*`.

### Reading the effective configuration

`modelfs config` (`cmdConfig` in `src/main.zig`) prints every mount knob as `key = value (source)` (flag, env var, or `(default)`) using `Opts`'s `from_env`/`from_flag` (`KnobSet`) and `knobSource`. It accepts mount options, reads neither daemon nor origin, prints inline PSK as set (never value) and file PSK by path, and passes paths through `proto.displayName` so control bytes cannot forge dump lines. Compare hosts by `diff`ing dumps.

### Addresses and paths

* `--listen [IP:]PORT`: sets port; IP ignored (always binds all interfaces).
* `--advertise IP[:PORT][,...]`: replaces auto-detected NICs (fallback `127.0.0.1` if none); omitted port follows `--listen`; explicit ports (including `18080`) publish as written (`leaseAddrs` in `src/discover.zig`) and bind on each unique port (`bindAll` in `src/peer.zig`).
* `--listen`, `--advertise`, and `--seed` refuse port 0.
* `--advertise` and `--seed` refuse `0.0.0.0` and `255.255.255.255` (`isDialableHost`/`isDialablePeerIp` in `src/sys.zig`, stricter than `parseV4`/`inet_pton`).
* `--seed HOST[:PORT]` bootstraps peers before live leases exist in `origin/.cluster`.
* A regular file at cache or mountpoint is refused as "not a directory" (`ensureDirReal` in `src/main.zig`, matching `resolveOriginDir`).

---

## Logging

Runs in foreground under systemd `Type=simple`. With `--detach`, `serve` (`src/fuse_fs.zig`) unmounts and returns nonzero if `fuse_daemonize` fails; inherited sessions do not re-daemonize.

### Per-event lines, failure-only and edge-triggered

Recurring failures log first failure and recovery, riding counters in between:

| Condition | First failure | Recovery |
|---|---|---|
| Origin I/O outage (`EIO`/`ESTALE`/`ETIMEDOUT` on getattr/open/stat, write, or origin pread during fill, cache fallback, or peer `/data` hydration; not `ENOENT`) | path and errno | `origin recovered` |
| Origin refusal (`ENOSPC`/`EDQUOT`/`EROFS`/`EACCES`/`EPERM` on any origin call, incl. direct `create`/`truncate` opens) | path, syscall, and errno | `origin refusals recovered` |
| Discovery-tick lease publish | `lease publish failed` | `lease publish recovered` |
| `.cluster` walk unreadable | `cluster leases unreadable` | `cluster leases recovered` |
| Accept loop | `accept failed` | `accept recovered` |
| `/have` probe per peer (404 counts as answering) | `peer <ip>:<port> /have probe failed` + error class | logged on next success |
| Cache-filesystem statfs (suspends culling) | logged | `culling resumed` |

Lease-publish and `.cluster`-walk failures set `origin_down` (`tickCluster` in `src/fuse_fs.zig`) so idle nodes surface dead origins. Refusals leave `origin_down = 0` with their own edge-triggered line so rising `writes_err` traces to full/quota/RO/permission errors.

Unauthorized peer requests, failed piece fetches (`ip:port` + error), and cache errors log per event. `pin` and `unpin` each log one info line. Cull watermarks validate at flag parse only.

### The `tick:` line

Emitted once per discovery interval only when a counter moved (idle nodes log nothing). Membership changes log `cluster peers N -> M` even when idle.

Latency fields:

| Field | Meaning |
|---|---|
| `rd_us` / `wr_us` | Interval mean FUSE read/write wall time over `reads_completed`/`writes_completed` via `meanPerOp` widened division (`total / (count * unit)`). Includes timed caller errors excluded from outcome counters; null-buffer requests neither timed nor counted |
| `fsync_us` | Mean origin fsync/fdatasync time (incl. failures) over `fsync_completed` (cumulative `fsync_nanos`/`fsync_completed` in `status.json`). Path-policy rejections neither timed nor counted |
| `http_us` | Mean `/have`+`/data` handler time over `http_completed` (incl. misses, invalid ranges, failures, interrupted sends). `/ping` and pre-handler rejections neither timed nor counted |
| `fill_ms peer/nfs` | Mean per-piece hydration stall by tier |
| `md_us` | Interval **total** (saturating `u64` sum) of getattr/open/statfs wall times (published separately in `status.json`), exposing metadata storms without data reads |

Saturation gauges (levels matching `status.json`; do not alone trigger a tick): `cache_free_pct` (`-1` on statfs failure / culling suspended) and `inflight` (active HTTP handlers against cap 16).

Standalone pressure/saturation lines:

| Line | When |
|---|---|
| `cache culling started at N% free on <cache> (brun B bcull C bstop S)` / `cache hard culling at N% free ... (bstop S)` / `cache culling stopped at N% free ... (brun B)` | One per `cull.phase` edge (`cullLoop` in `src/fuse_fs.zig`) |
| `peer http: refused connection from <ip:port>; N handlers already inflight (cap 16)` | Connection dropped at `Server.max_inflight`, rate-limited per `auth_warn_min_gap_ms` via `claimDropWarn` (same bound as 401/405); `httpdrop` holds exact count |

Key counters:

| Counter | What it says |
|---|---|
| `reads_warm` | Fully cached FUSE reads; hit rate = `reads_warm / reads_ok` |
| `opens_err` | Service-level FUSE open failures: cache entry allocation (`ENOMEM`) or unreadable origin size (`EIO`), moving with `reads_err` (failed origin stat is `meta_err`). In `status.json` and `tick:` |
| `create_warmup_err` | Cache-entry warmup failures after origin create succeeded (separate from `opens_err`) |
| `fsync_ok` / `fsync_err` | FUSE origin fsync/fdatasync outcomes (separate from writes); errors include `ENOENT`; infrastructure errors feed `origin_down` via `Store.noteOriginIo` (`src/store.zig`) |
| `probe_err` | `/have` probe failures other than healthy 404 (dead peer, PSK drift, malformed reply); signals NFS-only degradation |
| `httpok` / `serve_mib` | Accepted `/have` 200 and `/data` 206 headers and advertised `Content-Length` bytes (not proof of full body delivery) |
| `http_send_err` | `/have`/`/data` sends interrupted during header/body (once per transfer: deadline expiry, post-header cache-read/alloc failure), plus plain `reply`/`replyStatus` sends (`reply` in `src/peer.zig`). Same name in `status.json`; match `dropping peer transfer`/`dropping connection` warnings. Distinct from 5xx; may overlap `httpok` |
| `http_completed` | Completed timed `/have`+`/data` handlers regardless of status/outcome; paired with `http_nanos` in `status.json` and `http_us` denominator |
| `httpbad` | Connections dropped for incomplete/unroutable heads plus HTTP 400 replies (`http_malformed` in `status.json`) |
| `httpdrop` | Connections closed at `Server.max_inflight` saturation |
| `http405` | Non-GET refusals; journal warn deduplicated like 401 and echoes method via `proto.displayName` |
| `meta_err` | Origin infrastructure failures (`EIO`/`ESTALE`/`ETIMEDOUT`) on getattr/open/readdir |
| `lease_err` | Discovery ticks with failed lease publish or cluster refresh; increments at most once/tick (`tickCluster` in `src/fuse_fs.zig`) |

---

## What did not ship

* Origin-less two-node (no shared dir)
* Content-addressed dedup (Level 2) and CDC (Level 3): **shelved/dormant**; Level 1 integrity shipped ([Piece integrity](#piece-integrity-blake3-level-1))
* Full-file background stripe
* Sparse-file hydrate / FUSE passthrough (agent stays in I/O path; `direct_io` is default)
* `cachefilesd` stacked on FUSE (FUSE is not an FS-Cache client)
